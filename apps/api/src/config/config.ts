import { existsSync, readFileSync } from 'node:fs';
import { isIP } from 'node:net';
import path from 'node:path';
import {
  canonicalCidr,
  type ConnectionPath,
  DEFAULT_DO_API_BASE,
  type GatewayEndpoint,
} from '@ppanel/shared-contracts';
import { z } from 'zod';
import { type BuildInfo, deriveMinAgentVersion, resolveBuildInfo } from '../version/build-info';

const bool = z
  .enum(['0', '1', 'true', 'false'])
  .optional()
  .transform((v) => v === '1' || v === 'true');

/** compose passes `VAR=` for unset optional values (infra/release/compose.yml) → treat '' as unset */
const emptyAsUnset = <T extends z.ZodTypeAny>(schema: T) =>
  z.preprocess((v) => (typeof v === 'string' && v.trim() === '' ? undefined : v), schema);

const envSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  DATABASE_URL: z.string().min(1),
  API_PORT: z.coerce.number().int().min(0).max(65535).default(4000),
  API_HOST: z.string().default('127.0.0.1'),
  AGENT_GATEWAY_PORT: z.coerce.number().int().min(0).max(65535).default(4443),
  AGENT_GATEWAY_HOST: z.string().default('0.0.0.0'),
  PPANEL_GATEWAY_HOSTNAMES: z.string().default('localhost,host.docker.internal'),
  PPANEL_PUBLIC_GATEWAY_URL: z
    .string()
    .url()
    .refine((u) => u.startsWith('https://'), 'PPANEL_PUBLIC_GATEWAY_URL must be https://')
    .default('https://localhost:4443'),
  PPANEL_PUBLIC_API_URL: z.string().url().default('http://localhost:4000'),
  PPANEL_MASTER_KEY: z
    .string()
    .min(1, 'PPANEL_MASTER_KEY is required (openssl rand -base64 32)')
    .refine(
      (v) => Buffer.from(v, 'base64').length === 32,
      'PPANEL_MASTER_KEY must be 32 bytes base64',
    ),
  JWT_ACCESS_SECRET: z.string().min(32, 'JWT_ACCESS_SECRET must be at least 32 characters'),
  PPANEL_SETUP_TOKEN: z.string().optional(),
  WEB_ORIGIN: z.string().default('http://localhost:3100'),
  // 0.9.0-rc.6: extra names/IPs the Center is also reached at (proxy serves them too). Each adds the origin
  // https://<host> (CORS, SSH terminal WebSocket) and a gateway certificate SAN. Comma or space separated.
  PPANEL_ALT_HOSTS: z.string().default(''),
  BODY_LIMIT: z.string().default('256kb'),
  LOG_LEVEL: z.enum(['debug', 'info', 'warn', 'error', 'fatal']).default('info'),
  COOKIE_SECURE: bool,
  PPANEL_AGENT_CERT_DAYS: z.coerce.number().int().min(1).max(90).default(7),
  PPANEL_HEARTBEAT_KEEP: z.coerce.number().int().min(10).max(100_000).default(500),
  /** Max time a request waits for an `nginx.read_files` job (GET files / create revision). */
  PPANEL_NGINX_READ_WAIT_MS: z.coerce.number().int().min(0).max(60_000).default(20_000),
  PPANEL_TASK_LEASE_SEC: z.coerce.number().int().min(5).max(3600).default(60),
  PPANEL_TASK_RUNNING_LEASE_SEC: z.coerce.number().int().min(10).max(3600).default(120),
  PPANEL_SWEEP_INTERVAL_MS: z.coerce.number().int().min(100).max(600_000).default(5000),
  PPANEL_DEV_INSECURE_ENROLL: bool,
  /** Comma list of registry hosts (host[:port]) the Center may contact to resolve tags → digests. */
  PPANEL_REGISTRY_ALLOWLIST: z.string().default(''),
  /** Comma list of allowlisted registry hosts spoken to over plain HTTP (lab only). */
  PPANEL_REGISTRY_INSECURE: z.string().default(''),
  PPANEL_DISABLE_GATEWAY: bool,
  /**
   * P4b: comma list of git hosts (host or host:port) build configs may fetch from. An entry without a
   * port matches any port of that host. Outside production `lab-git` is always allowed.
   */
  PPANEL_GIT_HOST_ALLOWLIST: z.string().default('github.com'),

  // ---------------------------------------------------------------- P5 observability
  PPANEL_PROMETHEUS_URL: z.string().url().default('http://127.0.0.1:59090'),
  PPANEL_LOKI_URL: z.string().url().default('http://127.0.0.1:53100'),
  /** Timeout for every Prometheus / Loki HTTP call (ms). */
  PPANEL_OBS_TIMEOUT_MS: z.coerce.number().int().min(100).max(60_000).default(5000),
  /** Static bearer for GET /internal/metrics (or *_FILE, the same file Prometheus mounts). Unset = 404. */
  PPANEL_METRICS_SCRAPE_TOKEN: z.string().optional(),
  PPANEL_METRICS_SCRAPE_TOKEN_FILE: z.string().optional(),
  /** Loki retention (same variable as infra/observability); reported as meta.retention.days. */
  LOKI_RETENTION_PERIOD: z
    .string()
    .regex(/^\d+[hd]$/, 'LOKI_RETENTION_PERIOD must look like 168h or 7d')
    .default('168h'),
  /** Per-server log ingest budget (decompressed bytes): sustained rate + burst → 429 Retry-After. */
  PPANEL_LOG_INGEST_RATE_BYTES: z.coerce
    .number()
    .int()
    .min(1024)
    .default(2 * 1024 * 1024),
  PPANEL_LOG_INGEST_BURST_BYTES: z.coerce
    .number()
    .int()
    .min(1024)
    .default(10 * 1024 * 1024),
  PPANEL_LOG_TAIL_POLL_MS: z.coerce.number().int().min(100).max(60_000).default(2000),
  PPANEL_LOG_TAIL_MAX_SEC: z.coerce.number().int().min(1).max(3600).default(900),
  PPANEL_ALERT_EVAL_INTERVAL_MS: z.coerce.number().int().min(1000).max(600_000).default(15_000),
  /** Dashboard base used in notification links. */
  PPANEL_PUBLIC_WEB_URL: z.string().url().default('http://localhost:3100'),
  /** Hosts (host or host:port) webhook channels may reach over plain http (never in production). */
  PPANEL_WEBHOOK_HTTP_ALLOWLIST: z.string().default(''),
  /** Hosts (host or host:port) exempt from the private/loopback address block (metadata IPs stay blocked). */
  PPANEL_WEBHOOK_ALLOWLIST: z.string().default(''),
  /** SMTP for email channels, e.g. smtp://127.0.0.1:51025 (lab Mailpit). Unset = email channels fail. */
  PPANEL_SMTP_URL: z.string().optional(),
  PPANEL_SMTP_FROM: z.string().default('pPanel <alerts@ppanel.local>'),
  PPANEL_TELEGRAM_API_BASE: z.string().url().default('https://api.telegram.org'),
  PPANEL_NOTIFY_TIMEOUT_MS: z.coerce.number().int().min(100).max(60_000).default(5000),
  /** Backoff base between the 3 notification retries (base, 2×base, 4×base). */
  PPANEL_NOTIFY_RETRY_BASE_MS: z.coerce.number().int().min(0).max(60_000).default(1000),

  // ---------------------------------------------------------------- P6 backups
  /** Bearer for POST /backup-maintenance/reports (operator maintenance script). Unset = endpoint 404. */
  PPANEL_BACKUP_REPORT_TOKEN: z.string().optional(),
  /** Backup scheduler tick (cron slots are minute-granular). */
  PPANEL_BACKUP_SCHEDULER_INTERVAL_MS: z.coerce
    .number()
    .int()
    .min(1000)
    .max(600_000)
    .default(30_000),
  /** TTL of backup.run / restore.run jobs (an agent that never finishes → run `expired`). */
  PPANEL_BACKUP_JOB_TTL_SEC: z.coerce
    .number()
    .int()
    .min(60)
    .max(86_400)
    .default(6 * 3600),

  // ---------------------------------------------------------------- P8 release
  /** Build identity, injected by the image build (Dockerfile build args); dev falls back to VERSION. */
  PPANEL_VERSION: z.string().max(64).optional(),
  PPANEL_COMMIT: z.string().max(64).optional(),
  PPANEL_BUILD_DATE: z.string().max(64).optional(),
  /**
   * Agents older than this get 409 AGENT_OUTDATED for mutating jobs (RELEASE_CONTRACT §2).
   * Default: production = N-1 minor of PPANEL_VERSION; development/test = 0.0.0 (ad-hoc lab builds).
   */
  /** Where enrollment install commands download install-agent.sh + binaries (default: GitHub release). */
  PPANEL_AGENT_DOWNLOAD_BASE: emptyAsUnset(
    z
      .string()
      .url()
      .refine((u) => u.startsWith('https://'), 'PPANEL_AGENT_DOWNLOAD_BASE must be https://')
      .optional(),
  ),
  // ---------------------------------------------------------------- P9 networking
  /**
   * One gateway listener per management path: `public=0.0.0.0:4443,private=0.0.0.0:4444`. Unset = one
   * `public` listener on AGENT_GATEWAY_HOST:AGENT_GATEWAY_PORT (pre-P9 behaviour).
   */
  PPANEL_GATEWAY_LISTENERS: emptyAsUnset(z.string().max(500).optional()),
  /** Advertised private-path gateway URL (optional; enables the `private` endpoint for agents). */
  PPANEL_PRIVATE_GATEWAY_URL: emptyAsUnset(
    z
      .string()
      .url()
      .refine((u) => u.startsWith('https://'), 'PPANEL_PRIVATE_GATEWAY_URL must be https://')
      .optional(),
  ),
  /**
   * Comma list of extra provider API bases a DigitalOcean integration may use (lab fake API). The
   * official https://api.digitalocean.com is always allowed. Listed bases are exempt from the
   * private-address block (cloud metadata addresses stay blocked); http only outside production.
   */
  PPANEL_DO_API_BASE: z.string().default(''),
  PPANEL_PROVIDER_TIMEOUT_MS: z.coerce.number().int().min(500).max(60_000).default(10_000),
  // ---------------------------------------------------------------- P10 SSH gateway
  /** Session closes after this long without stdin and stdout. */
  SSH_IDLE_TIMEOUT_SEC: z.coerce.number().int().min(1).max(86_400).default(900),
  /** Hard cap of one session (also capped by the grant expiry). */
  SSH_MAX_SESSION_SEC: z.coerce.number().int().min(10).max(86_400).default(28_800),
  SSH_MAX_SESSIONS_PER_USER: z.coerce.number().int().min(1).max(1000).default(3),
  SSH_MAX_SESSIONS_PER_SERVER: z.coerce.number().int().min(1).max(1000).default(5),
  SSH_MAX_SESSIONS_GLOBAL: z.coerce.number().int().min(1).max(10_000).default(50),
  /** Grant/session sweeper period (expired grants close their sessions). */
  PPANEL_SSH_SWEEP_INTERVAL_MS: z.coerce.number().int().min(100).max(600_000).default(30_000),
  /**
   * Lab/dev only: comma list of `host:port` SSH endpoints accepted without address verification
   * (e.g. `127.0.0.1:52222`). Ignored when NODE_ENV=production.
   */
  PPANEL_SSH_LAB_ENDPOINTS: z.string().max(2000).default(''),
  // ---------------------------------------------------------------- P11 firewall
  /** Comma list: the Center's egress addresses as servers see them (resolves the `center` address). */
  PPANEL_CENTER_SOURCE_CIDRS: z.string().max(2000).default(''),
  /** Comma list: the Center gateway's addresses as servers dial them (protected egress flow). */
  PPANEL_CENTER_DEST_CIDRS: z.string().max(2000).default(''),
  /** Rollout worker / reconciliation sweeper period (disabled under NODE_ENV=test). */
  PPANEL_FIREWALL_SWEEP_INTERVAL_MS: z.coerce.number().int().min(100).max(600_000).default(5_000),
  PPANEL_MIN_AGENT_VERSION: emptyAsUnset(
    z
      .string()
      .regex(/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/, 'PPANEL_MIN_AGENT_VERSION must be SemVer')
      .optional(),
  ),
  // ---------------------------------------------------------------- P12 plugin catalog
  /** Directory of signed manifests (`<id>.json` + `<id>.json.sig`); empty = no catalog. */
  PPANEL_CATALOG_DIR: z.string().max(500).default(''),
  /** Comma list of base64 ed25519 public keys (raw 32 bytes or SPKI DER) trusted for the catalog. */
  PPANEL_CATALOG_TRUSTED_KEYS: z.string().max(4000).default(''),
  // ---------------------------------------------------------------- P13 MCP / OAuth
  /** The MCP server's resource URL (RFC 8707): the only `resource` the authorization server accepts. */
  PPANEL_MCP_RESOURCE_URL: z.string().url().default('http://localhost:4200/mcp'),
  /** MCP server service credential (token exchange); hashed (argon2id) into mcp_services at boot. */
  PPANEL_MCP_SERVICE_SECRET: emptyAsUnset(
    z.string().min(32, 'PPANEL_MCP_SERVICE_SECRET must be at least 32 characters').optional(),
  ),
  // ---------------------------------------------------------------- 0.9.0-rc.4 MFA enforcement
  /**
   * Users without a confirmed TOTP factor get an enrollment-only session (403
   * MFA_ENROLLMENT_REQUIRED outside the enrolment routes). Unset/empty = true in production,
   * false in development/test.
   */
  PPANEL_REQUIRE_MFA: emptyAsUnset(z.enum(['0', '1', 'true', 'false']).optional()),
});

export type AppConfig = z.infer<typeof envSchema> & {
  masterKey: Buffer;
  /** resolved scrape bearer (env or file), null = scrape endpoint disabled */
  metricsScrapeToken: string | null;
  /** P6 maintenance report bearer, null = endpoint disabled */
  backupReportToken: string | null;
  lokiRetentionDays: number;
  webhookHttpAllowlist: string[];
  webhookAllowlist: string[];
  gatewayHostnames: string[];
  webOrigins: string[];
  isProduction: boolean;
  build: BuildInfo;
  minAgentVersion: string;
  /** P9: gateway listeners (label = management path of every request arriving on it) */
  gatewayListeners: GatewayListener[];
  /** P9: advertised endpoints (public always, private when PPANEL_PRIVATE_GATEWAY_URL is set) */
  gatewayEndpoints: GatewayEndpoint[];
  /** P9: allowed provider API bases (normalised, no trailing slash) */
  doApiBases: string[];
  /** P10: lab SSH endpoints (always empty in production) */
  sshLabEndpoints: Array<{ host: string; port: number }>;
  /** P11: canonical CIDRs of PPANEL_CENTER_SOURCE_CIDRS / PPANEL_CENTER_DEST_CIDRS */
  centerSourceCidrs: string[];
  centerDestCidrs: string[];
  /** P12: raw 32-byte ed25519 public keys of PPANEL_CATALOG_TRUSTED_KEYS */
  catalogTrustedKeys: Buffer[];
  /** 0.9.0-rc.4: resolved PPANEL_REQUIRE_MFA (default = isProduction) */
  requireMfa: boolean;
};

export interface GatewayListener {
  label: ConnectionPath;
  host: string;
  port: number;
}

/** Parses `public=0.0.0.0:4443,private=[::]:4444` (labels unique, public/private only). */
export function parseGatewayListeners(raw: string): GatewayListener[] {
  const out: GatewayListener[] = [];
  for (const part of raw
    .split(',')
    .map((p) => p.trim())
    .filter(Boolean)) {
    const m = /^(public|private)=(\[[0-9a-fA-F:.]+\]|[A-Za-z0-9.-]+):(\d{1,5})$/.exec(part);
    if (!m) throw new Error(`Invalid configuration: PPANEL_GATEWAY_LISTENERS entry "${part}"`);
    const port = Number(m[3]);
    if (port > 65535)
      throw new Error(`Invalid configuration: PPANEL_GATEWAY_LISTENERS port ${port} out of range`);
    const label = m[1] as ConnectionPath;
    if (out.some((l) => l.label === label))
      throw new Error(`Invalid configuration: PPANEL_GATEWAY_LISTENERS label ${label} repeated`);
    out.push({ label, host: m[2]!.replace(/^\[|\]$/g, ''), port });
  }
  if (out.length === 0) throw new Error('Invalid configuration: PPANEL_GATEWAY_LISTENERS is empty');
  return out;
}

/** Canonical form of a provider API base: origin + path without trailing slash, no query/credentials. */
export function normalizeApiBase(raw: string): string | null {
  let u: URL;
  try {
    u = new URL(raw.trim());
  } catch {
    return null;
  }
  if ((u.protocol !== 'https:' && u.protocol !== 'http:') || u.username || u.password) return null;
  if (u.search || u.hash) return null;
  return `${u.protocol}//${u.host}${u.pathname.replace(/\/+$/, '')}`;
}

let loaded = false;
function loadDotEnv(): void {
  if (loaded) return;
  loaded = true;
  // Real environment always wins; .env files only fill gaps (dev convenience).
  for (const file of [path.resolve(__dirname, '../.env'), path.resolve(process.cwd(), '.env')]) {
    if (existsSync(file)) {
      try {
        process.loadEnvFile(file);
      } catch {
        /* ignore malformed dev env */
      }
    }
  }
}

export function loadConfig(overrides: Record<string, string | undefined> = {}): AppConfig {
  loadDotEnv();
  const parsed = envSchema.safeParse({ ...process.env, ...overrides });
  if (!parsed.success) {
    const issues = parsed.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; ');
    throw new Error(`Invalid configuration: ${issues}`);
  }
  const c = parsed.data;
  let metricsScrapeToken: string | null = c.PPANEL_METRICS_SCRAPE_TOKEN?.trim() || null;
  if (!metricsScrapeToken && c.PPANEL_METRICS_SCRAPE_TOKEN_FILE) {
    try {
      metricsScrapeToken = readFileSync(c.PPANEL_METRICS_SCRAPE_TOKEN_FILE, 'utf8').trim() || null;
    } catch {
      throw new Error('Invalid configuration: PPANEL_METRICS_SCRAPE_TOKEN_FILE is not readable');
    }
  }
  const backupReportToken = c.PPANEL_BACKUP_REPORT_TOKEN?.trim() || null;
  if (backupReportToken && backupReportToken.length < 32)
    throw new Error(
      'Invalid configuration: PPANEL_BACKUP_REPORT_TOKEN must be at least 32 characters',
    );
  if (metricsScrapeToken && metricsScrapeToken.length < 32)
    throw new Error('Invalid configuration: metrics scrape token must be at least 32 characters');
  const retention = /^(\d+)([hd])$/.exec(c.LOKI_RETENTION_PERIOD)!;
  const build = resolveBuildInfo(c);
  const list = (v: string) =>
    v
      .split(',')
      .map((h) => h.trim().toLowerCase())
      .filter(Boolean);
  return {
    ...c,
    metricsScrapeToken,
    backupReportToken,
    lokiRetentionDays:
      retention[2] === 'd'
        ? Number(retention[1])
        : Math.max(1, Math.ceil(Number(retention[1]) / 24)),
    webhookHttpAllowlist: list(c.PPANEL_WEBHOOK_HTTP_ALLOWLIST),
    webhookAllowlist: list(c.PPANEL_WEBHOOK_ALLOWLIST),
    masterKey: Buffer.from(c.PPANEL_MASTER_KEY, 'base64'),
    gatewayHostnames: uniq([
      ...c.PPANEL_GATEWAY_HOSTNAMES.split(','),
      ...altHosts(c.PPANEL_ALT_HOSTS),
    ]),
    webOrigins: uniq([...c.WEB_ORIGIN.split(','), ...altHosts(c.PPANEL_ALT_HOSTS).map(altOrigin)]),
    isProduction: c.NODE_ENV === 'production',
    build,
    minAgentVersion:
      c.PPANEL_MIN_AGENT_VERSION ??
      (c.NODE_ENV === 'production' ? deriveMinAgentVersion(build.version) : '0.0.0'),
    gatewayListeners: c.PPANEL_GATEWAY_LISTENERS
      ? parseGatewayListeners(c.PPANEL_GATEWAY_LISTENERS)
      : [{ label: 'public', host: c.AGENT_GATEWAY_HOST, port: c.AGENT_GATEWAY_PORT }],
    gatewayEndpoints: [
      { path: 'public', url: c.PPANEL_PUBLIC_GATEWAY_URL },
      ...(c.PPANEL_PRIVATE_GATEWAY_URL
        ? [{ path: 'private' as const, url: c.PPANEL_PRIVATE_GATEWAY_URL }]
        : []),
    ],
    doApiBases: doApiBases(c.PPANEL_DO_API_BASE, c.NODE_ENV === 'production'),
    sshLabEndpoints:
      c.NODE_ENV === 'production' ? [] : parseSshLabEndpoints(c.PPANEL_SSH_LAB_ENDPOINTS),
    centerSourceCidrs: parseCidrList('PPANEL_CENTER_SOURCE_CIDRS', c.PPANEL_CENTER_SOURCE_CIDRS),
    centerDestCidrs: parseCidrList('PPANEL_CENTER_DEST_CIDRS', c.PPANEL_CENTER_DEST_CIDRS),
    catalogTrustedKeys: parseCatalogKeys(c.PPANEL_CATALOG_TRUSTED_KEYS),
    requireMfa:
      c.PPANEL_REQUIRE_MFA === undefined
        ? c.NODE_ENV === 'production'
        : c.PPANEL_REQUIRE_MFA === '1' || c.PPANEL_REQUIRE_MFA === 'true',
  };
}

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

/** `<b64>,<b64>` → raw 32-byte ed25519 public keys (SPKI DER accepted); invalid → startup error. */
export function parseCatalogKeys(raw: string): Buffer[] {
  const out: Buffer[] = [];
  for (const part of raw
    .split(',')
    .map((p) => p.trim())
    .filter(Boolean)) {
    const b = /^[A-Za-z0-9+/_-]+={0,2}$/.test(part) ? Buffer.from(part, 'base64') : null;
    let key: Buffer | null = null;
    if (b?.length === 32) key = b;
    else if (b?.length === 44 && b.subarray(0, 12).equals(ED25519_SPKI_PREFIX))
      key = b.subarray(12);
    if (!key)
      throw new Error(
        'Invalid configuration: PPANEL_CATALOG_TRUSTED_KEYS entries must be base64 ed25519 public keys',
      );
    if (!out.some((k) => k.equals(key))) out.push(key);
  }
  return out;
}

/** `10.0.0.1, 172.30.0.0/16` → canonical CIDRs; any invalid entry fails startup. */
export function parseCidrList(name: string, raw: string): string[] {
  const out: string[] = [];
  for (const part of raw
    .split(',')
    .map((p) => p.trim())
    .filter(Boolean)) {
    const c = canonicalCidr(part);
    if (!c) throw new Error(`Invalid configuration: ${name} entry "${part}"`);
    if (!out.includes(c)) out.push(c);
  }
  return out;
}

/** `127.0.0.1:52222,[::1]:2222` → [{ host, port }] (IP literals only). */
export function parseSshLabEndpoints(raw: string): Array<{ host: string; port: number }> {
  const out: Array<{ host: string; port: number }> = [];
  for (const part of raw
    .split(',')
    .map((p) => p.trim())
    .filter(Boolean)) {
    const m = /^(\[[0-9a-fA-F:.]+\]|[0-9.]+):(\d{1,5})$/.exec(part);
    const port = m ? Number(m[2]) : 0;
    const host = m ? m[1]!.replace(/^\[|\]$/g, '') : '';
    if (!m || port < 1 || port > 65535 || isIP(host) === 0)
      throw new Error(`Invalid configuration: PPANEL_SSH_LAB_ENDPOINTS entry "${part}"`);
    out.push({ host, port });
  }
  return out;
}

function doApiBases(raw: string, production: boolean): string[] {
  const out = [DEFAULT_DO_API_BASE];
  for (const entry of raw
    .split(',')
    .map((e) => e.trim())
    .filter(Boolean)) {
    const n = normalizeApiBase(entry);
    if (!n) throw new Error(`Invalid configuration: PPANEL_DO_API_BASE entry "${entry}"`);
    if (production && n.startsWith('http:'))
      throw new Error('Invalid configuration: PPANEL_DO_API_BASE must be https:// in production');
    if (!out.includes(n)) out.push(n);
  }
  return out;
}

export const APP_CONFIG = Symbol('APP_CONFIG');

/** PPANEL_ALT_HOSTS → host list (comma and/or whitespace separated). */
export function altHosts(raw: string): string[] {
  return raw
    .split(/[\s,]+/)
    .map((h) => h.trim())
    .filter(Boolean);
}

/** https origin of an alternate host (IPv6 literals are bracketed). */
function altOrigin(host: string): string {
  return isIP(host) === 6 ? `https://[${host}]` : `https://${host}`;
}

function uniq(items: string[]): string[] {
  return [...new Set(items.map((h) => h.trim()).filter(Boolean))];
}
