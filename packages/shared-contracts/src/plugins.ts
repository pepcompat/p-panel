/**
 * P12 trusted plugin catalog, runtimes and database operations (docs/P12_PLUGINS_CONTRACT.md).
 *
 * Manifests are DATA, adapters are CODE: a manifest never contains commands. Every schema here is
 * strict (unknown keys rejected) so a hostile manifest that smuggles `commands`, `script`, `exec`, …
 * is invalid and never installable. This module imports nothing but zod (jobs.ts / backup.ts /
 * agent.ts import from it).
 */
import { z } from 'zod';

// ---------------------------------------------------------------- identifiers

export const PLUGIN_ID_RE = /^[a-z][a-z0-9-]{1,40}$/;
export const pluginIdSchema = z.string().regex(PLUGIN_ID_RE);
/** Built-in adapter id (Go, compiled into the agent). */
export const ADAPTER_ID_RE = /^[a-z][a-z0-9-]{1,40}$/;
/** Adapters the Center knows about (installable = trusted && verified && adapter ∈ this list). */
export const KNOWN_PLUGIN_ADAPTERS = [
  'fail2ban',
  'docker-engine',
  'nodejs-system',
  'nodejs-app',
  'php-fpm',
  'postgresql',
] as const;
export type PluginAdapterId = (typeof KNOWN_PLUGIN_ADAPTERS)[number];
export function isKnownAdapter(a: string | null | undefined): a is PluginAdapterId {
  return !!a && (KNOWN_PLUGIN_ADAPTERS as readonly string[]).includes(a);
}
/** Adapters whose change is host-wide for a runtime (impact list + production approval). */
export const HOST_RUNTIME_ADAPTERS: readonly PluginAdapterId[] = ['nodejs-system', 'php-fpm'];

/** Manifest version id: `22.23.5`, `16`, `8.3`, `archive`. */
export const PLUGIN_VERSION_ID_RE = /^[a-z0-9][a-z0-9.+_-]{0,31}$/;
/** Option key (camelCase). */
export const PLUGIN_OPTION_KEY_RE = /^[a-z][a-zA-Z0-9]{0,39}$/;
/**
 * Every string / enum option value must ALSO match this (on top of the manifest pattern): starts
 * alphanumeric (so never `-`/`--flag`), no whitespace, no quotes, no shell metacharacters.
 */
export const SAFE_OPTION_VALUE_RE = /^[A-Za-z0-9][A-Za-z0-9._:@+-]{0,127}$/;
/** Debian package name (policy §5.6.1), used for conflicts and agent-reported packages. */
export const DEB_PACKAGE_RE = /^[a-z0-9][a-z0-9+.-]{1,63}$/;
/** systemd service unit managed by an adapter. */
export const PLUGIN_UNIT_RE = /^[a-zA-Z0-9][a-zA-Z0-9@._-]{0,127}\.service$/;
export const PLUGIN_SHA256_RE = /^[a-f0-9]{64}$/;
/** Hosts an artifact URL may point at (signed manifest only; never taken from a request). */
export const TRUSTED_ARTIFACT_HOSTS = ['nodejs.org'] as const;
/** `https://nodejs.org/dist/v22.23.5/node-v22.23.5-linux-x64.tar.xz` */
export const NODE_ARTIFACT_URL_RE =
  /^https:\/\/nodejs\.org\/dist\/v(\d{1,3}\.\d{1,3}\.\d{1,3})\/node-v(\d{1,3}\.\d{1,3}\.\d{1,3})-linux-(x64|arm64)\.tar\.xz$/;

export const PLUGIN_CATEGORIES = [
  'security',
  'web',
  'runtimes',
  'databases',
  'containers',
  'networking',
  'monitoring',
  'backups',
  'utilities',
] as const;
export type PluginCategory = (typeof PLUGIN_CATEGORIES)[number];
export const PLUGIN_SUPPORT = ['verified', 'unsupported'] as const;
export type PluginSupport = (typeof PLUGIN_SUPPORT)[number];
export const PLUGIN_SCOPES = ['host', 'app'] as const;
export type PluginScope = (typeof PLUGIN_SCOPES)[number];
export const PLUGIN_RISKS = ['low', 'medium', 'high'] as const;
export type PluginRisk = (typeof PLUGIN_RISKS)[number];
export const PLUGIN_ACTIONS = ['install', 'verify', 'restart', 'uninstall', 'update'] as const;
export type PluginAction = (typeof PLUGIN_ACTIONS)[number];
export const PLUGIN_OS_IDS = ['ubuntu', 'debian'] as const;
export const PLUGIN_ARCHES = ['amd64', 'arm64'] as const;
export type PluginArch = (typeof PLUGIN_ARCHES)[number];

/** Normalises an agent-reported arch (`x86_64`, `aarch64`, …) to the manifest vocabulary. */
export function normalizeArch(arch: string | null | undefined): PluginArch | null {
  switch ((arch ?? '').toLowerCase()) {
    case 'amd64':
    case 'x86_64':
    case 'x64':
      return 'amd64';
    case 'arm64':
    case 'aarch64':
      return 'arm64';
    default:
      return null;
  }
}

// ---------------------------------------------------------------- manifest

const text = (max: number) =>
  z
    .string()
    .max(max)
    .refine((s) => s.trim().length > 0, 'must not be blank')
    // human text only: no control characters (newlines allowed in description)
    .refine((s) => !/[\u0000-\u0008\u000b-\u001f\u007f]/.test(s), 'control characters');

const optionBase = {
  key: z.string().regex(PLUGIN_OPTION_KEY_RE),
  label: text(80).optional(),
  description: text(400).optional(),
};
const safeValue = z.string().regex(SAFE_OPTION_VALUE_RE);

export const pluginOptionSchema = z.discriminatedUnion('type', [
  z
    .object({
      ...optionBase,
      type: z.literal('enum'),
      values: z.array(safeValue).min(1).max(50),
      default: safeValue.optional(),
    })
    .strict(),
  z.object({ ...optionBase, type: z.literal('boolean'), default: z.boolean().optional() }).strict(),
  z
    .object({
      ...optionBase,
      type: z.literal('port'),
      default: z.number().int().min(1).max(65535).optional(),
      min: z.number().int().min(1).max(65535).optional(),
      max: z.number().int().min(1).max(65535).optional(),
    })
    .strict(),
  z
    .object({
      ...optionBase,
      type: z.literal('string'),
      /** anchored regex (`^…$`); values must match it AND SAFE_OPTION_VALUE_RE */
      pattern: z
        .string()
        .min(3)
        .max(200)
        .refine((p) => p.startsWith('^') && p.endsWith('$'), 'pattern must be anchored ^…$')
        .refine((p) => {
          try {
            new RegExp(p);
            return true;
          } catch {
            return false;
          }
        }, 'pattern is not a valid regular expression'),
      default: safeValue.optional(),
    })
    .strict(),
]);
export type PluginOption = z.infer<typeof pluginOptionSchema>;

export const pluginArtifactSchema = z
  .object({
    url: z.string().max(300),
    sha256: z.string().regex(PLUGIN_SHA256_RE),
  })
  .strict()
  .superRefine((a, ctx) => {
    let u: URL;
    try {
      u = new URL(a.url);
    } catch {
      ctx.addIssue({ code: 'custom', path: ['url'], message: 'artifact url is not a URL' });
      return;
    }
    if (u.protocol !== 'https:' || !(TRUSTED_ARTIFACT_HOSTS as readonly string[]).includes(u.host))
      ctx.addIssue({
        code: 'custom',
        path: ['url'],
        message: `artifact url must be https on a trusted host (${TRUSTED_ARTIFACT_HOSTS.join(', ')})`,
      });
    else if (!NODE_ARTIFACT_URL_RE.test(a.url))
      ctx.addIssue({
        code: 'custom',
        path: ['url'],
        message: 'artifact url must be a nodejs.org/dist linux tarball',
      });
  });
export type PluginArtifact = z.infer<typeof pluginArtifactSchema>;

export const pluginVersionSchema = z
  .object({
    id: z.string().regex(PLUGIN_VERSION_ID_RE),
    label: text(80).optional(),
    default: z.boolean().optional(),
    artifacts: z
      .object({ amd64: pluginArtifactSchema.optional(), arm64: pluginArtifactSchema.optional() })
      .strict()
      .optional(),
  })
  .strict();
export type PluginVersion = z.infer<typeof pluginVersionSchema>;

export const pluginPortSchema = z
  .object({
    port: z.number().int().min(1).max(65535),
    proto: z.enum(['tcp', 'udp']),
    bind: z.enum(['localhost', 'private', 'any']),
    /** a `port` option that overrides this port */
    optionKey: z.string().regex(PLUGIN_OPTION_KEY_RE).optional(),
  })
  .strict();

const uniq = <T>(a: T[]) => new Set(a).size === a.length;

export const pluginManifestSchema = z
  .object({
    schemaVersion: z.literal(1),
    id: pluginIdSchema,
    name: text(80),
    summary: text(200),
    description: text(4000),
    category: z.enum(PLUGIN_CATEGORIES),
    publisher: z.string().regex(/^[a-z][a-z0-9-]{1,40}$/),
    support: z.enum(PLUGIN_SUPPORT),
    adapter: z.string().regex(ADAPTER_ID_RE).nullable(),
    scope: z.enum(PLUGIN_SCOPES),
    os: z
      .array(
        z
          .object({
            id: z.enum(PLUGIN_OS_IDS),
            versions: z
              .array(z.string().regex(/^[0-9]{1,4}(\.[0-9]{1,4})?$/))
              .min(1)
              .max(10),
            arch: z.array(z.enum(PLUGIN_ARCHES)).min(1).max(2),
          })
          .strict(),
      )
      .max(10),
    versions: z.array(pluginVersionSchema).max(20),
    options: z.array(pluginOptionSchema).max(30),
    ports: z.array(pluginPortSchema).max(20),
    dependsOn: z.array(pluginIdSchema).max(10),
    conflicts: z
      .object({
        packages: z.array(z.string().regex(DEB_PACKAGE_RE)).max(50),
        plugins: z.array(pluginIdSchema).max(20),
      })
      .strict(),
    services: z.array(z.string().regex(PLUGIN_UNIT_RE)).max(10),
    risk: z.enum(PLUGIN_RISKS),
    actions: z.array(z.enum(PLUGIN_ACTIONS)).max(PLUGIN_ACTIONS.length),
    verification: text(2000),
    rollback: text(2000),
  })
  .strict()
  .superRefine((m, ctx) => {
    const issue = (path: (string | number)[], message: string) =>
      ctx.addIssue({ code: 'custom', path, message });
    if (m.support === 'verified') {
      if (!m.adapter) issue(['adapter'], 'a verified entry names its built-in adapter');
      if (m.versions.length === 0) issue(['versions'], 'a verified entry has at least one version');
      if (m.os.length === 0) issue(['os'], 'a verified entry lists its supported OS');
      if (!m.actions.includes('install')) issue(['actions'], 'a verified entry supports install');
    } else {
      if (m.adapter !== null) issue(['adapter'], 'unsupported entries have adapter: null');
      if (m.actions.length) issue(['actions'], 'unsupported entries have no actions');
    }
    if (!uniq(m.versions.map((v) => v.id))) issue(['versions'], 'version ids must be unique');
    if (m.versions.filter((v) => v.default).length > 1)
      issue(['versions'], 'at most one default version');
    if (!uniq(m.options.map((o) => o.key))) issue(['options'], 'option keys must be unique');
    if (!uniq(m.actions)) issue(['actions'], 'actions must be unique');
    if (m.dependsOn.includes(m.id)) issue(['dependsOn'], 'a plugin cannot depend on itself');
    m.options.forEach((o, i) => {
      if (o.type === 'enum' && o.default !== undefined && !o.values.includes(o.default))
        issue(['options', i, 'default'], 'default is not one of values');
      if (o.type === 'enum' && !uniq(o.values)) issue(['options', i, 'values'], 'values unique');
      if (o.type === 'port') {
        const min = o.min ?? 1;
        const max = o.max ?? 65535;
        if (min > max) issue(['options', i], 'min > max');
        if (o.default !== undefined && (o.default < min || o.default > max))
          issue(['options', i, 'default'], 'default outside min..max');
      }
      if (o.type === 'string' && o.default !== undefined && !new RegExp(o.pattern).test(o.default))
        issue(['options', i, 'default'], 'default does not match pattern');
    });
    m.ports.forEach((p, i) => {
      if (!p.optionKey) return;
      const o = m.options.find((x) => x.key === p.optionKey);
      if (!o || o.type !== 'port')
        issue(['ports', i, 'optionKey'], 'optionKey must name a port option');
    });
    // app-scoped runtimes come from pinned tarballs: every version × arch needs an artifact
    if (m.scope === 'app' && m.support === 'verified') {
      const arches = [...new Set(m.os.flatMap((o) => o.arch))];
      m.versions.forEach((v, i) => {
        for (const a of arches)
          if (!v.artifacts?.[a])
            issue(['versions', i, 'artifacts', a], `app-scoped version needs a ${a} artifact`);
        for (const [a, art] of Object.entries(v.artifacts ?? {})) {
          const mm = art ? NODE_ARTIFACT_URL_RE.exec(art.url) : null;
          if (mm && (mm[1] !== v.id || mm[2] !== v.id || mm[3] !== (a === 'amd64' ? 'x64' : a)))
            issue(
              ['versions', i, 'artifacts', a, 'url'],
              'artifact url does not match version/arch',
            );
        }
      });
    } else if (m.versions.some((v) => v.artifacts))
      issue(['versions'], 'only app-scoped entries carry artifacts');
  });
export type PluginManifest = z.infer<typeof pluginManifestSchema>;

/** Version picked for a request: explicit id, else the default, else the first. */
export function pickPluginVersion(m: PluginManifest, versionId?: string): PluginVersion | null {
  if (versionId !== undefined) return m.versions.find((v) => v.id === versionId) ?? null;
  return m.versions.find((v) => v.default) ?? m.versions[0] ?? null;
}

export type PluginOptionValue = string | number | boolean;
export type PluginOptionValues = Record<string, PluginOptionValue>;

export interface PluginOptionIssue {
  path: string;
  message: string;
}

/**
 * Strict option validation against the manifest: unknown keys, wrong types, values outside the
 * enum / port range / pattern, or anything failing SAFE_OPTION_VALUE_RE → issues (→ 422
 * INVALID_OPTION). Returns the effective option set (defaults applied) when valid.
 */
export function validatePluginOptions(
  m: Pick<PluginManifest, 'options'>,
  input: Record<string, unknown>,
): { ok: true; values: PluginOptionValues } | { ok: false; issues: PluginOptionIssue[] } {
  const issues: PluginOptionIssue[] = [];
  const out: PluginOptionValues = {};
  const known = new Map(m.options.map((o) => [o.key, o]));
  for (const k of Object.keys(input)) {
    if (!known.has(k)) issues.push({ path: `options.${k}`, message: 'unknown option' });
  }
  for (const o of m.options) {
    const has = Object.prototype.hasOwnProperty.call(input, o.key);
    const v = has ? input[o.key] : o.default;
    if (v === undefined) continue;
    const at = `options.${o.key}`;
    switch (o.type) {
      case 'boolean':
        if (typeof v !== 'boolean') issues.push({ path: at, message: 'must be true or false' });
        else out[o.key] = v;
        break;
      case 'port': {
        const min = o.min ?? 1;
        const max = o.max ?? 65535;
        if (typeof v !== 'number' || !Number.isInteger(v) || v < min || v > max)
          issues.push({ path: at, message: `must be an integer port ${min}..${max}` });
        else out[o.key] = v;
        break;
      }
      case 'enum':
        if (typeof v !== 'string' || !o.values.includes(v) || !SAFE_OPTION_VALUE_RE.test(v))
          issues.push({ path: at, message: `must be one of ${o.values.join(', ')}` });
        else out[o.key] = v;
        break;
      case 'string':
        if (
          typeof v !== 'string' ||
          !SAFE_OPTION_VALUE_RE.test(v) ||
          !new RegExp(o.pattern).test(v)
        )
          issues.push({ path: at, message: `must match ${o.pattern}` });
        else out[o.key] = v;
        break;
    }
  }
  return issues.length ? { ok: false, issues } : { ok: true, values: out };
}

/** Effective ports of a manifest for an option set (port options override). */
export function effectivePluginPorts(
  m: Pick<PluginManifest, 'ports'>,
  options: PluginOptionValues,
): Array<{ port: number; proto: 'tcp' | 'udp'; bind: 'localhost' | 'private' | 'any' }> {
  return m.ports.map((p) => {
    const o = p.optionKey !== undefined ? options[p.optionKey] : undefined;
    const bindOpt = options.bind;
    const bind =
      bindOpt === 'localhost' || bindOpt === 'private' || bindOpt === 'any' ? bindOpt : p.bind;
    return { port: typeof o === 'number' ? o : p.port, proto: p.proto, bind };
  });
}

// ---------------------------------------------------------------- canonical JSON + signatures

function stableSortValue(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(stableSortValue);
  if (v && typeof v === 'object') {
    const out: Record<string, unknown> = {};
    for (const k of Object.keys(v as Record<string, unknown>).sort()) {
      const x = (v as Record<string, unknown>)[k];
      if (x !== undefined) out[k] = stableSortValue(x);
    }
    return out;
  }
  return v;
}

/**
 * Canonical manifest bytes: sorted keys, no whitespace, `undefined` dropped (JSON.stringify).
 * scripts/catalog/sign.mjs implements the SAME function; the ed25519 signature (`<id>.json.sig`,
 * base64) covers the UTF-8 bytes of this string.
 */
export function canonicalManifestJson(v: unknown): string {
  return JSON.stringify(stableSortValue(v));
}

export const CATALOG_TRUST_ERRORS = [
  'NO_TRUSTED_KEYS',
  'SIGNATURE_MISSING',
  'SIGNATURE_INVALID',
  'MANIFEST_INVALID',
  'MANIFEST_UNREADABLE',
  'ID_MISMATCH',
  'DUPLICATE_ID',
] as const;
export type CatalogTrustError = (typeof CATALOG_TRUST_ERRORS)[number];

// ---------------------------------------------------------------- findings + errors

export const PLUGIN_BLOCKING_FINDINGS = [
  'UNSUPPORTED_OS',
  'ADAPTER_MISSING',
  'UNTRUSTED_SOURCE',
  'PACKAGE_CONFLICT',
  'PORT_IN_USE',
  'DISK_LOW',
  'DEPENDENCY_MISSING',
  'ALREADY_INSTALLED',
  /** uninstall / restart / update / verify of a plugin that is not installed (Center) */
  'NOT_INSTALLED',
  /** the agent refused an option (re-validation) */
  'INVALID_OPTION',
  /** the agent preflight job failed / expired */
  'PREFLIGHT_FAILED',
  /** another operation of this plugin is in flight on the server (Center) */
  'OPERATION_IN_PROGRESS',
  /** the installation needs manual recovery first (Center) */
  'REQUIRES_MANUAL_RECOVERY',
] as const;
export const PLUGIN_WARNING_FINDINGS = ['SERVICE_EXISTS', 'PUBLIC_BIND'] as const;
export const PLUGIN_FINDING_CODES = [
  ...PLUGIN_BLOCKING_FINDINGS,
  ...PLUGIN_WARNING_FINDINGS,
] as const;
export type PluginFindingCode = (typeof PLUGIN_FINDING_CODES)[number];

export const pluginFindingSchema = z
  .object({
    code: z.string().regex(/^[A-Z][A-Z0-9_]{0,63}$/),
    severity: z.enum(['blocking', 'warning', 'info']),
    message: z.string().max(1000),
    detail: z.unknown().optional(),
  })
  .strip();
export type PluginFinding = z.infer<typeof pluginFindingSchema>;

/**
 * P12 error codes merged into ERROR_CODES (DISK_LOW, PREFLIGHT_FAILED, PLAN_STALE and
 * SELF_APPROVAL_FORBIDDEN already exist there and are reused).
 */
export const PLUGIN_ERROR_CODES = {
  PLUGIN_UNTRUSTED: 'PLUGIN_UNTRUSTED',
  PLUGIN_UNSUPPORTED: 'PLUGIN_UNSUPPORTED',
  ADAPTER_MISSING: 'ADAPTER_MISSING',
  UNSUPPORTED_OS: 'UNSUPPORTED_OS',
  UNTRUSTED_SOURCE: 'UNTRUSTED_SOURCE',
  PACKAGE_CONFLICT: 'PACKAGE_CONFLICT',
  PORT_IN_USE: 'PORT_IN_USE',
  DEPENDENCY_MISSING: 'DEPENDENCY_MISSING',
  ALREADY_INSTALLED: 'ALREADY_INSTALLED',
  VERIFY_FAILED: 'VERIFY_FAILED',
  REQUIRES_MANUAL_RECOVERY: 'REQUIRES_MANUAL_RECOVERY',
  RUNTIME_IN_USE: 'RUNTIME_IN_USE',
  INVALID_OPTION: 'INVALID_OPTION',
  /** plan / operation / database state does not allow this action (409) */
  PLUGIN_STATE_INVALID: 'PLUGIN_STATE_INVALID',
  /** a managed database still exists on the instance being removed (409) */
  DATABASE_IN_USE: 'DATABASE_IN_USE',
} as const;

// ---------------------------------------------------------------- agent facts

export const agentPluginFactSchema = z
  .object({
    id: pluginIdSchema,
    adapter: z.string().regex(ADAPTER_ID_RE).optional(),
    version: z.string().max(64).nullish(),
    /** app-scoped slot (nodejs-app version); absent for host plugins */
    slot: z.string().max(64).nullish(),
    packages: z
      .preprocess(
        (v) => (v === null ? [] : v),
        z.array(
          z
            .object({
              name: z.string().regex(DEB_PACKAGE_RE),
              version: z.string().max(128).nullish(),
              installed: z.boolean(),
            })
            .strip(),
        ),
      )
      .default([]),
    services: z
      .preprocess(
        (v) => (v === null ? [] : v),
        z.array(z.object({ unit: z.string().regex(PLUGIN_UNIT_RE), active: z.boolean() }).strip()),
      )
      .default([]),
  })
  .strip();
export type AgentPluginFact = z.infer<typeof agentPluginFactSchema>;

const nullList = <T extends z.ZodTypeAny>(s: T, max: number) =>
  z.preprocess((v) => (v === null ? [] : v), z.array(s).max(max)).default([]);

export const agentRuntimeFactsSchema = z
  .object({
    php: nullList(
      z
        .object({
          version: z.string().max(32),
          fpm: z
            .object({
              unit: z.string().max(128),
              active: z.boolean(),
              pools: nullList(z.string().max(128), 50),
            })
            .strip()
            .nullish(),
          extensions: nullList(z.string().max(64), 200),
        })
        .strip(),
      10,
    ),
    node: nullList(
      z
        .object({
          version: z.string().max(32),
          path: z.string().max(300),
          scope: z.enum(['system', 'app']),
        })
        .strip(),
      20,
    ),
    python: nullList(
      z.object({ version: z.string().max(32), path: z.string().max(300) }).strip(),
      10,
    ),
    docker: z
      .object({
        engine: z.string().max(64).nullish(),
        compose: z.string().max(64).nullish(),
        active: z.boolean(),
      })
      .strip()
      .nullish(),
  })
  .strip();
export type AgentRuntimeFacts = z.infer<typeof agentRuntimeFactsSchema>;

export const agentDatabaseFactSchema = z
  .object({
    engine: z.literal('postgresql'),
    version: z.string().max(32),
    port: z.number().int().min(1).max(65535),
    listen: nullList(z.string().max(64), 20),
    active: z.boolean(),
  })
  .strip();
export type AgentDatabaseFact = z.infer<typeof agentDatabaseFactSchema>;

/** Heartbeat additions (each `undefined` = not reported → kept; malformed → ignored). */
export const heartbeatPluginFieldsSchema = z.object({
  adapters: z
    .preprocess((v) => (v === null ? [] : v), z.array(z.string().regex(ADAPTER_ID_RE)).max(64))
    .optional()
    .catch(undefined),
  plugins: nullList(agentPluginFactSchema, 64).optional().catch(undefined),
  runtimes: agentRuntimeFactsSchema.nullish().catch(undefined),
  databases: nullList(agentDatabaseFactSchema, 16).optional().catch(undefined),
});

/** Stored facts (`servers.plugin_facts`). */
export interface ServerPluginFacts {
  adapters: string[] | null;
  plugins: AgentPluginFact[] | null;
  runtimes: AgentRuntimeFacts | null;
  databases: AgentDatabaseFact[] | null;
  reportedAt: string;
}

// ---------------------------------------------------------------- agent jobs (params + results)

export const pluginOptionValuesSchema = z
  .record(
    z.string().regex(PLUGIN_OPTION_KEY_RE),
    z.union([
      z.string().regex(SAFE_OPTION_VALUE_RE),
      z.number().int().min(0).max(65535),
      z.boolean(),
    ]),
  )
  .refine((r) => Object.keys(r).length <= 30, 'too many options');

const artifactsParam = z
  .object({ amd64: pluginArtifactSchema.optional(), arm64: pluginArtifactSchema.optional() })
  .strict();

const pluginJobCommon = {
  pluginId: pluginIdSchema,
  adapter: z.enum(KNOWN_PLUGIN_ADAPTERS),
  versionId: z.string().regex(PLUGIN_VERSION_ID_RE),
  options: pluginOptionValuesSchema,
  /** url + sha256 per arch, copied from the SIGNED manifest (nodejs-app only) */
  artifacts: artifactsParam.optional(),
};

/** Read-only preflight (the agent never trusts the Center for package names). */
export const pluginPreflightParams = z
  .object({
    planId: z.string().uuid(),
    targetId: z.string().uuid(),
    action: z.enum(PLUGIN_ACTIONS),
    ...pluginJobCommon,
    /** manifest ports for PORT_IN_USE (effective, option overrides applied) */
    ports: z
      .array(
        z
          .object({ port: z.number().int().min(1).max(65535), proto: z.enum(['tcp', 'udp']) })
          .strict(),
      )
      .max(20),
    conflicts: z.object({ packages: z.array(z.string().regex(DEB_PACKAGE_RE)).max(50) }).strict(),
    services: z.array(z.string().regex(PLUGIN_UNIT_RE)).max(10),
    minFreeBytes: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER),
  })
  .strict();
export type PluginPreflightParams = z.infer<typeof pluginPreflightParams>;

/** install / uninstall / update / restart / verify share one shape. */
export const pluginOperationParams = z
  .object({
    operationId: z.string().uuid(),
    ...pluginJobCommon,
    services: z.array(z.string().regex(PLUGIN_UNIT_RE)).max(10),
  })
  .strict();
export type PluginOperationParams = z.infer<typeof pluginOperationParams>;

export const pluginPreflightResultSchema = z
  .object({
    ok: z.boolean(),
    findings: nullList(pluginFindingSchema, 50),
  })
  .strip();
export type PluginPreflightResult = z.infer<typeof pluginPreflightResultSchema>;

export const PLUGIN_RESULT_STATUSES = [
  'installed',
  'rolled_back',
  'requires_manual_recovery',
  'uninstalled',
  'restarted',
  'verified',
  'verify_failed',
  'updated',
  'failed',
] as const;
export type PluginResultStatus = (typeof PLUGIN_RESULT_STATUSES)[number];

export const pluginVerifySchema = z
  .object({
    ok: z.boolean(),
    checks: nullList(
      z
        .object({
          name: z.string().max(120),
          ok: z.boolean(),
          detail: z.string().max(1000).nullish(),
        })
        .strip(),
      50,
    ),
  })
  .strip();
export type PluginVerify = z.infer<typeof pluginVerifySchema>;

export const pluginOperationResultSchema = z
  .object({
    status: z.enum(PLUGIN_RESULT_STATUSES),
    version: z.string().max(64).nullish(),
    packagesInstalled: nullList(z.string().regex(DEB_PACKAGE_RE), 100),
    services: nullList(
      z.object({ unit: z.string().regex(PLUGIN_UNIT_RE), active: z.boolean() }).strip(),
      20,
    ),
    verify: pluginVerifySchema.nullish(),
    recovery: nullList(z.string().max(1000), 20).optional(),
    /** postgresql adapter: the instance it installed */
    database: z
      .object({
        engine: z.literal('postgresql'),
        version: z.string().max(32),
        port: z.number().int().min(1).max(65535),
        bind: z.enum(['localhost', 'private']),
        listen: nullList(z.string().max(64), 10),
      })
      .strip()
      .nullish(),
  })
  .strip();
export type PluginOperationResult = z.infer<typeof pluginOperationResultSchema>;

// ---- databases (P12-05)

/** Database / role names: lowercase identifier, never a reserved name. */
export const DB_IDENT_RE = /^[a-z][a-z0-9_]{0,62}$/;
export const RESERVED_DB_NAMES = ['postgres', 'template0', 'template1'] as const;
export const dbIdentSchema = z
  .string()
  .regex(DB_IDENT_RE)
  .refine((n) => !(RESERVED_DB_NAMES as readonly string[]).includes(n), 'reserved name')
  .refine((n) => !n.startsWith('pg_') && !n.startsWith('ppanel_'), 'reserved prefix');
/** Generated by the Center (base64url, 32 random bytes → 43 chars). */
export const DB_PASSWORD_RE = /^[A-Za-z0-9_-]{32,128}$/;

export const dbPostgresStatusParams = z.object({ instanceId: z.string().uuid() }).strict();
export const dbPostgresCreateParams = z
  .object({
    operationId: z.string().uuid(),
    instanceId: z.string().uuid(),
    database: dbIdentSchema,
    role: dbIdentSchema,
    /** delivered via stdin to psql by the agent; redacted in job storage, audit and logs */
    password: z.string().regex(DB_PASSWORD_RE),
  })
  .strict();
export const dbPostgresRotateParams = z
  .object({
    operationId: z.string().uuid(),
    instanceId: z.string().uuid(),
    role: dbIdentSchema,
    password: z.string().regex(DB_PASSWORD_RE),
  })
  .strict();
export const dbPostgresDropParams = z
  .object({
    operationId: z.string().uuid(),
    instanceId: z.string().uuid(),
    database: dbIdentSchema,
    role: dbIdentSchema,
    dropRole: z.boolean(),
  })
  .strict();

export const dbPostgresResultSchema = z
  .object({
    status: z.enum(['created', 'rotated', 'dropped', 'failed']),
    database: z.string().max(63).nullish(),
    role: z.string().max(63).nullish(),
    message: z.string().max(1000).nullish(),
  })
  .strip();

export const dbPostgresStatusResultSchema = z
  .object({
    service: z
      .object({ unit: z.string().max(128), active: z.boolean() })
      .strip()
      .nullish(),
    version: z.string().max(32).nullish(),
    listen: nullList(z.string().max(64), 20),
    databases: nullList(
      z.object({ name: z.string().max(63), owner: z.string().max(63) }).strip(),
      500,
    ),
    roles: nullList(
      z.object({ name: z.string().max(63), superuser: z.boolean(), createdb: z.boolean() }).strip(),
      500,
    ),
  })
  .strip();

/**
 * Job params that carry a secret: stored encrypted (`jobs.secret_params_enc`), replaced by
 * `[REDACTED]` in `jobs.params`, audit and logs; merged back only into the agent's task grant.
 */
export const JOB_SECRET_PARAMS: Readonly<Record<string, readonly string[]>> = {
  'db.postgres.create': ['password'],
  'db.postgres.rotate': ['password'],
};

// ---------------------------------------------------------------- API: catalog

export type PluginTrust = 'trusted' | 'untrusted';

export interface PluginCatalogEntry {
  id: string;
  name: string;
  summary: string;
  category: PluginCategory | null;
  publisher: string | null;
  support: PluginSupport;
  adapter: string | null;
  scope: PluginScope | null;
  risk: PluginRisk | null;
  versions: Array<{ id: string; label: string | null; default: boolean }>;
  actions: PluginAction[];
  trust: PluginTrust;
  trustError?: CatalogTrustError;
  /** human detail of trustError (schema issue / file problem) */
  trustDetail?: string;
  /** trusted && verified && adapter known */
  installable: boolean;
  /** why not installable (PLUGIN_UNTRUSTED | PLUGIN_UNSUPPORTED | ADAPTER_MISSING) */
  notInstallableReason: 'PLUGIN_UNTRUSTED' | 'PLUGIN_UNSUPPORTED' | 'ADAPTER_MISSING' | null;
  manifestSha256: string | null;
  installedOn: number;
  /** supported OS / versions / arches (manifest `os`; [] when the manifest is invalid) */
  os: PluginManifest['os'];
  /** visible servers whose installation is rolled_back / requires_manual_recovery / verify_failed / drifted */
  attentionOn: number;
}

export const PLUGIN_INSTALLATION_STATES = [
  'installing',
  'installed',
  'verify_failed',
  'rolled_back',
  'requires_manual_recovery',
  'uninstalling',
  'uninstalled',
  'failed',
] as const;
export type PluginInstallationState = (typeof PLUGIN_INSTALLATION_STATES)[number];

export const PLUGIN_OPERATION_STATUSES = [
  'queued',
  'running',
  'succeeded',
  'failed',
  'rolled_back',
  'requires_manual_recovery',
] as const;
export type PluginOperationStatus = (typeof PLUGIN_OPERATION_STATUSES)[number];

export interface PluginOperationView {
  id: string;
  planId: string | null;
  serverId: string;
  serverName: string | null;
  pluginId: string;
  action: PluginAction;
  versionId: string;
  status: PluginOperationStatus;
  jobId: string | null;
  result: PluginOperationResult | null;
  error: { code: string; message?: string } | null;
  recovery: string[];
  createdBy: string | null;
  createdByLabel: string | null;
  createdAt: string;
  finishedAt: string | null;
}

export interface PluginInstallationView {
  id: string;
  serverId: string;
  serverName: string | null;
  pluginId: string;
  slot: string;
  versionId: string;
  adapter: string;
  scope: PluginScope;
  options: PluginOptionValues;
  state: PluginInstallationState;
  packagesInstalled: string[];
  services: Array<{ unit: string; active: boolean }>;
  verify: PluginVerify | null;
  recovery: string[];
  drift: boolean;
  driftDetail: Array<{
    kind: 'plugin_missing' | 'package_missing' | 'service_inactive';
    ref: string;
  }>;
  driftCheckedAt: string | null;
  lastOperation: PluginOperationView | null;
  installedAt: string | null;
  updatedAt: string;
}

export interface PluginServerState {
  serverId: string;
  serverName: string;
  environment: string;
  /** null = the agent did not report its adapters yet */
  adapterAvailable: boolean | null;
  installations: PluginInstallationView[];
}

/** Open plan of a plugin (approver inbox on GET /plugins/:id). */
export interface PluginPlanSummary {
  planId: string;
  action: PluginAction;
  versionId: string;
  status: 'awaiting_approval' | 'ready';
  approvalRequired: boolean;
  approvalReasons: Array<'production' | 'high_risk'>;
  serverIds: string[];
  createdBy: string;
  createdByLabel: string | null;
  createdAt: string;
  expiresAt: string;
  allowedActions: PluginPlanAction[];
}

export interface PluginDetail extends PluginCatalogEntry {
  manifest: PluginManifest | null;
  servers: PluginServerState[];
  /** open plans (awaiting_approval | ready, not expired) whose every target is visible */
  plans: PluginPlanSummary[];
}

export interface ServerPluginsView {
  serverId: string;
  adapters: string[] | null;
  factsReportedAt: string | null;
  installations: PluginInstallationView[];
}

// ---------------------------------------------------------------- API: plans

export const createPluginPlanSchema = z
  .object({
    serverIds: z.array(z.string().uuid()).min(1).max(50).refine(uniq, 'serverIds must be unique'),
    action: z.enum(PLUGIN_ACTIONS).default('install'),
    versionId: z.string().max(64).optional(),
    /** validated strictly against the manifest (422 INVALID_OPTION) */
    options: z.record(z.string().max(64), z.unknown()).default({}),
  })
  .strict();
export type CreatePluginPlanInput = z.infer<typeof createPluginPlanSchema>;

export const approvePluginPlanSchema = z
  .object({ planHash: z.string().regex(PLUGIN_SHA256_RE).optional() })
  .strict();
export const executePluginPlanSchema = z
  .object({
    planHash: z.string().regex(PLUGIN_SHA256_RE).optional(),
    /**
     * Warning finding codes (e.g. PUBLIC_BIND, SERVICE_EXISTS) the operator accepts, per plan.
     * Executing with an unacknowledged warning → 422 RISK_NOT_ACKNOWLEDGED `details.missing`.
     */
    acknowledgedWarnings: z
      .array(z.string().regex(/^[A-Z][A-Z0-9_]{0,63}$/))
      .max(50)
      .default([]),
  })
  .strict();
export type ExecutePluginPlanInput = z.infer<typeof executePluginPlanSchema>;

export const PLUGIN_PLAN_STATUSES = [
  'preflighting',
  'blocked',
  'awaiting_approval',
  'ready',
  'executing',
  'completed',
  'partially_failed',
  'failed',
  'stale',
] as const;
export type PluginPlanStatus = (typeof PLUGIN_PLAN_STATUSES)[number];
export type PluginPlanTargetStatus = 'preflighting' | 'ok' | 'blocked';
export type PluginPlanAction = 'approve' | 'execute';

export interface PluginImpactItem {
  applicationId: string;
  name: string;
  kind: string;
  /** recorded runtime binding, null = unknown (may still use the host runtime) */
  binding: { runtime: string; version: string; scope: 'app' | 'system' } | null;
}

export interface PluginPlanTargetView {
  serverId: string;
  serverName: string | null;
  environment: string | null;
  status: PluginPlanTargetStatus;
  preflight: { ok: boolean; done: boolean; findings: PluginFinding[] };
  actions: string[];
  /** host-wide runtime changes: every application on the server that may use it */
  impact: PluginImpactItem[];
  operationId: string | null;
}

export interface PluginPlanView {
  planId: string;
  pluginId: string;
  pluginName: string;
  action: PluginAction;
  versionId: string;
  options: PluginOptionValues;
  status: PluginPlanStatus;
  risk: PluginRisk;
  manifestSha256: string;
  planHash: string | null;
  approvalRequired: boolean;
  approvalReasons: Array<'production' | 'high_risk'>;
  approvedBy: string | null;
  approvedByLabel: string | null;
  approvedAt: string | null;
  createdBy: string;
  createdByLabel: string | null;
  createdAt: string;
  expiresAt: string;
  targets: PluginPlanTargetView[];
  allowedActions: PluginPlanAction[];
}

// ---------------------------------------------------------------- API: runtimes

export const RUNTIME_KINDS = ['node', 'php'] as const;
export const runtimeBindingSchema = z
  .object({
    runtime: z.enum(RUNTIME_KINDS),
    version: z.string().regex(PLUGIN_VERSION_ID_RE),
    scope: z.enum(['app', 'system']),
  })
  .strict();
export type RuntimeBindingInput = z.infer<typeof runtimeBindingSchema>;

export interface RuntimeBindingView {
  id: string;
  applicationId: string;
  applicationName: string | null;
  serverId: string;
  runtime: (typeof RUNTIME_KINDS)[number];
  version: string;
  scope: 'app' | 'system';
  /** the plugin installation that provides it (null = host runtime not managed by pPanel) */
  providedBy: { installationId: string; pluginId: string } | null;
  updatedAt: string;
}

export interface ServerRuntimesView {
  serverId: string;
  factsReportedAt: string | null;
  php: Array<AgentRuntimeFacts['php'][number] & { managedBy: string | null }>;
  node: Array<
    AgentRuntimeFacts['node'][number] & {
      managedBy: string | null;
      boundApplications: Array<{ id: string; name: string }>;
    }
  >;
  python: AgentRuntimeFacts['python'];
  docker: AgentRuntimeFacts['docker'] | null;
  bindings: RuntimeBindingView[];
  /** applications affected by a host-wide runtime change on this server */
  hostWideImpact: PluginImpactItem[];
}

// ---------------------------------------------------------------- API: databases

export const DATABASE_INSTANCE_STATUSES = ['active', 'inactive', 'removed'] as const;
export const MANAGED_DATABASE_STATUSES = [
  'creating',
  'ready',
  'failed',
  'dropping',
  'dropped',
] as const;
export type ManagedDatabaseStatus = (typeof MANAGED_DATABASE_STATUSES)[number];
export const DATABASE_OPERATION_KINDS = ['create', 'rotate', 'drop'] as const;
export type DatabaseOperationKind = (typeof DATABASE_OPERATION_KINDS)[number];
export const DATABASE_OPERATION_STATUSES = [
  'awaiting_approval',
  'queued',
  'running',
  'succeeded',
  'failed',
] as const;
export type DatabaseOperationStatus = (typeof DATABASE_OPERATION_STATUSES)[number];

export const createManagedDatabaseSchema = z
  .object({
    name: dbIdentSchema,
    /** defaults to `name` */
    ownerRole: dbIdentSchema.optional(),
    /** optional P4 secret reference: the password is written as this app's secret `envKey` */
    applicationId: z.string().uuid().optional(),
    envKey: z
      .string()
      .regex(/^[A-Z_][A-Z0-9_]{0,63}$/)
      .optional(),
  })
  .strict()
  .refine((v) => (v.applicationId === undefined) === (v.envKey === undefined), {
    message: 'applicationId and envKey go together',
    path: ['envKey'],
  });
export type CreateManagedDatabaseInput = z.infer<typeof createManagedDatabaseSchema>;

export const rotateManagedDatabaseSchema = z.object({}).strict();
export const dropManagedDatabaseSchema = z
  .object({
    /** must equal the database name (typed confirmation) */
    confirm: z.string().max(63),
    dropRole: z.boolean().default(true),
  })
  .strict();
export type DropManagedDatabaseInput = z.infer<typeof dropManagedDatabaseSchema>;
export const approveDatabaseOperationSchema = z
  .object({ planHash: z.string().regex(PLUGIN_SHA256_RE).optional() })
  .strict();

export interface DatabaseInstanceView {
  id: string;
  serverId: string;
  serverName: string | null;
  engine: 'postgresql';
  version: string;
  port: number;
  bind: 'localhost' | 'private';
  listenAddress: string;
  status: (typeof DATABASE_INSTANCE_STATUSES)[number];
  pluginInstallationId: string | null;
  databases: number;
  createdAt: string;
}

export interface DatabaseOperationView {
  id: string;
  kind: DatabaseOperationKind;
  instanceId: string;
  managedDatabaseId: string | null;
  status: DatabaseOperationStatus;
  planHash: string;
  approvalRequired: boolean;
  approvedBy: string | null;
  approvedByLabel: string | null;
  createdBy: string;
  createdByLabel: string | null;
  jobId: string | null;
  error: { code: string; message?: string } | null;
  createdAt: string;
  finishedAt: string | null;
  allowedActions: Array<'approve'>;
}

export interface ManagedDatabaseView {
  id: string;
  instanceId: string;
  serverId: string;
  name: string;
  ownerRole: string;
  status: ManagedDatabaseStatus;
  /** reference only — the password is never returned by any API */
  credential: { id: string; role: string; rotatedAt: string | null; rotationPending: boolean };
  applicationBinding: { applicationId: string; envKey: string } | null;
  backupPolicyId: string | null;
  createdBy: string;
  createdByLabel: string | null;
  createdAt: string;
  pendingOperation: DatabaseOperationView | null;
  /** latest non-safety run of the linked P6 backup policy */
  lastBackup: { runId: string; status: string; at: string } | null;
}

export interface ServerDatabasesView {
  serverId: string;
  instances: Array<DatabaseInstanceView & { managedDatabases: ManagedDatabaseView[] }>;
}

/** POST /database-instances/:id/databases and /managed-databases/:id/rotate|drop → 202. */
export interface DatabaseOperationAccepted {
  operation: DatabaseOperationView;
  database: ManagedDatabaseView;
}
