import { z } from 'zod';

/**
 * Runtime configuration (env only). Secrets (`PPANEL_MCP_SERVICE_SECRET`) are read once and never logged.
 */
const csv = z
  .string()
  .optional()
  .transform((v) =>
    (v ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter((s) => s.length > 0),
  );

const intFrom = (def: number, min: number, max: number) =>
  z.coerce.number().int().min(min).max(max).optional().default(def);

const EnvSchema = z.object({
  PPANEL_MCP_HOST: z.string().optional().default('127.0.0.1'),
  PPANEL_MCP_PORT: intFrom(4200, 1, 65535),
  /** The canonical resource identifier of this MCP server (RFC 8707 / RFC 9728), e.g. http://localhost:4200/mcp */
  PPANEL_MCP_RESOURCE_URL: z.string().url().optional(),
  /** Center API base (origin), e.g. http://localhost:4000 — routes are under /api/v1. */
  PPANEL_CENTER_URL: z.string().url().optional().default('http://localhost:4000'),
  /** The MCP server's own credential for the token exchange (hashed in the Center). */
  PPANEL_MCP_SERVICE_SECRET: z.string().min(16).optional(),
  PPANEL_MCP_SERVICE_CLIENT_ID: z.string().min(1).optional().default('ppanel-mcp-server'),
  PPANEL_MCP_ALLOWED_ORIGINS: csv,
  /** Optional overrides; default: discovered from the Center's RFC 8414 metadata. */
  PPANEL_MCP_ISSUER: z.string().url().optional(),
  PPANEL_MCP_JWKS_URL: z.string().url().optional(),
  PPANEL_MCP_RATE_LIMIT_PER_MIN: intFrom(60, 1, 100000),
  PPANEL_MCP_MUTATION_RATE_LIMIT_PER_MIN: intFrom(10, 1, 100000),
  /** Upper bound for reusing an exchanged Center token (seconds); never beyond its own exp. */
  PPANEL_MCP_EXCHANGE_CACHE_SEC: intFrom(15, 0, 60),
  PPANEL_MCP_SESSION_IDLE_SEC: intFrom(1800, 30, 86400),
  PPANEL_MCP_MAX_SESSIONS_PER_CLIENT: intFrom(20, 1, 1000),
  PPANEL_MCP_CENTER_TIMEOUT_MS: intFrom(20000, 100, 120000),
  LOG_LEVEL: z.enum(['debug', 'info', 'warn', 'error', 'fatal']).optional().default('info'),
});

export interface McpConfig {
  host: string;
  port: number;
  resourceUrl: string;
  centerUrl: string;
  serviceClientId: string;
  serviceSecret: string;
  allowedOrigins: string[];
  issuer?: string;
  jwksUrl?: string;
  rateLimitPerMin: number;
  mutationRateLimitPerMin: number;
  exchangeCacheSec: number;
  sessionIdleSec: number;
  maxSessionsPerClient: number;
  centerTimeoutMs: number;
  logLevel: 'debug' | 'info' | 'warn' | 'error' | 'fatal';
  version: string;
}

export const MCP_VERSION = '0.9.0-rc.4';

export function loadConfig(env: NodeJS.ProcessEnv = process.env): McpConfig {
  const parsed = EnvSchema.safeParse(env);
  if (!parsed.success) {
    // Only variable names and messages; never values.
    const issues = parsed.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; ');
    throw new Error(`invalid MCP configuration: ${issues}`);
  }
  const e = parsed.data;
  if (!e.PPANEL_MCP_SERVICE_SECRET) {
    throw new Error('invalid MCP configuration: PPANEL_MCP_SERVICE_SECRET is required');
  }
  const resourceUrl = e.PPANEL_MCP_RESOURCE_URL ?? `http://localhost:${e.PPANEL_MCP_PORT}/mcp`;
  return {
    host: e.PPANEL_MCP_HOST,
    port: e.PPANEL_MCP_PORT,
    resourceUrl: stripTrailingSlash(resourceUrl),
    centerUrl: stripTrailingSlash(e.PPANEL_CENTER_URL),
    serviceClientId: e.PPANEL_MCP_SERVICE_CLIENT_ID,
    serviceSecret: e.PPANEL_MCP_SERVICE_SECRET,
    allowedOrigins: e.PPANEL_MCP_ALLOWED_ORIGINS.map(stripTrailingSlash),
    issuer: e.PPANEL_MCP_ISSUER,
    jwksUrl: e.PPANEL_MCP_JWKS_URL,
    rateLimitPerMin: e.PPANEL_MCP_RATE_LIMIT_PER_MIN,
    mutationRateLimitPerMin: e.PPANEL_MCP_MUTATION_RATE_LIMIT_PER_MIN,
    exchangeCacheSec: e.PPANEL_MCP_EXCHANGE_CACHE_SEC,
    sessionIdleSec: e.PPANEL_MCP_SESSION_IDLE_SEC,
    maxSessionsPerClient: e.PPANEL_MCP_MAX_SESSIONS_PER_CLIENT,
    centerTimeoutMs: e.PPANEL_MCP_CENTER_TIMEOUT_MS,
    logLevel: e.LOG_LEVEL,
    version: MCP_VERSION,
  };
}

export function stripTrailingSlash(u: string): string {
  return u.length > 1 && u.endsWith('/') ? u.slice(0, -1) : u;
}
