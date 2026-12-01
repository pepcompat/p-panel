import type { McpConfig } from '../config';

/** The subset of the Center's RFC 8414 metadata the MCP server uses. */
export interface AuthServerMetadata {
  issuer: string;
  jwksUri: string;
  tokenEndpoint: string;
  scopesSupported?: string[];
}

export type FetchLike = typeof fetch;

/**
 * Resolves the Center's authorization-server metadata lazily (the Center may start after the MCP server) and
 * caches it. Explicit `PPANEL_MCP_ISSUER` / `PPANEL_MCP_JWKS_URL` override the discovered values.
 */
export class AuthServerMetadataResolver {
  private cached?: AuthServerMetadata;
  private inflight?: Promise<AuthServerMetadata>;
  private failedAt = 0;

  constructor(
    private readonly config: McpConfig,
    private readonly fetchImpl: FetchLike = fetch,
  ) {}

  get current(): AuthServerMetadata | undefined {
    return this.cached;
  }

  async get(): Promise<AuthServerMetadata> {
    if (this.cached) return this.cached;
    if (this.inflight) return this.inflight;
    if (Date.now() - this.failedAt < 2000) {
      throw new Error('authorization server metadata unavailable');
    }
    this.inflight = this.load()
      .then((m) => {
        this.cached = m;
        return m;
      })
      .catch((err: unknown) => {
        this.failedAt = Date.now();
        throw err;
      })
      .finally(() => {
        this.inflight = undefined;
      });
    return this.inflight;
  }

  private async load(): Promise<AuthServerMetadata> {
    const base = this.config.centerUrl;
    const urls = [
      `${base}/.well-known/oauth-authorization-server/api/v1/oauth`,
      `${base}/api/v1/oauth/.well-known/oauth-authorization-server`,
    ];
    let lastErr: unknown;
    for (const url of urls) {
      try {
        const res = await this.fetchImpl(url, {
          headers: { accept: 'application/json' },
          signal: AbortSignal.timeout(this.config.centerTimeoutMs),
        });
        if (!res.ok) {
          lastErr = new Error(`metadata ${res.status}`);
          continue;
        }
        const body = (await res.json()) as Record<string, unknown>;
        const issuer = this.config.issuer ?? str(body.issuer);
        const discoveredJwks = str(body.jwks_uri);
        const jwksUri =
          this.config.jwksUrl ??
          (discoveredJwks ? this.rebase(discoveredJwks, '/api/v1/oauth/jwks') : undefined);
        const tokenEndpoint = str(body.token_endpoint) ?? `${base}/api/v1/oauth/token`;
        if (!issuer || !jwksUri) {
          lastErr = new Error('metadata missing issuer/jwks_uri');
          continue;
        }
        return {
          issuer,
          jwksUri,
          tokenEndpoint: this.rebase(tokenEndpoint, '/api/v1/oauth/token'),
          scopesSupported: Array.isArray(body.scopes_supported)
            ? body.scopes_supported.filter((s): s is string => typeof s === 'string')
            : undefined,
        };
      } catch (err) {
        lastErr = err;
      }
    }
    if (this.config.issuer && this.config.jwksUrl) {
      return {
        issuer: this.config.issuer,
        jwksUri: this.config.jwksUrl,
        tokenEndpoint: `${base}/api/v1/oauth/token`,
      };
    }
    throw lastErr instanceof Error
      ? lastErr
      : new Error('authorization server metadata unavailable');
  }

  /**
   * The issuer advertises public URLs; the MCP server reaches the Center through PPANEL_CENTER_URL
   * (same host in the lab, an internal address in production). Only the paths of the token and JWKS endpoints are used.
   */
  private rebase(u: string, fallbackPath: string): string {
    try {
      const parsed = new URL(u);
      return `${this.config.centerUrl}${parsed.pathname}`;
    } catch {
      return `${this.config.centerUrl}${fallbackPath}`;
    }
  }
}

function str(v: unknown): string | undefined {
  return typeof v === 'string' && v.length > 0 ? v : undefined;
}
