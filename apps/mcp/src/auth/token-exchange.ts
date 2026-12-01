import {
  CENTER_API_AUDIENCE,
  MCP_DISCOVERY_TOOL,
  OAUTH_ACCESS_TOKEN_TYPE,
  OAUTH_GRANT_TYPES,
} from '@ppanel/shared-contracts';
import type { McpConfig } from '../config';
import type { Logger } from '../logger';
import type { AuthServerMetadataResolver, FetchLike } from './as-metadata';
import { AuthError, type McpPrincipal } from './verifier';

export const TOKEN_EXCHANGE_GRANT = OAUTH_GRANT_TYPES.TOKEN_EXCHANGE;
export const ACCESS_TOKEN_TYPE = OAUTH_ACCESS_TOKEN_TYPE;
export const CENTER_AUDIENCE = CENTER_API_AUDIENCE;
export const DISCOVERY_TOOL = MCP_DISCOVERY_TOOL;

export interface ExchangeRequest {
  /** tool name, or `_discovery` for initialize / tools/list / the HTTP gate */
  tool: string;
  sessionId?: string;
  correlationId: string;
  idempotencyKey?: string;
  /** redacted tool arguments (recorded by the Center on the invocation) */
  input?: unknown;
}

/** The Center refused the exchange for this tool (not an authentication failure). */
export class ExchangeDenied extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

export interface CenterToken {
  accessToken: string;
  /** ms since epoch after which the MCP server stops reusing it */
  reuseUntil: number;
}

/**
 * RFC 8693 token exchange: the client's MCP token is never forwarded to the Center. For each request the MCP
 * server exchanges it (authenticating with its own service credential) for a short Center token
 * (aud = center-api, sub = the MCP client, act = the MCP server). The Center re-checks client status, scopes and
 * policy there and on every call made with the result.
 *
 * Every tool call gets its own exchange (the Center binds the exchanged token to the tool and records the
 * invocation there, including FORBIDDEN_TOOL denials). Only the `_discovery` token (HTTP gate, initialize,
 * tools/list) is reused, for at most `PPANEL_MCP_EXCHANGE_CACHE_SEC` (default 15 s), never past its own
 * `expires_in` (minus 5 s) or the subject token's `exp`; keyed by the subject token's `jti` (+ session).
 */
export class TokenExchanger {
  private readonly cache = new Map<string, CenterToken>();
  private readonly inflight = new Map<string, Promise<CenterToken>>();

  constructor(
    private readonly config: McpConfig,
    private readonly metadata: AuthServerMetadataResolver,
    private readonly logger: Logger,
    private readonly fetchImpl: FetchLike = fetch,
  ) {}

  async exchange(
    principal: McpPrincipal,
    subjectToken: string,
    req: ExchangeRequest,
  ): Promise<CenterToken> {
    if (req.tool !== DISCOVERY_TOOL) return this.doExchange(principal, subjectToken, req, false);
    const key = `${principal.jti}|${req.sessionId ?? ''}`;
    const now = Date.now();
    const hit = this.cache.get(key);
    if (hit && hit.reuseUntil > now) return hit;
    if (hit) this.cache.delete(key);
    const pending = this.inflight.get(key);
    if (pending) return pending;
    const p = this.doExchange(principal, subjectToken, req, true)
      .then((t) => {
        if (t.reuseUntil > Date.now()) this.cache.set(key, t);
        this.sweep(Date.now());
        return t;
      })
      .finally(() => this.inflight.delete(key));
    this.inflight.set(key, p);
    return p;
  }

  /** Drop cached discovery exchanges of a token (the Center rejected one: client disabled, token revoked). */
  invalidate(jti: string): void {
    for (const k of this.cache.keys()) if (k.startsWith(`${jti}|`)) this.cache.delete(k);
  }

  get size(): number {
    return this.cache.size;
  }

  private async doExchange(
    principal: McpPrincipal,
    subjectToken: string,
    req: ExchangeRequest,
    cacheable: boolean,
  ): Promise<CenterToken> {
    const requestId = req.correlationId;
    let meta;
    try {
      meta = await this.metadata.get();
    } catch {
      throw new AuthError('temporarily_unavailable', 'authorization server unavailable');
    }
    const form = new URLSearchParams({
      grant_type: TOKEN_EXCHANGE_GRANT,
      subject_token: subjectToken,
      subject_token_type: ACCESS_TOKEN_TYPE,
      requested_token_type: ACCESS_TOKEN_TYPE,
      audience: CENTER_AUDIENCE,
      tool: req.tool,
      correlation_id: req.correlationId,
    });
    if (req.sessionId) form.set('session_id', req.sessionId);
    if (req.idempotencyKey) form.set('idempotency_key', req.idempotencyKey);
    if (req.input !== undefined) {
      const input = JSON.stringify(req.input);
      if (input.length <= 16_384) form.set('input', input);
    }
    const basic = Buffer.from(
      `${encodeURIComponent(this.config.serviceClientId)}:${encodeURIComponent(this.config.serviceSecret)}`,
    ).toString('base64');
    let res: Response;
    try {
      res = await this.fetchImpl(meta.tokenEndpoint, {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          accept: 'application/json',
          authorization: `Basic ${basic}`,
          'x-request-id': requestId,
        },
        body: form.toString(),
        signal: AbortSignal.timeout(this.config.centerTimeoutMs),
      });
    } catch (err) {
      this.logger.warn('token exchange unreachable', {
        requestId,
        clientId: principal.clientId,
        error: (err as Error).message,
      });
      throw new AuthError('temporarily_unavailable', 'authorization server unavailable');
    }
    let body: Record<string, unknown> = {};
    try {
      body = (await res.json()) as Record<string, unknown>;
    } catch {
      body = {};
    }
    if (!res.ok) {
      const oauthError = typeof body.error === 'string' ? body.error : `http_${res.status}`;
      if (
        res.status === 401 ||
        oauthError === 'invalid_client' ||
        oauthError === 'unauthorized_client'
      ) {
        // The MCP server's own credential was refused: an operator problem, not the caller's.
        this.logger.error('token exchange refused the MCP service credential', {
          requestId,
          status: res.status,
          oauthError,
        });
        throw new AuthError('temporarily_unavailable', 'token exchange unavailable');
      }
      if (res.status >= 500 || res.status === 429) {
        throw new AuthError('temporarily_unavailable', 'token exchange unavailable');
      }
      const code = typeof body.code === 'string' ? body.code : oauthError;
      if (
        req.tool !== DISCOVERY_TOOL &&
        (res.status === 403 || ['access_denied', 'invalid_scope', 'FORBIDDEN_TOOL'].includes(code))
      ) {
        // The token is fine, this tool is outside its effective rights (the Center audited the denial).
        throw new ExchangeDenied(
          code === 'access_denied' || code === 'invalid_scope' ? 'FORBIDDEN_TOOL' : code,
          describeExchangeDenial(oauthError, body),
        );
      }
      this.logger.info('token exchange denied', {
        requestId,
        clientId: principal.clientId,
        tokenJti: principal.jti,
        oauthError,
      });
      // invalid_grant / invalid_target / access_denied: revoked token, disabled client, owner gone, …
      throw new AuthError('invalid_token', describeExchangeDenial(oauthError, body));
    }
    const accessToken = typeof body.access_token === 'string' ? body.access_token : '';
    const expiresIn = typeof body.expires_in === 'number' ? body.expires_in : 60;
    if (!accessToken)
      throw new AuthError('temporarily_unavailable', 'token exchange returned no token');
    const now = Date.now();
    const reuseUntil = Math.min(
      now + this.config.exchangeCacheSec * 1000,
      now + Math.max(0, expiresIn - 5) * 1000,
      principal.exp * 1000,
    );
    return { accessToken, reuseUntil: cacheable ? reuseUntil : 0 };
  }

  private sweep(now: number): void {
    if (this.cache.size < 500) return;
    for (const [k, v] of this.cache) if (v.reuseUntil <= now) this.cache.delete(k);
  }
}

function describeExchangeDenial(code: string, body: Record<string, unknown>): string {
  const desc =
    typeof body.error_description === 'string' ? body.error_description.slice(0, 200) : '';
  return desc ? `token rejected by the authorization server: ${desc}` : `token rejected (${code})`;
}
