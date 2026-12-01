import { createRemoteJWKSet, errors as joseErrors, jwtVerify, type JWTVerifyGetKey } from 'jose';
import type { McpConfig } from '../config';
import type { AuthServerMetadataResolver } from './as-metadata';

/** The validated MCP access token (never contains the raw token). */
export interface McpPrincipal {
  /** OAuth client id of the MCP client (`client_id`, falls back to `sub`). */
  clientId: string;
  sub: string;
  /** Owner user id (the client can never exceed its owner). */
  owner?: string;
  scopes: string[];
  jti: string;
  /** seconds since epoch */
  exp: number;
  iat?: number;
}

export class AuthError extends Error {
  constructor(
    readonly oauthError: 'invalid_token' | 'insufficient_scope' | 'temporarily_unavailable',
    message: string,
    readonly requiredScope?: string,
  ) {
    super(message);
  }
}

const ALGORITHMS = ['EdDSA', 'ES256'];
/** Contract §2: access tokens live at most 10 min. A longer-lived token is not one the Center issued. */
const MAX_TOKEN_LIFETIME_SEC = 600;
const CLOCK_TOLERANCE_SEC = 5;

/**
 * Validates MCP access tokens locally against the Center's JWKS: signature (EdDSA/ES256 only), `iss`, `aud`
 * (= this MCP resource), `exp`, `nbf`, required claims. Revocation and client status are enforced by the Center at
 * token exchange (every request) — the MCP server never decides those alone.
 */
export class TokenVerifier {
  private jwks?: JWTVerifyGetKey;
  private jwksFor?: string;

  constructor(
    private readonly config: McpConfig,
    private readonly metadata: AuthServerMetadataResolver,
    private readonly jwksFactory: (url: URL) => JWTVerifyGetKey = (url) =>
      createRemoteJWKSet(url, {
        cacheMaxAge: 10 * 60_000,
        cooldownDuration: 30_000,
        timeoutDuration: 5_000,
      }),
  ) {}

  async verify(token: string): Promise<McpPrincipal> {
    if (!token || token.length > 8192 || token.split('.').length !== 3) {
      throw new AuthError('invalid_token', 'malformed access token');
    }
    let meta;
    try {
      meta = await this.metadata.get();
    } catch {
      throw new AuthError('temporarily_unavailable', 'authorization server unavailable');
    }
    if (!this.jwks || this.jwksFor !== meta.jwksUri) {
      this.jwks = this.jwksFactory(new URL(meta.jwksUri));
      this.jwksFor = meta.jwksUri;
    }
    let payload;
    try {
      ({ payload } = await jwtVerify(token, this.jwks, {
        issuer: meta.issuer,
        audience: this.config.resourceUrl,
        algorithms: ALGORITHMS,
        clockTolerance: CLOCK_TOLERANCE_SEC,
        requiredClaims: ['exp', 'iat', 'jti', 'sub'],
      }));
    } catch (err) {
      throw new AuthError('invalid_token', describeJoseError(err));
    }
    const exp = payload.exp as number;
    const iat = payload.iat as number;
    if (exp - iat > MAX_TOKEN_LIFETIME_SEC + CLOCK_TOLERANCE_SEC) {
      throw new AuthError('invalid_token', 'token lifetime exceeds policy');
    }
    if (iat > Date.now() / 1000 + 60) {
      throw new AuthError('invalid_token', 'token issued in the future');
    }
    const sub = String(payload.sub);
    const clientId = typeof payload.client_id === 'string' ? payload.client_id : sub;
    if (clientId !== sub) {
      // Contract §2: sub = client id. A mismatch means this is not an MCP client token.
      throw new AuthError('invalid_token', 'token subject mismatch');
    }
    const scopes =
      typeof payload.scope === 'string'
        ? payload.scope.split(' ').filter((s) => s.length > 0)
        : Array.isArray(payload.scope)
          ? (payload.scope as unknown[]).filter((s): s is string => typeof s === 'string')
          : [];
    return {
      clientId,
      sub,
      owner: typeof payload.owner === 'string' ? payload.owner : undefined,
      scopes: [...new Set(scopes)],
      jti: String(payload.jti),
      exp,
      iat,
    };
  }
}

function describeJoseError(err: unknown): string {
  if (err instanceof joseErrors.JWTExpired) return 'token expired';
  if (err instanceof joseErrors.JWTClaimValidationFailed) {
    if (err.claim === 'aud') return 'token audience mismatch';
    if (err.claim === 'iss') return 'token issuer mismatch';
    if (err.claim === 'nbf') return 'token not yet valid';
    return `token claim invalid: ${err.claim}`;
  }
  if (err instanceof joseErrors.JWSSignatureVerificationFailed) return 'token signature invalid';
  if (err instanceof joseErrors.JWKSNoMatchingKey) return 'token signing key unknown';
  if (err instanceof joseErrors.JOSEAlgNotAllowed) return 'token algorithm not allowed';
  if (err instanceof joseErrors.JWKSTimeout) return 'signing keys unavailable';
  return 'token invalid';
}
