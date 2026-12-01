import { Inject, Injectable, type OnModuleInit } from '@nestjs/common';
import {
  CENTER_API_AUDIENCE,
  ERROR_CODES,
  MCP_ACCESS_TOKEN_TTL_SEC,
  MCP_AUTH_CODE_TTL_SEC,
  MCP_CONSENT_TTL_SEC,
  MCP_DISCOVERY_TOOL,
  MCP_EXCHANGE_INPUT_MAX_BYTES,
  MCP_EXCHANGED_TOKEN_TTL_SEC,
  MCP_IDEMPOTENCY_KEY_RE,
  MCP_REFRESH_TOKEN_TTL_SEC,
  MCP_SCOPES,
  MCP_SECRET_PREFIXES,
  MCP_SERVICE_CLIENT_ID,
  MCP_STEP_UP_SCOPES,
  MCP_TOOL_NAMES,
  OAUTH_ACCESS_TOKEN_TYPE,
  OAUTH_GRANT_TYPES,
  type McpAccessTokenClaims,
  type McpClientKind,
  type McpEnvironment,
  type McpScope,
  type OAuthConsentRequestView,
  type OAuthDecisionInput,
  type OAuthServerMetadata,
  type OAuthTokenResponse,
  type CenterExchangedTokenClaims,
} from '@ppanel/shared-contracts';
import type { McpClient } from '@prisma/client';
import { AuditService } from '../audit/audit.service';
import { AuthService } from '../auth/auth.service';
import { hashPassword, verifyPassword } from '../auth/password';
import { AppError } from '../common/app-error';
import { randomToken, safeEqual, sha256Hex } from '../common/crypto';
import { UUID_RE, uuidv7 } from '../common/ids';
import { PrismaService } from '../common/prisma.service';
import type { AuthUser } from '../common/principal';
import { RateLimiter } from '../common/rate-limiter';
import { APP_CONFIG, type AppConfig } from '../config/config';
import { McpInvocationsService } from './mcp-invocations.service';
import { McpKeysService } from './mcp-keys.service';
import { McpRightsService } from './mcp-rights.service';
import {
  PKCE_CHALLENGE_RE,
  issuedMs,
  narrowScopes,
  parseScopeParam,
  verifyPkceS256,
} from './mcp-rights';

/** RFC 6749 §5.2 error → thrown by the OAuth service, rendered by the OAuth controller (never logged). */
export class OAuthError extends Error {
  constructor(
    public readonly status: number,
    public readonly error: string,
    public readonly description: string,
    public readonly extra: Record<string, unknown> = {},
    public readonly headers: Record<string, string> = {},
  ) {
    super(description);
  }
}

const bad = (error: string, description: string, extra: Record<string, unknown> = {}) =>
  new OAuthError(400, error, description, extra);
const invalidClient = () =>
  new OAuthError(
    401,
    'invalid_client',
    'Client authentication failed',
    {},
    {
      'WWW-Authenticate': 'Basic realm="ppanel-oauth"',
    },
  );

type Params = Record<string, string | undefined>;

interface ClientAuth {
  clientId: string | undefined;
  secret: string | undefined;
}

/** client_secret_basic (preferred) or client_secret_post. */
export function parseClientAuth(header: string | undefined, body: Params): ClientAuth {
  const m = /^Basic\s+([A-Za-z0-9+/=]+)$/i.exec(header ?? '');
  if (m) {
    const raw = Buffer.from(m[1]!, 'base64').toString('utf8');
    const i = raw.indexOf(':');
    if (i < 0) return { clientId: undefined, secret: undefined };
    try {
      return {
        clientId: decodeURIComponent(raw.slice(0, i)),
        secret: decodeURIComponent(raw.slice(i + 1)),
      };
    } catch {
      return { clientId: undefined, secret: undefined };
    }
  }
  return { clientId: body.client_id, secret: body.client_secret };
}

const str = (v: unknown): string | undefined => (typeof v === 'string' ? v : undefined);

/**
 * OAuth 2.1 authorization server for MCP clients (docs/MCP_AUTH.md): authorization_code + PKCE S256,
 * client_credentials, rotating refresh tokens, RFC 8693 token exchange (MCP service only), RFC 7009
 * revocation, RFC 8414 metadata, JWKS. Token values are never logged or audited.
 */
@Injectable()
export class OAuthService implements OnModuleInit {
  private serviceCache: { secretSha: string; at: number } | null = null;

  constructor(
    private readonly prisma: PrismaService,
    private readonly keys: McpKeysService,
    private readonly rights: McpRightsService,
    private readonly invocations: McpInvocationsService,
    private readonly audit: AuditService,
    private readonly auth: AuthService,
    private readonly limiter: RateLimiter,
    @Inject(APP_CONFIG) private readonly config: AppConfig,
  ) {}

  /** PPANEL_MCP_SERVICE_SECRET (if set) is the service credential; hashed into mcp_services. */
  async onModuleInit(): Promise<void> {
    const secret = this.config.PPANEL_MCP_SERVICE_SECRET;
    if (!secret) return;
    try {
      const row = await this.prisma.mcpService.findUnique({ where: { id: MCP_SERVICE_CLIENT_ID } });
      if (row && row.source === 'env' && (await verifyPassword(row.secretHash, secret))) return;
      const secretHash = await hashPassword(secret);
      await this.prisma.mcpService.upsert({
        where: { id: MCP_SERVICE_CLIENT_ID },
        create: { id: MCP_SERVICE_CLIENT_ID, secretHash, source: 'env' },
        update: { secretHash, source: 'env' },
      });
      this.serviceCache = null;
    } catch {
      /* database not migrated yet (tests boot before migrate) — exchange stays unavailable */
    }
  }

  resetServiceCache(): void {
    this.serviceCache = null;
  }

  get resource(): string {
    return this.config.PPANEL_MCP_RESOURCE_URL;
  }

  metadata(): OAuthServerMetadata {
    const iss = this.keys.issuer;
    return {
      issuer: iss,
      authorization_endpoint: `${iss}/authorize`,
      token_endpoint: `${iss}/token`,
      revocation_endpoint: `${iss}/revoke`,
      jwks_uri: `${iss}/jwks`,
      response_types_supported: ['code'],
      grant_types_supported: [
        OAUTH_GRANT_TYPES.AUTHORIZATION_CODE,
        OAUTH_GRANT_TYPES.CLIENT_CREDENTIALS,
        OAUTH_GRANT_TYPES.REFRESH_TOKEN,
        OAUTH_GRANT_TYPES.TOKEN_EXCHANGE,
      ],
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post', 'none'],
      revocation_endpoint_auth_methods_supported: [
        'client_secret_basic',
        'client_secret_post',
        'none',
      ],
      scopes_supported: [...MCP_SCOPES],
      resource_indicators_supported: true,
    };
  }

  // ---------------------------------------------------------------- authorize + consent

  /**
   * GET /oauth/authorize → `{ redirect }` to the web consent page, or to the client with an error.
   * An unknown client / unregistered redirect URI is never redirected to (400 JSON).
   */
  async authorize(q: Params): Promise<{ redirect: string }> {
    const clientId = str(q.client_id);
    const redirectUri = str(q.redirect_uri);
    const client =
      clientId && UUID_RE.test(clientId)
        ? await this.prisma.mcpClient.findUnique({ where: { id: clientId } })
        : null;
    if (!client || !client.grantTypes.includes('authorization_code'))
      throw bad('invalid_client', 'Unknown client');
    if (!redirectUri || !client.redirectUris.includes(redirectUri))
      throw bad('invalid_request', 'redirect_uri is not registered for this client');
    const back = (error: string, description: string) => {
      const u = new URL(redirectUri);
      u.searchParams.set('error', error);
      u.searchParams.set('error_description', description);
      if (q.state) u.searchParams.set('state', q.state);
      u.searchParams.set('iss', this.keys.issuer);
      return { redirect: u.toString() };
    };
    if (client.status !== 'active') return back('unauthorized_client', 'Client is not active');
    if (q.response_type !== 'code') return back('unsupported_response_type', 'response_type=code');
    if (!q.state || q.state.length > 500) return back('invalid_request', 'state is required');
    if (q.code_challenge_method !== 'S256' || !PKCE_CHALLENGE_RE.test(q.code_challenge ?? ''))
      return back('invalid_request', 'PKCE S256 code_challenge is required');
    if (q.resource !== this.resource)
      return back('invalid_target', 'resource must be the pPanel MCP server URL');
    const { scopes, unknown } = parseScopeParam(q.scope);
    const granted = narrowScopes(scopes, client.scopes);
    if (unknown.length || !granted || granted.length === 0)
      return back('invalid_scope', 'scope exceeds the client registration');
    const id = uuidv7();
    await this.prisma.mcpOAuthCode.create({
      data: {
        id,
        clientId: client.id,
        status: 'pending',
        redirectUri,
        scopes: granted,
        state: q.state,
        codeChallenge: q.code_challenge!,
        resource: this.resource,
        expiresAt: new Date(Date.now() + MCP_CONSENT_TTL_SEC * 1000),
      },
    });
    const consent = new URL('/oauth/consent', this.config.PPANEL_PUBLIC_WEB_URL);
    consent.searchParams.set('request', id);
    return { redirect: consent.toString() };
  }

  private async pendingRequest(user: AuthUser, id: string) {
    if (user.mcp) throw AppError.forbidden('AI clients cannot consent', ERROR_CODES.SCOPE_DENIED);
    const r = await this.prisma.mcpOAuthCode.findUnique({
      where: { id },
      include: { client: { include: { owner: true } } },
    });
    if (
      !r ||
      r.status !== 'pending' ||
      r.expiresAt <= new Date() ||
      r.client.ownerUserId !== user.id
    )
      throw AppError.notFound('Authorization request');
    return r;
  }

  async consentView(user: AuthUser, id: string): Promise<OAuthConsentRequestView> {
    const r = await this.pendingRequest(user, id);
    return {
      id: r.id,
      client: { id: r.client.id, name: r.client.name, kind: r.client.kind as McpClientKind },
      owner: { id: r.client.owner.id, displayName: r.client.owner.displayName },
      scopes: r.scopes as McpScope[],
      environments: r.client.environments as McpEnvironment[],
      serverGroupIds: r.client.serverGroupIds,
      redirectUri: r.redirectUri,
      resource: r.resource,
      stepUpRequired: r.scopes.some((s) => MCP_STEP_UP_SCOPES.includes(s as McpScope)),
      expiresAt: r.expiresAt.toISOString(),
      accessTokenTtlSec: MCP_ACCESS_TOKEN_TTL_SEC,
      refreshTokenTtlSec: MCP_REFRESH_TOKEN_TTL_SEC,
    };
  }

  /** POST /oauth/authorize/decision (owner, same-origin, state, step-up for deploy:*). */
  async decide(
    user: AuthUser,
    input: OAuthDecisionInput,
    origin: string | undefined,
    stepUp: string | undefined,
  ): Promise<{ redirectTo: string }> {
    if (origin !== undefined && !this.config.webOrigins.includes(origin))
      throw AppError.forbidden('Cross-origin consent is not allowed', ERROR_CODES.CSRF_REQUIRED);
    const r = await this.pendingRequest(user, input.requestId);
    if (input.state !== undefined && !safeEqual(input.state, r.state))
      throw AppError.badRequest('state mismatch');
    const u = new URL(r.redirectUri);
    u.searchParams.set('state', r.state);
    u.searchParams.set('iss', this.keys.issuer);
    if (!input.approve || r.client.status !== 'active') {
      await this.prisma.mcpOAuthCode.updateMany({
        where: { id: r.id, status: 'pending' },
        data: { status: 'denied', userId: user.id },
      });
      await this.audit.record({
        actorId: user.id,
        action: 'oauth.consent.deny',
        targetType: 'mcp_client',
        targetId: r.clientId,
        result: 'success',
        metadata: { scopes: r.scopes },
      });
      u.searchParams.set('error', 'access_denied');
      return { redirectTo: u.toString() };
    }
    const scopes = input.scopes?.length ? input.scopes : (r.scopes as McpScope[]);
    if (scopes.some((s) => !r.scopes.includes(s)))
      throw AppError.badRequest('scopes must be a subset of the requested scopes');
    if (scopes.some((s) => MCP_STEP_UP_SCOPES.includes(s))) this.auth.assertStepUp(user, stepUp);
    const code = `${MCP_SECRET_PREFIXES.authCode}${randomToken(32)}`;
    const upd = await this.prisma.mcpOAuthCode.updateMany({
      where: { id: r.id, status: 'pending' },
      data: {
        status: 'approved',
        userId: user.id,
        scopes,
        codeHash: sha256Hex(code),
        expiresAt: new Date(Date.now() + MCP_AUTH_CODE_TTL_SEC * 1000),
      },
    });
    if (upd.count !== 1) throw AppError.notFound('Authorization request');
    await this.audit.record({
      actorId: user.id,
      action: 'oauth.consent.grant',
      targetType: 'mcp_client',
      targetId: r.clientId,
      result: 'success',
      metadata: { scopes },
    });
    u.searchParams.set('code', code);
    return { redirectTo: u.toString() };
  }

  // ---------------------------------------------------------------- token endpoint

  async token(body: Params, authHeader: string | undefined, ip: string | undefined) {
    // the MCP server exchanges once per tool call for every client: it is limited per client
    // (after service authentication) instead of sharing the per-IP budget
    if (body.grant_type !== OAUTH_GRANT_TYPES.TOKEN_EXCHANGE)
      this.limiter.hit(`oauth-token:${ip ?? '-'}`, 120, 60_000);
    switch (body.grant_type) {
      case OAUTH_GRANT_TYPES.CLIENT_CREDENTIALS:
        return this.clientCredentials(body, authHeader);
      case OAUTH_GRANT_TYPES.AUTHORIZATION_CODE:
        return this.authorizationCode(body, authHeader);
      case OAUTH_GRANT_TYPES.REFRESH_TOKEN:
        return this.refreshGrant(body, authHeader);
      case OAUTH_GRANT_TYPES.TOKEN_EXCHANGE:
        return this.exchange(body, authHeader);
      default:
        throw bad('unsupported_grant_type', 'Unsupported grant_type');
    }
  }

  /** Authenticates a registered MCP client (secret if it has one; public PKCE clients may omit it). */
  private async authClient(
    authHeader: string | undefined,
    body: Params,
    requireSecret: boolean,
  ): Promise<McpClient> {
    const { clientId, secret } = parseClientAuth(authHeader, body);
    if (!clientId || !UUID_RE.test(clientId)) throw invalidClient();
    this.limiter.hit(`oauth-client:${clientId}`, 60, 60_000);
    const client = await this.prisma.mcpClient.findUnique({ where: { id: clientId } });
    if (!client) {
      await verifyPassword(undefined, secret ?? '');
      throw invalidClient();
    }
    if (client.secretHash || requireSecret) {
      if (!secret || !(await verifyPassword(client.secretHash ?? undefined, secret)))
        throw invalidClient();
    }
    return client;
  }

  private assertActive(client: McpClient): void {
    if (client.status !== 'active')
      throw bad('invalid_grant', 'Client is disabled or revoked', {
        code: ERROR_CODES.CLIENT_DISABLED,
      });
  }

  private async ownerActive(userId: string): Promise<boolean> {
    const u = await this.prisma.user.findUnique({
      where: { id: userId },
      select: { status: true },
    });
    return u?.status === 'active';
  }

  private async issueAccess(client: McpClient, scopes: string[], ownerId: string) {
    const jti = uuidv7();
    const token = await this.keys.sign(
      { client_id: client.id, owner: ownerId, scope: scopes.join(' '), jti, sub: client.id },
      this.resource,
      MCP_ACCESS_TOKEN_TTL_SEC,
    );
    return { token, jti, expAt: new Date(Date.now() + MCP_ACCESS_TOKEN_TTL_SEC * 1000) };
  }

  private async touch(client: McpClient, action: string, metadata: Record<string, unknown>) {
    await this.prisma.mcpClient.update({
      where: { id: client.id },
      data: { lastUsedAt: new Date() },
    });
    await this.audit.record({
      actorId: client.id,
      actorType: 'mcp_client',
      action,
      targetType: 'mcp_client',
      targetId: client.id,
      result: 'success',
      metadata,
    });
  }

  private async clientCredentials(body: Params, authHeader?: string): Promise<OAuthTokenResponse> {
    const client = await this.authClient(authHeader, body, true);
    if (!client.grantTypes.includes('client_credentials'))
      throw bad('unauthorized_client', 'client_credentials is not allowed for this client');
    this.assertActive(client);
    if (body.resource !== this.resource)
      throw bad('invalid_target', 'resource must be the pPanel MCP server URL');
    if (!(await this.ownerActive(client.ownerUserId)))
      throw bad('invalid_grant', 'The client owner is not active');
    const { scopes, unknown } = parseScopeParam(body.scope);
    const granted = narrowScopes(scopes, client.scopes);
    if (unknown.length || !granted || granted.length === 0)
      throw bad('invalid_scope', 'scope exceeds the client registration');
    const a = await this.issueAccess(client, granted, client.ownerUserId);
    await this.touch(client, 'mcp.token.issue', {
      grantType: 'client_credentials',
      jti: a.jti,
      scopes: granted,
    });
    return {
      access_token: a.token,
      token_type: 'Bearer',
      expires_in: MCP_ACCESS_TOKEN_TTL_SEC,
      scope: granted.join(' '),
    };
  }

  private async newRefresh(
    client: McpClient,
    userId: string,
    familyId: string,
    scopes: string[],
    access: { jti: string; expAt: Date },
  ): Promise<string> {
    const raw = `${MCP_SECRET_PREFIXES.refreshToken}${randomToken(32)}`;
    await this.prisma.mcpRefreshToken.create({
      data: {
        id: uuidv7(),
        clientId: client.id,
        userId,
        familyId,
        tokenHash: sha256Hex(raw),
        scopes,
        resource: this.resource,
        accessJti: access.jti,
        accessExpAt: access.expAt,
        expiresAt: new Date(Date.now() + MCP_REFRESH_TOKEN_TTL_SEC * 1000),
      },
    });
    return raw;
  }

  private async authorizationCode(body: Params, authHeader?: string): Promise<OAuthTokenResponse> {
    const client = await this.authClient(authHeader, body, false);
    if (!client.grantTypes.includes('authorization_code'))
      throw bad('unauthorized_client', 'authorization_code is not allowed for this client');
    const code = body.code ?? '';
    const row = code
      ? await this.prisma.mcpOAuthCode.findUnique({ where: { codeHash: sha256Hex(code) } })
      : null;
    if (!row || row.clientId !== client.id)
      throw bad('invalid_grant', 'Invalid authorization code');
    if (row.status === 'used') {
      // code replay → revoke everything minted from it (RFC 6749 §4.1.2)
      if (row.familyId) await this.revokeFamily(row.familyId, 'code_reuse');
      await this.audit.record({
        actorId: client.id,
        actorType: 'mcp_client',
        action: 'mcp.token.revoke',
        targetType: 'mcp_client',
        targetId: client.id,
        result: 'denied',
        metadata: { reason: 'code_reuse' },
      });
      throw bad('invalid_grant', 'Authorization code already used');
    }
    if (row.status !== 'approved' || row.expiresAt <= new Date())
      throw bad('invalid_grant', 'Authorization code expired');
    if (body.redirect_uri !== row.redirectUri) throw bad('invalid_grant', 'redirect_uri mismatch');
    if (!verifyPkceS256(body.code_verifier, row.codeChallenge))
      throw bad('invalid_grant', 'PKCE verification failed');
    if (body.resource !== row.resource)
      throw bad('invalid_target', 'resource must be the pPanel MCP server URL');
    this.assertActive(client);
    if (!row.userId || row.userId !== client.ownerUserId || !(await this.ownerActive(row.userId)))
      throw bad('invalid_grant', 'The consenting owner is not active');
    const familyId = uuidv7();
    const used = await this.prisma.mcpOAuthCode.updateMany({
      where: { id: row.id, status: 'approved' },
      data: { status: 'used', usedAt: new Date(), familyId },
    });
    if (used.count !== 1) throw bad('invalid_grant', 'Authorization code already used');
    const scopes = row.scopes.filter((s) => client.scopes.includes(s));
    const a = await this.issueAccess(client, scopes, row.userId);
    const refresh = await this.newRefresh(client, row.userId, familyId, scopes, a);
    await this.touch(client, 'mcp.token.issue', {
      grantType: 'authorization_code',
      jti: a.jti,
      familyId,
      scopes,
    });
    return {
      access_token: a.token,
      token_type: 'Bearer',
      expires_in: MCP_ACCESS_TOKEN_TTL_SEC,
      scope: scopes.join(' '),
      refresh_token: refresh,
    };
  }

  private async refreshGrant(body: Params, authHeader?: string): Promise<OAuthTokenResponse> {
    const client = await this.authClient(authHeader, body, false);
    const raw = body.refresh_token ?? '';
    const row = raw
      ? await this.prisma.mcpRefreshToken.findUnique({ where: { tokenHash: sha256Hex(raw) } })
      : null;
    if (!row || row.clientId !== client.id) throw bad('invalid_grant', 'Invalid refresh token');
    if (row.rotatedAt) {
      await this.revokeFamily(row.familyId, 'refresh_reuse');
      await this.audit.record({
        actorId: client.id,
        actorType: 'mcp_client',
        action: 'mcp.token.revoke',
        targetType: 'mcp_refresh_family',
        targetId: row.familyId,
        result: 'denied',
        metadata: { reason: 'refresh_reuse' },
      });
      throw bad('invalid_grant', 'Refresh token reuse detected; the token family was revoked');
    }
    if (row.revokedAt || row.expiresAt <= new Date())
      throw bad('invalid_grant', 'Refresh token expired or revoked');
    this.assertActive(client);
    if (client.tokensNotBefore && row.createdAt < client.tokensNotBefore)
      throw bad('invalid_grant', 'Refresh token revoked');
    if (body.resource !== undefined && body.resource !== row.resource)
      throw bad('invalid_target', 'resource must be the pPanel MCP server URL');
    if (!(await this.ownerActive(row.userId)))
      throw bad('invalid_grant', 'The consenting owner is not active');
    const { scopes: req, unknown } = parseScopeParam(body.scope);
    const allowed = row.scopes.filter((s) => client.scopes.includes(s));
    const scopes = narrowScopes(req, allowed);
    if (unknown.length || !scopes || scopes.length === 0)
      throw bad('invalid_scope', 'scope exceeds the original grant');
    const a = await this.issueAccess(client, scopes, row.userId);
    const next = `${MCP_SECRET_PREFIXES.refreshToken}${randomToken(32)}`;
    const nextId = uuidv7();
    const ok = await this.prisma.$transaction(async (tx) => {
      const r = await tx.mcpRefreshToken.updateMany({
        where: { id: row.id, rotatedAt: null, revokedAt: null },
        data: { rotatedAt: new Date(), replacedById: nextId },
      });
      if (r.count !== 1) return false;
      await tx.mcpRefreshToken.create({
        data: {
          id: nextId,
          clientId: client.id,
          userId: row.userId,
          familyId: row.familyId,
          tokenHash: sha256Hex(next),
          scopes,
          resource: row.resource,
          accessJti: a.jti,
          accessExpAt: a.expAt,
          expiresAt: new Date(Date.now() + MCP_REFRESH_TOKEN_TTL_SEC * 1000),
        },
      });
      return true;
    });
    if (!ok) {
      await this.revokeFamily(row.familyId, 'refresh_race');
      throw bad('invalid_grant', 'Refresh token reuse detected; the token family was revoked');
    }
    await this.touch(client, 'mcp.token.issue', {
      grantType: 'refresh_token',
      jti: a.jti,
      familyId: row.familyId,
    });
    return {
      access_token: a.token,
      token_type: 'Bearer',
      expires_in: MCP_ACCESS_TOKEN_TTL_SEC,
      scope: scopes.join(' '),
      refresh_token: next,
    };
  }

  // ---------------------------------------------------------------- token exchange (MCP server only)

  private async authService(authHeader: string | undefined, body: Params): Promise<void> {
    const { clientId, secret } = parseClientAuth(authHeader, body);
    if (clientId !== MCP_SERVICE_CLIENT_ID || !secret) throw invalidClient();
    const sha = sha256Hex(secret);
    if (this.serviceCache && Date.now() - this.serviceCache.at < 300_000) {
      if (safeEqual(this.serviceCache.secretSha, sha)) return;
    }
    this.limiter.hit('oauth-service-auth', 120, 60_000);
    const row = await this.prisma.mcpService.findUnique({ where: { id: MCP_SERVICE_CLIENT_ID } });
    if (!row || !(await verifyPassword(row.secretHash, secret))) throw invalidClient();
    this.serviceCache = { secretSha: sha, at: Date.now() };
  }

  /** Validates an MCP access token (signature, iss, aud, exp, denylist, client + owner status). */
  async validateSubject(
    token: string,
  ): Promise<{ claims: McpAccessTokenClaims; client: McpClient } | null> {
    const claims = await this.keys.verify<McpAccessTokenClaims & { iat: number }>(
      token,
      this.resource,
    );
    if (!claims || typeof claims.client_id !== 'string' || claims.sub !== claims.client_id)
      return null;
    if (await this.prisma.mcpTokenDenylist.findUnique({ where: { jti: claims.jti } })) return null;
    const client = await this.prisma.mcpClient.findUnique({ where: { id: claims.client_id } });
    if (!client || client.ownerUserId !== claims.owner) return null;
    if (client.tokensNotBefore && issuedMs(claims) < client.tokensNotBefore.getTime()) return null;
    return { claims, client };
  }

  private async exchange(body: Params, authHeader?: string): Promise<OAuthTokenResponse> {
    await this.authService(authHeader, body);
    if (body.subject_token_type !== OAUTH_ACCESS_TOKEN_TYPE)
      throw bad('invalid_request', 'subject_token_type must be an access token');
    if (body.requested_token_type && body.requested_token_type !== OAUTH_ACCESS_TOKEN_TYPE)
      throw bad('invalid_request', 'requested_token_type must be an access token');
    if (body.audience !== CENTER_API_AUDIENCE)
      throw bad('invalid_target', `audience must be ${CENTER_API_AUDIENCE}`);
    const tool = body.tool ?? '';
    if (tool !== MCP_DISCOVERY_TOOL && !(MCP_TOOL_NAMES as readonly string[]).includes(tool))
      throw new OAuthError(403, 'access_denied', 'Unknown tool', {
        code: ERROR_CODES.FORBIDDEN_TOOL,
      });
    const idem = body.idempotency_key;
    if (idem !== undefined && !MCP_IDEMPOTENCY_KEY_RE.test(idem))
      throw bad('invalid_request', 'idempotency_key must be 8-128 chars of [A-Za-z0-9_.:-]');
    let input: unknown = undefined;
    if (body.input !== undefined) {
      if (Buffer.byteLength(body.input) > MCP_EXCHANGE_INPUT_MAX_BYTES)
        throw bad('invalid_request', 'input too large');
      try {
        input = JSON.parse(body.input);
      } catch {
        throw bad('invalid_request', 'input must be JSON');
      }
    }
    const correlationId =
      body.correlation_id && /^[A-Za-z0-9._:-]{8,64}$/.test(body.correlation_id)
        ? body.correlation_id
        : uuidv7();
    const sessionId = body.session_id && body.session_id.length <= 200 ? body.session_id : null;

    const subject = body.subject_token ? await this.validateSubject(body.subject_token) : null;
    if (!subject) {
      await this.audit.record({
        actorType: 'system',
        action: 'mcp.token.exchange',
        targetType: 'mcp_client',
        result: 'denied',
        metadata: { reason: 'invalid_subject_token', tool },
      });
      throw bad('invalid_grant', 'Subject token is invalid, expired or revoked');
    }
    const { claims, client } = subject;
    this.limiter.hit(`oauth-exchange:${client.id}`, 600, 60_000);
    if (client.status !== 'active')
      throw bad('invalid_grant', 'Client is disabled or revoked', {
        code: ERROR_CODES.CLIENT_DISABLED,
      });
    const subjectScopes = claims.scope.split(' ').filter(Boolean);
    const { scopes: req, unknown } = parseScopeParam(body.scope);
    const scopes = narrowScopes(
      req,
      subjectScopes.filter((s) => client.scopes.includes(s)),
    );
    if (unknown.length || !scopes) throw bad('invalid_scope', 'scope exceeds the subject token');
    const owner = await this.rights.loadOwner(client.ownerUserId);
    if (!owner) throw bad('invalid_grant', 'The client owner is not active');

    const allowed = this.rights.allowedToolsFor(scopes, owner.bindings, client.environments);
    const base = {
      clientId: client.id,
      tool,
      sessionId,
      correlationId,
      idempotencyKey: idem ?? null,
      input,
    };
    if (tool !== MCP_DISCOVERY_TOOL && !(allowed as string[]).includes(tool)) {
      const inv = await this.invocations.create({
        ...base,
        outcome: 'denied',
        errorCode: ERROR_CODES.FORBIDDEN_TOOL,
      });
      await this.audit.record({
        actorId: client.id,
        actorType: 'mcp_client',
        action: 'mcp.tool.denied',
        targetType: 'mcp_tool',
        targetId: tool,
        result: 'denied',
        metadata: { invocationId: inv.id, correlationId, reason: ERROR_CODES.FORBIDDEN_TOOL },
      });
      throw new OAuthError(403, 'access_denied', 'Tool not allowed for this client', {
        code: ERROR_CODES.FORBIDDEN_TOOL,
        invocation_id: inv.id,
      });
    }
    const jti = uuidv7();
    const inv = await this.invocations.create({ ...base, outcome: 'pending', tokenJti: jti });
    const ttl = Math.max(
      1,
      Math.min(MCP_EXCHANGED_TOKEN_TTL_SEC, claims.exp - Math.floor(Date.now() / 1000)),
    );
    const exchanged: Omit<CenterExchangedTokenClaims, 'iss' | 'aud' | 'iat' | 'exp'> = {
      sub: client.id,
      client_id: client.id,
      owner: client.ownerUserId,
      scope: scopes.join(' '),
      jti,
      act: { sub: MCP_SERVICE_CLIENT_ID },
      sjti: claims.jti,
      tool,
      inv: inv.id,
      ...(sessionId ? { sid: sessionId } : {}),
    };
    const token = await this.keys.sign({ ...exchanged }, CENTER_API_AUDIENCE, ttl);
    if (tool !== MCP_DISCOVERY_TOOL)
      await this.touch(client, 'mcp.tool.call', {
        tool,
        invocationId: inv.id,
        correlationId,
        exchangedJti: jti,
        ...(idem ? { idempotencyKey: idem } : {}),
      });
    return {
      access_token: token,
      issued_token_type: OAUTH_ACCESS_TOKEN_TYPE,
      token_type: 'Bearer',
      expires_in: ttl,
      scope: scopes.join(' '),
    };
  }

  // ---------------------------------------------------------------- revocation

  async denylist(jti: string, clientId: string | null, expiresAt: Date, reason: string) {
    await this.prisma.mcpTokenDenylist.upsert({
      where: { jti },
      create: { jti, clientId, expiresAt, reason },
      update: {},
    });
  }

  async revokeFamily(familyId: string, reason: string): Promise<void> {
    const rows = await this.prisma.mcpRefreshToken.findMany({ where: { familyId } });
    await this.prisma.mcpRefreshToken.updateMany({
      where: { familyId, revokedAt: null },
      data: { revokedAt: new Date(), revokedReason: reason },
    });
    for (const r of rows)
      if (r.accessJti && r.accessExpAt && r.accessExpAt > new Date())
        await this.denylist(r.accessJti, r.clientId, r.accessExpAt, reason);
  }

  /** Bulk: every token of the client (refresh families + access jtis + watermark). */
  async revokeClientTokens(clientId: string, reason: string): Promise<void> {
    const now = new Date();
    await this.prisma.mcpClient.update({ where: { id: clientId }, data: { tokensNotBefore: now } });
    const fams = await this.prisma.mcpRefreshToken.findMany({
      where: { clientId, revokedAt: null },
      select: { familyId: true },
      distinct: ['familyId'],
    });
    for (const f of fams) await this.revokeFamily(f.familyId, reason);
    await this.prisma.mcpOAuthCode.updateMany({
      where: { clientId, status: { in: ['pending', 'approved'] } },
      data: { status: 'denied' },
    });
  }

  /** RFC 7009: always 200; only the owning client can revoke its tokens. */
  async revoke(body: Params, authHeader: string | undefined): Promise<void> {
    const client = await this.authClient(authHeader, body, false);
    const token = body.token ?? '';
    if (!token) throw bad('invalid_request', 'token is required');
    if (token.startsWith(MCP_SECRET_PREFIXES.refreshToken)) {
      const row = await this.prisma.mcpRefreshToken.findUnique({
        where: { tokenHash: sha256Hex(token) },
      });
      if (row && row.clientId === client.id) {
        await this.revokeFamily(row.familyId, 'revoked_by_client');
        await this.audit.record({
          actorId: client.id,
          actorType: 'mcp_client',
          action: 'mcp.token.revoke',
          targetType: 'mcp_refresh_family',
          targetId: row.familyId,
          result: 'success',
        });
      }
      return;
    }
    const claims = await this.keys.verify<McpAccessTokenClaims>(token, this.resource);
    if (claims && claims.client_id === client.id) {
      await this.denylist(claims.jti, client.id, new Date(claims.exp * 1000), 'revoked_by_client');
      await this.audit.record({
        actorId: client.id,
        actorType: 'mcp_client',
        action: 'mcp.token.revoke',
        targetType: 'mcp_access_token',
        targetId: claims.jti,
        result: 'success',
      });
    }
  }
}
