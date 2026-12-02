import { type CanActivate, type ExecutionContext, Inject, Injectable } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { ERROR_CODES, type Permission } from '@ppanel/shared-contracts';
import type { Request, Response } from 'express';
import { decodeProtectedHeader } from 'jose';
import { AuditService } from '../audit/audit.service';
import { AppError } from '../common/app-error';
import { ALLOW_WITHOUT_MFA, IS_PUBLIC, PERMISSION } from '../common/decorators';
import { PrismaService } from '../common/prisma.service';
import type { AuthUser } from '../common/principal';
import { requestContext } from '../common/request-context';
import { APP_CONFIG, type AppConfig } from '../config/config';
import { McpInvocationsService } from '../mcp/mcp-invocations.service';
import { routeDecision } from '../mcp/mcp-rights';
import { McpRightsService } from '../mcp/mcp-rights.service';
import { AuthzService } from './authz.service';
import { MfaService } from './mfa.service';
import { type AccessClaims, TokenService } from './token.service';

/**
 * Global guard: validates the bearer access token on every non-public route
 * (signature, audience, expiry, live session, active user), then the coarse permission.
 * 0.9.0-rc.4: with PPANEL_REQUIRE_MFA a user session without a confirmed TOTP factor is
 * enrollment-only — 403 MFA_ENROLLMENT_REQUIRED outside `@AllowWithoutMfa()` routes.
 */
@Injectable()
export class AuthGuard implements CanActivate {
  constructor(
    private readonly reflector: Reflector,
    private readonly tokens: TokenService,
    private readonly prisma: PrismaService,
    private readonly authz: AuthzService,
    private readonly audit: AuditService,
    private readonly mcpRights: McpRightsService,
    private readonly invocations: McpInvocationsService,
    private readonly mfa: MfaService,
    @Inject(APP_CONFIG) private readonly config: AppConfig,
  ) {}

  async canActivate(ctx: ExecutionContext): Promise<boolean> {
    const targets = [ctx.getHandler(), ctx.getClass()];
    if (this.reflector.getAllAndOverride<boolean>(IS_PUBLIC, targets)) return true;
    const req = ctx.switchToHttp().getRequest<Request & { user?: AuthUser }>();
    req.user = await this.authenticate(req);
    if (
      req.user.mfaEnrollmentRequired &&
      !this.reflector.getAllAndOverride<boolean>(ALLOW_WITHOUT_MFA, targets)
    )
      throw AppError.forbidden(
        'Set up two-factor authentication before using pPanel',
        ERROR_CODES.MFA_ENROLLMENT_REQUIRED,
      );
    const perm = this.reflector.getAllAndOverride<Permission | undefined>(PERMISSION, targets);
    if (req.user.mcp) await this.mcpGate(req, ctx.switchToHttp().getResponse<Response>(), perm);
    if (perm && !this.authz.hasAnywhere(req.user, perm)) {
      if (req.method !== 'GET') {
        await this.audit.record({
          actorId: req.user.id,
          action: `http.${req.method.toLowerCase()}`,
          targetType: 'route',
          targetId: req.route?.path ?? req.path,
          result: 'denied',
          metadata: { permission: perm },
        });
      }
      throw AppError.forbidden();
    }
    return true;
  }

  /**
   * P13: an exchanged MCP token may only reach routes mapped for its tool and scopes
   * (MCP_ROUTE_SCOPES / MCP_TOOL_ROUTES); every request is recorded on the tool invocation.
   */
  private async mcpGate(req: Request, res: Response, perm: Permission | undefined): Promise<void> {
    const m = (req as Request & { user?: AuthUser }).user!.mcp!;
    const store = requestContext.getStore();
    if (store)
      store.mcp = {
        clientId: m.clientId,
        ownerId: m.ownerId,
        invocationId: m.invocationId,
        tool: m.tool,
      };
    res.on('finish', () => {
      void this.invocations.recordCall(
        m.invocationId,
        res.statusCode,
        (res.locals as { errorCode?: string }).errorCode ?? null,
      );
    });
    const routeKey = `${req.method} ${(req.route as { path?: string } | undefined)?.path ?? req.path}`;
    const d = routeDecision(routeKey, m.tool, m.scopes, perm);
    if (d.ok) return;
    await this.audit.record({
      actorId: m.clientId,
      action: 'mcp.tool.denied',
      targetType: 'route',
      targetId: routeKey,
      result: 'denied',
      metadata: { reason: d.reason, code: d.code },
    });
    throw AppError.forbidden(
      d.code === 'AI_CANNOT_APPROVE'
        ? 'AI clients can never approve'
        : 'This route is not available to this MCP token',
      d.code,
    );
  }

  async authenticate(req: Request): Promise<AuthUser> {
    const header = req.header('authorization') ?? '';
    const m = /^Bearer\s+(\S+)$/i.exec(header);
    if (!m) throw AppError.unauthenticated();
    let alg: unknown;
    try {
      alg = decodeProtectedHeader(m[1]!).alg;
    } catch {
      throw AppError.unauthenticated();
    }
    // P13: exchanged Center tokens are EdDSA (JWKS keys); user sessions are HS256. Anything else
    // (none, RS*, ES*, HS384…) is rejected before verification.
    if (alg === 'EdDSA') return this.mcpRights.authenticate(m[1]!);
    if (alg !== 'HS256') throw AppError.unauthenticated();
    const claims = this.tokens.verify<AccessClaims>('access', m[1]!, () =>
      AppError.unauthenticated(),
    );
    const session = await this.prisma.session.findUnique({
      where: { id: claims.sid },
      select: { revokedAt: true, expiresAt: true, userId: true },
    });
    if (!session || session.revokedAt || session.userId !== claims.sub)
      throw AppError.unauthenticated();
    const user = await this.prisma.user.findUnique({
      where: { id: claims.sub },
      select: { id: true, email: true, status: true, roleBindings: true },
    });
    if (!user || user.status !== 'active') throw AppError.unauthenticated();
    // Only tokens issued to a user without MFA carry `mfe`; the factor is re-read for them alone, so
    // the session works right after TOTP confirmation (refresh then drops the claim).
    const mfaEnrollmentRequired =
      this.config.requireMfa && claims.mfe === true && !(await this.mfa.isEnabled(user.id));
    return {
      id: user.id,
      email: user.email,
      sessionId: claims.sid,
      amr: claims.amr ?? [],
      bindings: user.roleBindings,
      ...(mfaEnrollmentRequired ? { mfaEnrollmentRequired: true } : {}),
    };
  }
}
