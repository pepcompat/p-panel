import { createParamDecorator, type ExecutionContext, SetMetadata } from '@nestjs/common';
import type { Permission } from '@ppanel/shared-contracts';
import type { Request } from 'express';
import type { AuthUser } from './principal';

export const IS_PUBLIC = 'ppanel:public';
export const PERMISSION = 'ppanel:permission';

export const ALLOW_WITHOUT_MFA = 'ppanel:allow-without-mfa';

/** Route needs no access token. */
export const Public = () => SetMetadata(IS_PUBLIC, true);

/**
 * 0.9.0-rc.4: route stays reachable for an enrollment-only session (PPANEL_REQUIRE_MFA and the user
 * has no confirmed TOTP factor). Keep this to the routes needed to enrol; everything else answers
 * 403 MFA_ENROLLMENT_REQUIRED.
 */
export const AllowWithoutMfa = () => SetMetadata(ALLOW_WITHOUT_MFA, true);

/**
 * Coarse guard: caller must hold `perm` in at least one binding (any scope).
 * Services then enforce the resource-scoped check (global ⊇ environment ⊇ server).
 */
export const RequirePermission = (perm: Permission) => SetMetadata(PERMISSION, perm);

export const CurrentUser = createParamDecorator((_: unknown, ctx: ExecutionContext): AuthUser => {
  const req = ctx.switchToHttp().getRequest<Request & { user?: AuthUser }>();
  return req.user!;
});
