import { Injectable } from '@nestjs/common';
import { BUILTIN_ROLES, type Permission, type RoleKey } from '@ppanel/shared-contracts';
import type { Prisma } from '@prisma/client';
import { AppError } from '../common/app-error';
import type { AuthUser, BindingRow } from '../common/principal';
import { AuditService } from '../audit/audit.service';

export interface ResourceScope {
  environment?: string;
  serverId?: string;
  projectId?: string;
}

export function rolePermissions(roleKey: string): readonly Permission[] {
  return BUILTIN_ROLES[roleKey as RoleKey] ?? [];
}

/** Does `binding` cover the target? global ⊇ environment ⊇ server; project only covers project resources. */
export function bindingCovers(b: BindingRow, target: ResourceScope | undefined): boolean {
  if (b.scopeType === 'global') return true;
  if (!target) return false;
  switch (b.scopeType) {
    case 'environment':
      return target.environment !== undefined && target.environment === b.scopeId;
    case 'server':
      return target.serverId !== undefined && target.serverId === b.scopeId;
    case 'project':
      return target.projectId !== undefined && target.projectId === b.scopeId;
    default:
      return false;
  }
}

/**
 * P13: does the MCP restriction (scopes ∩ client environments/groups) allow `perm` on `target`?
 * Always true for human principals. The owner's bindings are checked separately (intersection).
 */
export function mcpAllows(
  user: AuthUser,
  perm: Permission,
  target: ResourceScope | undefined,
): boolean {
  const m = user.mcp;
  if (!m) return true;
  const envs = m.grants[perm];
  if (!envs || envs.length === 0) return false;
  if (!target) return m.environments.every((e) => envs.includes(e));
  if (target.environment !== undefined && !envs.includes(target.environment)) return false;
  if (target.environment === undefined && target.serverId === undefined) return false;
  if (
    m.allowedServerIds &&
    target.serverId !== undefined &&
    !m.allowedServerIds.includes(target.serverId)
  )
    return false;
  return true;
}

@Injectable()
export class AuthzService {
  constructor(private readonly audit: AuditService) {}

  permissionsOf(bindings: BindingRow[]): Permission[] {
    const set = new Set<Permission>();
    for (const b of bindings) for (const p of rolePermissions(b.roleKey)) set.add(p);
    return [...set].sort();
  }

  hasAnywhere(user: AuthUser, perm: Permission): boolean {
    if (user.mcp && !(user.mcp.grants[perm]?.length ?? 0)) return false;
    return user.bindings.some((b) => rolePermissions(b.roleKey).includes(perm));
  }

  /** Permissions effective for the principal (MCP: owner's permissions ∩ scope grants). */
  effectivePermissions(user: AuthUser): Permission[] {
    const own = this.permissionsOf(user.bindings);
    return user.mcp ? own.filter((p) => (user.mcp!.grants[p]?.length ?? 0) > 0) : own;
  }

  /** `target` undefined means a global (unscoped) resource → only global bindings qualify. */
  can(user: AuthUser, perm: Permission, target?: ResourceScope): boolean {
    return (
      mcpAllows(user, perm, target) &&
      user.bindings.some(
        (b) => rolePermissions(b.roleKey).includes(perm) && bindingCovers(b, target),
      )
    );
  }

  /** Enforce a scoped permission; denied attempts are audited. */
  async enforce(
    user: AuthUser,
    perm: Permission,
    target: ResourceScope | undefined,
    audit: { action: string; targetType?: string; targetId?: string | null },
  ): Promise<void> {
    if (this.can(user, perm, target)) return;
    await this.audit.record({
      actorId: user.id,
      action: audit.action,
      targetType: audit.targetType,
      targetId: audit.targetId ?? null,
      result: 'denied',
      metadata: {
        permission: perm,
        ...(target?.environment ? { environment: target.environment } : {}),
      },
    });
    throw AppError.forbidden();
  }

  /** Prisma `where` restricting servers to those the user may `perm`. null = no access at all. */
  serverWhere(user: AuthUser, perm: Permission): Prisma.ServerWhereInput | null {
    const base = this.ownerServerWhere(user, perm);
    const m = user.mcp;
    if (!base || !m) return base;
    const envs = m.grants[perm] ?? [];
    if (envs.length === 0) return null;
    const and: Prisma.ServerWhereInput[] = [base, { environment: { in: envs } }];
    if (m.allowedServerIds) and.push({ id: { in: m.allowedServerIds } });
    return { AND: and };
  }

  private ownerServerWhere(user: AuthUser, perm: Permission): Prisma.ServerWhereInput | null {
    const relevant = user.bindings.filter((b) => rolePermissions(b.roleKey).includes(perm));
    if (relevant.length === 0) return null;
    if (relevant.some((b) => b.scopeType === 'global')) return {};
    const envs = relevant.filter((b) => b.scopeType === 'environment').map((b) => b.scopeId!);
    const ids = relevant.filter((b) => b.scopeType === 'server').map((b) => b.scopeId!);
    const or: Prisma.ServerWhereInput[] = [];
    if (envs.length) or.push({ environment: { in: envs } });
    if (ids.length) or.push({ id: { in: ids } });
    return or.length ? { OR: or } : null;
  }

  /** Environments in which the user holds `perm` (for enrollment listing). 'all' when global. */
  environmentsFor(user: AuthUser, perm: Permission): string[] | 'all' {
    const relevant = user.bindings.filter((b) => rolePermissions(b.roleKey).includes(perm));
    const own: string[] | 'all' = relevant.some((b) => b.scopeType === 'global')
      ? 'all'
      : relevant.filter((b) => b.scopeType === 'environment').map((b) => b.scopeId!);
    if (!user.mcp) return own;
    const envs = user.mcp.grants[perm] ?? [];
    return own === 'all' ? envs : own.filter((e) => envs.includes(e));
  }
}
