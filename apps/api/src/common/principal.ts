import type { RoleKey, ScopeType } from '@ppanel/shared-contracts';

export interface BindingRow {
  id: string;
  userId: string;
  roleKey: string;
  scopeType: string;
  scopeId: string | null;
}

/** P13: an exchanged Center token acting for an MCP client (rights = scopes ∩ envs/groups ∩ owner). */
export interface McpPrincipal {
  clientId: string;
  clientName: string;
  ownerId: string;
  scopes: string[];
  environments: string[];
  serverGroupIds: string[];
  /** servers of serverGroupIds (null = no group restriction) */
  allowedServerIds: string[] | null;
  /** permission → environments where the scopes grant it (already ∩ client environments) */
  grants: Record<string, string[]>;
  tool: string;
  invocationId: string;
  sessionId: string | null;
  jti: string;
  subjectJti: string;
  expiresAt: Date;
}

export interface AuthUser {
  /** user id, or the MCP client id for an MCP principal */
  id: string;
  email: string;
  sessionId: string;
  amr: string[];
  /** the owner's live bindings for an MCP principal */
  bindings: BindingRow[];
  mcp?: McpPrincipal;
  /** 0.9.0-rc.4: user session without a confirmed MFA factor while PPANEL_REQUIRE_MFA is on */
  mfaEnrollmentRequired?: boolean;
}

export function toRoleBinding(b: BindingRow) {
  return {
    id: b.id,
    userId: b.userId,
    roleKey: b.roleKey as RoleKey,
    scopeType: b.scopeType as ScopeType,
    ...(b.scopeId ? { scopeId: b.scopeId } : {}),
  };
}
