import { Injectable } from '@nestjs/common';
import {
  CENTER_API_AUDIENCE,
  ERROR_CODES,
  type CenterExchangedTokenClaims,
  type McpToolName,
  type Permission,
} from '@ppanel/shared-contracts';
import { rolePermissions } from '../auth/authz.service';
import { AppError } from '../common/app-error';
import { PrismaService } from '../common/prisma.service';
import type { AuthUser, BindingRow } from '../common/principal';
import { McpKeysService } from './mcp-keys.service';
import { allowedTools, computeGrants, issuedMs } from './mcp-rights';

/** Does any binding give `perm` within `envs` (global, environment, or a server binding)? */
export function ownerHasIn(bindings: BindingRow[], perm: Permission, envs: readonly string[]) {
  return bindings.some(
    (b) =>
      rolePermissions(b.roleKey).includes(perm) &&
      (b.scopeType === 'global' ||
        b.scopeType === 'server' ||
        (b.scopeType === 'environment' && envs.includes(b.scopeId ?? ''))),
  );
}

/**
 * Effective rights of MCP principals: exchanged Center token → AuthUser whose id is the client, whose
 * bindings are the owner's LIVE bindings, restricted by `mcp` (scopes ∩ environments ∩ groups).
 */
@Injectable()
export class McpRightsService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly keys: McpKeysService,
  ) {}

  async loadOwner(userId: string) {
    const u = await this.prisma.user.findUnique({
      where: { id: userId },
      select: { id: true, email: true, displayName: true, status: true, roleBindings: true },
    });
    if (!u || u.status !== 'active') return null;
    return { id: u.id, email: u.email, displayName: u.displayName, bindings: u.roleBindings };
  }

  allowedToolsFor(
    scopes: readonly string[],
    bindings: BindingRow[],
    environments: readonly string[],
  ): McpToolName[] {
    return allowedTools(scopes, (perm, envs) => ownerHasIn(bindings, perm, envs), environments);
  }

  async serversOfGroups(groupIds: string[]): Promise<string[] | null> {
    if (groupIds.length === 0) return null;
    const rows = await this.prisma.server.findMany({
      where: { groupId: { in: groupIds } },
      select: { id: true },
    });
    return rows.map((r) => r.id);
  }

  /**
   * Validate an exchanged Center token (EdDSA only; aud center-api; act = MCP server) and build the
   * principal. Any failure → 401; a disabled/revoked client → 401 CLIENT_DISABLED.
   */
  async authenticate(token: string): Promise<AuthUser> {
    const c = await this.keys.verify<CenterExchangedTokenClaims>(token, CENTER_API_AUDIENCE);
    const fail = (code: string = ERROR_CODES.UNAUTHENTICATED) =>
      AppError.unauthenticated('Authentication required', code);
    if (
      !c ||
      c.act?.sub !== 'ppanel-mcp-server' ||
      typeof c.inv !== 'string' ||
      typeof c.tool !== 'string' ||
      c.sub !== c.client_id
    )
      throw fail();
    const denied = await this.prisma.mcpTokenDenylist.findMany({
      where: { jti: { in: [c.jti, c.sjti] } },
      select: { jti: true },
    });
    if (denied.length) throw fail();
    const client = await this.prisma.mcpClient.findUnique({ where: { id: c.client_id } });
    if (!client || client.ownerUserId !== c.owner) throw fail();
    if (client.status !== 'active') throw fail(ERROR_CODES.CLIENT_DISABLED);
    if (client.tokensNotBefore && issuedMs(c) < client.tokensNotBefore.getTime())
      throw fail(ERROR_CODES.CLIENT_DISABLED);
    const owner = await this.loadOwner(client.ownerUserId);
    if (!owner) throw fail();
    const scopes = c.scope.split(' ').filter((s) => client.scopes.includes(s));
    return {
      id: client.id,
      email: `ai:${client.name}`,
      sessionId: c.jti,
      amr: [],
      bindings: owner.bindings,
      mcp: {
        clientId: client.id,
        clientName: client.name,
        ownerId: owner.id,
        scopes,
        environments: client.environments,
        serverGroupIds: client.serverGroupIds,
        allowedServerIds: await this.serversOfGroups(client.serverGroupIds),
        grants: computeGrants(scopes, client.environments),
        tool: c.tool,
        invocationId: c.inv,
        sessionId: c.sid ?? null,
        jti: c.jti,
        subjectJti: c.sjti,
        expiresAt: new Date(c.exp * 1000),
      },
    };
  }
}
