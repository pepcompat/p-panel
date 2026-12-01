import { Injectable } from '@nestjs/common';
import {
  ERROR_CODES,
  MCP_SECRET_PREFIXES,
  type CreateMcpClientInput,
  type McpClientGrantType,
  type McpClientKind,
  type McpClientStatus,
  type McpClientView,
  type McpClientWithSecret,
  type McpEnvironment,
  type McpScope,
  type UpdateMcpClientInput,
} from '@ppanel/shared-contracts';
import type { McpClient } from '@prisma/client';
import { ApprovalRequestsStore } from '../approvals/approval-requests.store';
import { AuditService } from '../audit/audit.service';
import { hashPassword } from '../auth/password';
import { AppError } from '../common/app-error';
import { randomToken } from '../common/crypto';
import { uuidv7 } from '../common/ids';
import { PrismaService } from '../common/prisma.service';
import type { AuthUser } from '../common/principal';
import { DeploymentsService } from '../deploy/deployments.service';
import { OAuthService } from './oauth.service';

@Injectable()
export class McpClientsService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly oauth: OAuthService,
    private readonly approvals: ApprovalRequestsStore,
    private readonly deployments: DeploymentsService,
  ) {}

  private async view(rows: McpClient[]): Promise<McpClientView[]> {
    const owners = await this.prisma.user.findMany({
      where: { id: { in: [...new Set(rows.map((r) => r.ownerUserId))] } },
      select: { id: true, displayName: true },
    });
    const label = new Map(owners.map((o) => [o.id, o.displayName]));
    return rows.map((c) => ({
      id: c.id,
      name: c.name,
      kind: c.kind as McpClientKind,
      ownerUserId: c.ownerUserId,
      ownerLabel: label.get(c.ownerUserId) ?? null,
      status: c.status as McpClientStatus,
      grantTypes: c.grantTypes as McpClientGrantType[],
      hasSecret: !!c.secretHash,
      redirectUris: c.redirectUris,
      scopes: c.scopes as McpScope[],
      environments: c.environments as McpEnvironment[],
      serverGroupIds: c.serverGroupIds,
      createdAt: c.createdAt.toISOString(),
      revokedAt: c.revokedAt?.toISOString() ?? null,
      lastUsedAt: c.lastUsedAt?.toISOString() ?? null,
    }));
  }

  async list(): Promise<McpClientView[]> {
    return this.view(await this.prisma.mcpClient.findMany({ orderBy: { createdAt: 'asc' } }));
  }

  private async load(id: string): Promise<McpClient> {
    const c = await this.prisma.mcpClient.findUnique({ where: { id } });
    if (!c) throw AppError.notFound('MCP client');
    return c;
  }

  async get(id: string): Promise<McpClientView> {
    return (await this.view([await this.load(id)]))[0]!;
  }

  private async validateGroups(ids: string[]): Promise<void> {
    if (!ids.length) return;
    const n = await this.prisma.serverGroup.count({ where: { id: { in: ids } } });
    if (n !== new Set(ids).size)
      throw AppError.validation({ serverGroupIds: ['unknown server group'] });
  }

  private newSecret() {
    return `${MCP_SECRET_PREFIXES.clientSecret}${randomToken(32)}`;
  }

  async create(user: AuthUser, input: CreateMcpClientInput): Promise<McpClientWithSecret> {
    const ownerId = input.ownerUserId ?? user.id;
    const owner = await this.prisma.user.findUnique({ where: { id: ownerId } });
    if (!owner || owner.status !== 'active')
      throw AppError.validation({ ownerUserId: ['owner must be an active user'] });
    await this.validateGroups(input.serverGroupIds);
    const secret = input.grantTypes.includes('client_credentials') ? this.newSecret() : null;
    const row = await this.prisma.mcpClient.create({
      data: {
        id: uuidv7(),
        name: input.name,
        kind: input.kind,
        ownerUserId: ownerId,
        status: 'active',
        grantTypes: [...new Set(input.grantTypes)],
        secretHash: secret ? await hashPassword(secret) : null,
        redirectUris: input.redirectUris,
        scopes: [...new Set(input.scopes)],
        environments: [...new Set(input.environments)],
        serverGroupIds: [...new Set(input.serverGroupIds)],
        createdBy: user.id,
      },
    });
    await this.audit.record({
      actorId: user.id,
      action: 'mcp.client.create',
      targetType: 'mcp_client',
      targetId: row.id,
      result: 'success',
      metadata: {
        name: row.name,
        kind: row.kind,
        ownerUserId: ownerId,
        scopes: row.scopes,
        environments: row.environments,
      },
    });
    return { client: await this.get(row.id), clientSecret: secret };
  }

  async update(user: AuthUser, id: string, input: UpdateMcpClientInput): Promise<McpClientView> {
    const c = await this.load(id);
    if (c.status === 'revoked') throw AppError.conflict('Client is revoked', ERROR_CODES.CONFLICT);
    if (input.serverGroupIds) await this.validateGroups(input.serverGroupIds);
    if (
      input.redirectUris &&
      c.grantTypes.includes('authorization_code') &&
      !input.redirectUris.length
    )
      throw AppError.validation({
        redirectUris: ['authorization_code clients need a redirect URI'],
      });
    const row = await this.prisma.mcpClient.update({
      where: { id },
      data: {
        ...(input.name ? { name: input.name } : {}),
        ...(input.redirectUris ? { redirectUris: input.redirectUris } : {}),
        ...(input.scopes ? { scopes: [...new Set(input.scopes)] } : {}),
        ...(input.environments ? { environments: [...new Set(input.environments)] } : {}),
        ...(input.serverGroupIds ? { serverGroupIds: [...new Set(input.serverGroupIds)] } : {}),
      },
    });
    await this.audit.record({
      actorId: user.id,
      action: 'mcp.client.update',
      targetType: 'mcp_client',
      targetId: id,
      result: 'success',
      metadata: {
        from: { scopes: c.scopes, environments: c.environments, groups: c.serverGroupIds },
        to: { scopes: row.scopes, environments: row.environments, groups: row.serverGroupIds },
      },
    });
    return this.get(id);
  }

  async rotateSecret(user: AuthUser, id: string): Promise<McpClientWithSecret> {
    const c = await this.load(id);
    if (c.status === 'revoked') throw AppError.conflict('Client is revoked', ERROR_CODES.CONFLICT);
    if (!c.grantTypes.includes('client_credentials'))
      throw AppError.conflict(
        'Only client_credentials clients have a secret',
        ERROR_CODES.CONFLICT,
      );
    const secret = this.newSecret();
    await this.prisma.mcpClient.update({
      where: { id },
      data: { secretHash: await hashPassword(secret) },
    });
    // tokens minted with the old secret are revoked too
    await this.oauth.revokeClientTokens(id, 'secret_rotated');
    await this.audit.record({
      actorId: user.id,
      action: 'mcp.client.rotate_secret',
      targetType: 'mcp_client',
      targetId: id,
      result: 'success',
    });
    return { client: await this.get(id), clientSecret: secret };
  }

  /**
   * disable / revoke: every token (refresh families, access jtis, watermark), pending approval
   * requests invalidated, queued (not started) deployments/jobs cancelled; running jobs finish.
   */
  async setStatus(user: AuthUser, id: string, to: 'disabled' | 'active' | 'revoked') {
    const c = await this.load(id);
    if (c.status === 'revoked')
      throw AppError.conflict('Client is revoked (terminal)', ERROR_CODES.CONFLICT);
    if (c.status === to) return { client: await this.get(id), cancelledDeployments: [] };
    const now = new Date();
    await this.prisma.mcpClient.update({
      where: { id },
      data: {
        status: to,
        ...(to === 'disabled' ? { disabledAt: now } : {}),
        ...(to === 'revoked' ? { revokedAt: now } : {}),
        ...(to === 'active' ? { disabledAt: null } : {}),
      },
    });
    let cancelled: string[] = [];
    let cancelledJobs = 0;
    if (to !== 'active') {
      const reason = to === 'revoked' ? 'client_revoked' : 'client_disabled';
      await this.oauth.revokeClientTokens(id, reason);
      await this.approvals.invalidate({ requestedByKind: 'mcp_client', requestedById: id }, reason);
      cancelled = await this.deployments.cancelNotStartedFor(id);
      const r = await this.prisma.job.updateMany({
        where: { actorId: id, status: 'queued', startedAt: null },
        data: {
          status: 'cancelled',
          finishedAt: now,
          leaseTokenHash: null,
          error: { code: 'CANCELLED_BY_REVOCATION' },
        },
      });
      cancelledJobs = r.count;
    }
    await this.audit.record({
      actorId: user.id,
      action: `mcp.client.${to === 'active' ? 'enable' : to === 'disabled' ? 'disable' : 'revoke'}`,
      targetType: 'mcp_client',
      targetId: id,
      result: 'success',
      metadata: { from: c.status, cancelledDeployments: cancelled, cancelledJobs },
    });
    return { client: await this.get(id), cancelledDeployments: cancelled };
  }
}
