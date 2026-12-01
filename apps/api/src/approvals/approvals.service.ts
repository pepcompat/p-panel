import { Injectable } from '@nestjs/common';
import {
  ERROR_CODES,
  type ApprovalRequestView,
  type ApprovalStatus,
  type ApprovalSubjectType,
  type CreateApprovalRequestInput,
  type McpRiskClass,
} from '@ppanel/shared-contracts';
import type { ApprovalRequest, Prisma } from '@prisma/client';
import { AuditService } from '../audit/audit.service';
import { AuthzService } from '../auth/authz.service';
import { AppError } from '../common/app-error';
import { Paginated } from '../common/envelope';
import { PrismaService } from '../common/prisma.service';
import type { AuthUser } from '../common/principal';
import { paginate, type ParsedQuery } from '../common/query-builder';
import { DeploymentsService } from '../deploy/deployments.service';
import { McpIdempotencyService, requireIdemKey } from '../mcp/mcp-idempotency.service';
import { McpInvocationsService } from '../mcp/mcp-invocations.service';
import { ApprovalRequestsStore, approvalBlocker } from './approval-requests.store';

/** Expiry is derived at read time (GETs never write): pending past expiresAt counts as expired. */
function statusFilter(status: ApprovalStatus | undefined): Prisma.ApprovalRequestWhereInput {
  const now = new Date();
  if (!status) return {};
  if (status === 'pending') return { status: 'pending', expiresAt: { gt: now } };
  if (status === 'expired')
    return { OR: [{ status: 'expired' }, { status: 'pending', expiresAt: { lte: now } }] };
  return { status };
}

export interface ApprovalFilters {
  status?: ApprovalStatus;
  subjectType?: ApprovalSubjectType;
  environment?: string;
}

/**
 * Approval engine API (§4): inbox, detail, approve (step-up, human only, not requester, not the
 * requesting client's owner, plan-hash CAS, single use), reject, (re)request.
 */
@Injectable()
export class ApprovalsService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly store: ApprovalRequestsStore,
    private readonly authz: AuthzService,
    private readonly deployments: DeploymentsService,
    private readonly audit: AuditService,
    private readonly idem: McpIdempotencyService,
    private readonly invocations: McpInvocationsService,
  ) {}

  private visibility(user: AuthUser): Prisma.ApprovalRequestWhereInput | null {
    if (user.mcp) return { requestedByKind: 'mcp_client', requestedById: user.mcp.clientId };
    const scope = this.authz.serverWhere(user, 'apps.read');
    if (!scope) return null;
    return {};
  }

  private async serverIdsVisible(user: AuthUser): Promise<string[] | 'all'> {
    const scope = this.authz.serverWhere(user, 'apps.read');
    if (!scope) return [];
    if (Object.keys(scope).length === 0 && !user.mcp) return 'all';
    const rows = await this.prisma.server.findMany({ where: scope, select: { id: true } });
    return rows.map((r) => r.id);
  }

  private async views(user: AuthUser, rows: ApprovalRequest[]): Promise<ApprovalRequestView[]> {
    const userIds = new Set<string>();
    const clientIds = new Set<string>();
    for (const r of rows) {
      if (r.requestedById && r.requestedByKind === 'user') userIds.add(r.requestedById);
      if (r.requestedById && r.requestedByKind === 'mcp_client') clientIds.add(r.requestedById);
    }
    const [users, clients, apps, servers] = await Promise.all([
      this.prisma.user.findMany({
        where: { id: { in: [...userIds] } },
        select: { id: true, displayName: true },
      }),
      this.prisma.mcpClient.findMany({
        where: { id: { in: [...clientIds] } },
        select: { id: true, name: true, ownerUserId: true },
      }),
      this.prisma.application.findMany({
        where: { id: { in: [...new Set(rows.map((r) => r.applicationId))] } },
        select: { id: true, name: true },
      }),
      this.prisma.server.findMany({
        where: { id: { in: [...new Set(rows.map((r) => r.serverId))] } },
        select: { id: true, name: true, environment: true },
      }),
    ]);
    const uL = new Map(users.map((u) => [u.id, u.displayName]));
    const cL = new Map(clients.map((c) => [c.id, c]));
    const aL = new Map(apps.map((a) => [a.id, a.name]));
    const sL = new Map(servers.map((s) => [s.id, s]));
    return rows.map((r) => {
      const client = r.requestedById ? cL.get(r.requestedById) : undefined;
      const label =
        r.requestedByKind === 'mcp_client'
          ? client
            ? `AI: ${client.name}`
            : 'AI'
          : r.requestedByKind === 'system'
            ? 'System (webhook)'
            : (uL.get(r.requestedById ?? '') ?? null);
      const art = r.artifact as {
        image?: string;
        commitSha?: string | null;
        composeVersion?: number | null;
      };
      const server = sL.get(r.serverId);
      const canDecide =
        !user.mcp &&
        r.status === 'pending' &&
        r.expiresAt > new Date() &&
        r.requestedById !== user.id &&
        !(client && client.ownerUserId === user.id) &&
        !!server &&
        this.authz.can(user, 'approvals.decide', {
          serverId: r.serverId,
          environment: server.environment,
        });
      return {
        id: r.id,
        subjectType: r.subjectType as ApprovalSubjectType,
        subjectId: r.subjectId,
        requestedBy: {
          kind: r.requestedByKind as 'user' | 'mcp_client',
          id: r.requestedById ?? '',
          label,
        },
        environment: r.environment,
        target: {
          serverId: r.serverId,
          serverName: server?.name ?? null,
          applicationId: r.applicationId,
          applicationName: aL.get(r.applicationId) ?? null,
        },
        action: r.action,
        artifact: {
          image: art.image ?? '',
          commitSha: art.commitSha ?? null,
          composeVersion: art.composeVersion ?? null,
        },
        expectedVersion: r.expectedVersion,
        planHash: r.planHash,
        risk: r.risk as McpRiskClass,
        status: (r.status === 'pending' && r.expiresAt <= new Date()
          ? 'expired'
          : r.status) as ApprovalStatus,
        reason: r.reason,
        expiresAt: r.expiresAt.toISOString(),
        decidedBy: r.decidedBy,
        decidedAt: r.decidedAt?.toISOString() ?? null,
        invalidatedReason: r.invalidatedReason,
        createdAt: r.createdAt.toISOString(),
        allowedActions: canDecide ? ['approve', 'reject'] : [],
      };
    });
  }

  async list(user: AuthUser, f: ApprovalFilters, pq: ParsedQuery) {
    const vis = this.visibility(user);
    if (!vis) throw AppError.forbidden();
    const servers = await this.serverIdsVisible(user);
    const where: Prisma.ApprovalRequestWhereInput = {
      AND: [
        vis,
        servers === 'all' ? {} : { serverId: { in: servers } },
        statusFilter(f.status),
        f.subjectType ? { subjectType: f.subjectType } : {},
        f.environment ? { environment: f.environment } : {},
      ],
    };
    const [total, rows] = await Promise.all([
      this.prisma.approvalRequest.count({ where }),
      this.prisma.approvalRequest.findMany({
        where,
        orderBy: [{ [pq.sort]: pq.order }, { id: pq.order }],
        skip: pq.skip,
        take: pq.limit,
      }),
    ]);
    return new Paginated(await this.views(user, rows), paginate(pq, total));
  }

  private async load(user: AuthUser, id: string): Promise<ApprovalRequest> {
    const r = await this.prisma.approvalRequest.findUnique({ where: { id } });
    if (!r) throw AppError.notFound('Approval request');
    if (user.mcp && !(r.requestedByKind === 'mcp_client' && r.requestedById === user.mcp.clientId))
      throw AppError.notFound('Approval request');
    const server = await this.prisma.server.findUnique({
      where: { id: r.serverId },
      select: { id: true, environment: true },
    });
    if (
      !server ||
      !this.authz.can(user, 'apps.read', { serverId: server.id, environment: server.environment })
    )
      throw AppError.notFound('Approval request');
    return r;
  }

  /**
   * Detail. GETs never write: a pending deployment request whose plan changed is SHOWN as
   * invalidated (plan_changed); the approve call persists the invalidation and answers 409.
   */
  async get(user: AuthUser, id: string): Promise<ApprovalRequestView> {
    const r = await this.load(user, id);
    const v = (await this.views(user, [r]))[0]!;
    if (v.status === 'pending' && r.subjectType === 'deployment') {
      const current = await this.deployments.currentPlanHash(r.subjectId);
      if (current !== null && current !== r.planHash)
        return {
          ...v,
          status: 'invalidated',
          invalidatedReason: 'plan_changed',
          allowedActions: [],
        };
    }
    return v;
  }

  async approve(user: AuthUser, id: string, planHash: string, stepUp: string | undefined) {
    if (user.mcp)
      throw AppError.forbidden('AI clients can never approve', ERROR_CODES.AI_CANNOT_APPROVE);
    const r = await this.load(user, id);
    const ownerId =
      r.requestedByKind === 'mcp_client' && r.requestedById
        ? ((
            await this.prisma.mcpClient.findUnique({
              where: { id: r.requestedById },
              select: { ownerUserId: true },
            })
          )?.ownerUserId ?? null)
        : null;
    const block = approvalBlocker(r, { id: user.id, isAi: false }, ownerId);
    if (block) {
      await this.audit.record({
        actorId: user.id,
        action: 'approvals.approve',
        targetType: 'approval_request',
        targetId: id,
        result: 'denied',
        metadata: { reason: block.code },
      });
      throw block;
    }
    if (planHash !== r.planHash)
      throw AppError.conflict(
        'planHash does not match the request',
        ERROR_CODES.PLAN_HASH_MISMATCH,
        {
          planHash: r.planHash,
        },
      );
    await this.deployments.approve(user, r.subjectId, planHash, stepUp, 'approval');
    return this.get(user, id);
  }

  async reject(user: AuthUser, id: string, reason: string) {
    if (user.mcp)
      throw AppError.forbidden('AI clients can never approve', ERROR_CODES.AI_CANNOT_APPROVE);
    const r = await this.load(user, id);
    await this.authz.enforce(
      user,
      'approvals.decide',
      { serverId: r.serverId, environment: r.environment },
      { action: 'approvals.reject', targetType: 'approval_request', targetId: id },
    );
    await this.store.reject(id, user.id, reason);
    if (r.subjectType === 'deployment')
      await this.deployments.cancelForEngine(
        r.subjectId,
        { id: user.id, label: `${user.email} (approval rejected)`, code: 'APPROVAL_REJECTED' },
        'subject_cancelled',
      );
    await this.audit.record({
      actorId: user.id,
      action: 'approvals.reject',
      targetType: 'approval_request',
      targetId: id,
      result: 'success',
      metadata: { subjectId: r.subjectId, reason },
    });
    return this.get(user, id);
  }

  /**
   * POST /approvals (w3_approval_request): (re)request approval for a deployment awaiting approval
   * whose request expired or was never created. Idempotent: an existing pending request is returned.
   */
  async request(
    user: AuthUser,
    input: CreateApprovalRequestInput,
    rawKey: string | undefined,
  ): Promise<{ status: number; body: ApprovalRequestView }> {
    const tool = 'w3_approval_request';
    const key = user.mcp ? requireIdemKey(rawKey) : null;
    const hash = McpIdempotencyService.hash(input);
    if (user.mcp && key) {
      const hit = await this.idem.lookup(user.mcp.clientId, tool, key, hash);
      if (hit) return { status: hit.status, body: hit.result as ApprovalRequestView };
    }
    const d = await this.prisma.deployment.findUnique({ where: { id: input.subjectId } });
    if (!d) throw AppError.notFound('Deployment');
    // requester: the deployment's creator (MCP: the same client), or a human with apps.deploy
    if (user.mcp ? d.createdBy !== user.mcp.clientId : false) throw AppError.notFound('Deployment');
    const app = await this.prisma.application.findUnique({
      where: { id: d.applicationId },
      include: { server: { select: { id: true, environment: true } } },
    });
    if (!app) throw AppError.notFound('Deployment');
    await this.authz.enforce(
      user,
      user.mcp ? 'apps.read' : 'apps.deploy',
      { serverId: app.server.id, environment: app.server.environment },
      { action: 'approvals.request', targetType: 'deployment', targetId: d.id },
    );
    if (d.status !== 'awaiting_approval')
      throw AppError.conflict('The deployment is not awaiting approval', ERROR_CODES.CONFLICT, {
        status: d.status,
      });
    await this.store.expireStale();
    let row = await this.prisma.approvalRequest.findFirst({
      where: { subjectType: 'deployment', subjectId: d.id, status: 'pending' },
    });
    let status = 200;
    if (!row) {
      const current = await this.deployments.currentPlanHash(d.id);
      if (current !== d.planHash)
        throw AppError.conflict(
          'The plan changed since the deployment was requested; create a new deployment',
          ERROR_CODES.APPROVAL_INVALIDATED,
        );
      row = await this.prisma.$transaction((tx) =>
        this.store.createInTx(tx, {
          subjectType: 'deployment',
          subjectId: d.id,
          requester: ApprovalRequestsStore.requesterOf(user, user.id),
          environment: app.server.environment,
          serverId: app.serverId,
          applicationId: app.id,
          action: d.trigger === 'rollback' ? 'deployment.rollback' : 'deployment.create',
          artifact: { image: d.image, commitSha: d.commitSha, composeVersion: null },
          expectedVersion: d.previousDeploymentId,
          planHash: d.planHash,
          risk: 'HIGH',
          reason: input.reason ?? null,
        }),
      );
      status = 201;
      await this.audit.record({
        actorId: user.id,
        action: 'approvals.request',
        targetType: 'approval_request',
        targetId: row.id,
        result: 'success',
        metadata: { subjectId: d.id },
      });
    }
    const view = (await this.views(user, [row]))[0]!;
    if (user.mcp) {
      await this.invocations.attach(user.mcp.invocationId, {
        resourceType: 'approval_request',
        resourceId: row.id,
      });
      if (key) await this.idem.store(user.mcp.clientId, tool, key, hash, { status, result: view });
    }
    return { status, body: view };
  }
}
