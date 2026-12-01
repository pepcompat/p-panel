import { Injectable } from '@nestjs/common';
import type { AiTimelineEntry, AiTimelineResponse } from '@ppanel/shared-contracts';
import { ApprovalsService } from '../approvals/approvals.service';
import { PrismaService } from '../common/prisma.service';
import type { AuthUser } from '../common/principal';
import { DeploymentsService } from '../deploy/deployments.service';
import { McpInvocationsService } from './mcp-invocations.service';

const RUNNING_STEPS = ['pull_start', 'compose_apply', 'start_target', 'route_switch'];

/** AI job timeline (contract §6): "AI proposed" vs "Center authorized / executed / verified". */
@Injectable()
export class McpTimelineService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly deployments: DeploymentsService,
    private readonly approvals: ApprovalsService,
    private readonly invocations: McpInvocationsService,
  ) {}

  async forDeployment(user: AuthUser, id: string): Promise<AiTimelineResponse> {
    const d = await this.deployments.get(user, id); // access check (404 out of scope)
    const client = d.createdBy
      ? await this.prisma.mcpClient.findUnique({
          where: { id: d.createdBy },
          select: { id: true, name: true },
        })
      : null;
    const req = await this.prisma.approvalRequest.findFirst({
      where: { subjectType: 'deployment', subjectId: id },
      orderBy: { createdAt: 'desc' },
    });
    const approval = req ? await this.approvals.get(user, req.id).catch(() => null) : null;
    const invRows = await this.prisma.mcpToolInvocation.findMany({
      where: { resourceId: id },
      orderBy: { createdAt: 'asc' },
    });
    const e: AiTimelineEntry[] = [];
    const by = client ? 'ai' : 'human';
    e.push({
      phase: 'requested',
      at: d.createdAt,
      actor: by,
      label: client ? `AI proposed (${client.name})` : `Requested by ${d.createdByLabel ?? 'user'}`,
      ...(d.reason ? { detail: d.reason } : {}),
    });
    e.push({
      phase: 'planning',
      at: d.createdAt,
      actor: 'center',
      label: `Center planned ${d.planHash.slice(0, 12)}…`,
    });
    const pre = d.steps.find((s) => s.name === 'preflight');
    if (pre)
      e.push({
        phase: 'validation',
        at: pre.finishedAt ?? d.createdAt,
        actor: 'center',
        label:
          pre.status === 'failed' ? 'Center validation failed' : 'Center validated (preflight)',
        ...(pre.message ? { detail: pre.message } : {}),
      });
    if (d.approval.required)
      e.push({
        phase: 'awaiting_approval',
        at: req?.createdAt.toISOString() ?? d.createdAt,
        actor: 'center',
        label: 'Awaiting human approval',
        ...(req?.invalidatedReason ? { detail: `invalidated: ${req.invalidatedReason}` } : {}),
      });
    if (d.approval.approvedAt)
      e.push({
        phase: 'queued',
        at: d.approval.approvedAt,
        actor: 'human',
        label: 'Center authorized (human approval)',
      });
    const run = d.steps.find((s) => RUNNING_STEPS.includes(s.name) && s.startedAt);
    if (run)
      e.push({ phase: 'running', at: run.startedAt!, actor: 'center', label: 'Center executing' });
    const hc = d.steps.find((s) => s.name === 'health_check' && s.startedAt);
    if (hc)
      e.push({ phase: 'verify', at: hc.startedAt!, actor: 'center', label: 'Center verifying' });
    if (d.finishedAt) {
      const code = d.error?.code;
      const phase =
        d.status === 'succeeded'
          ? 'completed'
          : d.status === 'rolled_back' || d.status === 'rollback_pending'
            ? 'rollback'
            : d.status === 'cancelled'
              ? code === 'CANCELLED_BY_REVOCATION'
                ? 'cancelled_by_revocation'
                : 'cancelled'
              : 'failed';
      e.push({
        phase,
        at: d.finishedAt,
        actor: 'center',
        label: phase === 'completed' ? 'Center verified' : `Ended: ${d.status}`,
        ...(d.error?.message ? { detail: d.error.message } : {}),
      });
    }
    return {
      deploymentId: id,
      requestedBy: client
        ? { kind: 'mcp_client', id: client.id, label: `AI: ${client.name}` }
        : { kind: 'user', id: d.createdBy, label: d.createdByLabel ?? null },
      artifact: { image: d.image, commitSha: d.sourceRef?.commitSha ?? null },
      approval,
      invocations: await this.invocations.view(invRows),
      entries: e.sort((a, b) => a.at.localeCompare(b.at)),
    };
  }
}
