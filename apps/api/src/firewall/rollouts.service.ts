/**
 * P11 rollouts API (§6, §7): plan → 422 on blocking findings (audit only) → awaiting_approval | ready
 * → approve (approvals.decide, step-up, approver ≠ creator, plan-hash CAS, PLAN_STALE) → start
 * (acknowledged risks) → durable worker. Resume / retry / restore / cancel.
 */
import { Injectable } from '@nestjs/common';
import {
  type CreateFirewallRolloutInput,
  ERROR_CODES,
  type FirewallPlanBlockedDetails,
  type FirewallPreflightResult,
  type FirewallRisk,
  type FirewallRolloutAction,
  type FirewallRolloutDetail,
  type FirewallRolloutStatus,
  type FirewallRolloutView,
  FIREWALL_TARGET_STATUSES,
  type FirewallTargetStatus,
  type Permission,
} from '@ppanel/shared-contracts';
import type {
  FirewallBackend as BackendRow,
  FirewallRollout as RolloutRow,
  FirewallRolloutTarget as TargetRow,
  Prisma,
} from '@prisma/client';
import { AuditService } from '../audit/audit.service';
import { AuthService } from '../auth/auth.service';
import { AuthzService } from '../auth/authz.service';
import { AppError } from '../common/app-error';
import { Paginated } from '../common/envelope';
import { uuidv7 } from '../common/ids';
import { PrismaService } from '../common/prisma.service';
import type { AuthUser } from '../common/principal';
import { buildWhere, type FieldMap, paginate, type ParsedQuery } from '../common/query-builder';
import { serverNames, userLabels } from '../ssh/ssh-common';
import { json, toTargetView } from './firewall-common';
import { type Plan, type PlannedTarget, FirewallPlanner } from './firewall-planner';
import { FirewallService } from './firewall.service';
import { FirewallRolloutWorker } from './rollout-worker';

export const ROLLOUT_FIELDS: FieldMap = {
  status: { prop: 'status', type: 'string' },
  policy_id: { prop: 'policyId', type: 'uuid' },
  version_id: { prop: 'versionId', type: 'uuid' },
  created_at: { prop: 'createdAt', type: 'date' },
};

interface StoredPlan {
  versionSha256: string;
  risk: FirewallRisk;
  requiredAcknowledgements: string[];
  targets: Array<{
    backendId: string | null;
    serverId: string | null;
    preflight: FirewallPreflightResult;
    effectiveSha256: string;
    observedSha256: string | null;
  }>;
}

type RolloutWithTargets = RolloutRow & {
  targets: Array<TargetRow & { backend: Pick<BackendRow, 'kind'> }>;
  policy: { name: string };
  version: { version: number };
};

const LOCKOUT_CODES = new Set(['LOCKOUT_SSH', 'LOCKOUT_CENTER_PATH']);

/** Canary first (§6): given servers, else first non-production target, else the first one. */
export function orderTargets<T extends { serverId: string | null; production: boolean }>(
  targets: T[],
  canaryServerIds?: string[],
): Array<T & { stage: 'canary' | 'batch'; position: number }> {
  if (targets.length <= 1)
    return targets.map((t, i) => ({ ...t, stage: 'batch' as const, position: i }));
  let canary = canaryServerIds?.length
    ? targets.filter((t) => t.serverId && canaryServerIds.includes(t.serverId))
    : [];
  if (canary.length === 0) canary = [targets.find((t) => !t.production) ?? targets[0]!];
  const rest = targets.filter((t) => !canary.includes(t));
  return [
    ...canary.map((t) => ({ ...t, stage: 'canary' as const })),
    ...rest.map((t) => ({ ...t, stage: 'batch' as const })),
  ].map((t, position) => ({ ...t, position }));
}

/** Rollout status allows the action (permissions checked separately). */
export function rolloutActions(
  status: FirewallRolloutStatus,
  targets: Array<{ status: string; stage: string; phase?: string | null }>,
): FirewallRolloutAction[] {
  const out: FirewallRolloutAction[] = [];
  const inflight = targets.some(
    (t) => ['applying', 'verifying'].includes(t.status) || (t.status === 'restoring' && t.phase),
  );
  if (status === 'awaiting_approval') out.push('approve');
  if (status === 'ready') out.push('start');
  if (['partially_applied', 'failed', 'paused'].includes(status) && !inflight) {
    const canaryBad = targets.some(
      (t) => t.stage === 'canary' && ['failed', 'rolled_back'].includes(t.status),
    );
    if (targets.some((t) => t.status === 'pending') && !canaryBad) out.push('resume');
    if (targets.some((t) => t.status === 'failed' || t.status === 'rolled_back')) out.push('retry');
  }
  if (
    ['completed', 'partially_applied', 'failed', 'cancelled'].includes(status) &&
    !inflight &&
    targets.some((t) => t.status === 'committed')
  )
    out.push('restore');
  if (
    ['awaiting_approval', 'ready', 'running', 'paused', 'partially_applied', 'failed'].includes(
      status,
    )
  )
    out.push('cancel');
  return out;
}

@Injectable()
export class FirewallRolloutsService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly authz: AuthzService,
    private readonly auth: AuthService,
    private readonly audit: AuditService,
    private readonly planner: FirewallPlanner,
    private readonly firewall: FirewallService,
    private readonly worker: FirewallRolloutWorker,
  ) {}

  // ---------------------------------------------------------------- views

  private async load(id: string): Promise<RolloutWithTargets> {
    const r = await this.prisma.firewallRollout.findUnique({
      where: { id },
      include: {
        targets: { orderBy: { position: 'asc' }, include: { backend: { select: { kind: true } } } },
        policy: { select: { name: true } },
        version: { select: { version: true } },
      },
    });
    if (!r) throw AppError.notFound('Firewall rollout');
    return r;
  }

  private async scopes(targets: Array<{ serverId: string | null }>) {
    return serverNames(
      this.prisma,
      targets.map((t) => t.serverId).filter((x): x is string => !!x),
    );
  }

  private canSee(
    user: AuthUser,
    perm: Permission,
    t: { serverId: string | null },
    names: Map<string, { name: string; environment: string }>,
  ): boolean {
    if (this.authz.can(user, perm)) return true;
    if (!t.serverId) return false;
    const s = names.get(t.serverId);
    return !!s && this.authz.can(user, perm, { serverId: t.serverId, environment: s.environment });
  }

  /** Visible = global reader, or at least one target server readable (others hidden). */
  private async loadVisible(user: AuthUser, id: string) {
    const r = await this.load(id);
    const names = await this.scopes(r.targets);
    const visible = r.targets.filter((t) => this.canSee(user, 'fleet.read', t, names));
    if (!this.authz.can(user, 'fleet.read') && visible.length === 0)
      throw AppError.notFound('Firewall rollout');
    return { r, names, visible };
  }

  /** Writes need `perm` covering every target (cloud targets: global). */
  private async enforceAll(
    user: AuthUser,
    perm: Permission,
    r: RolloutWithTargets,
    names: Map<string, { name: string; environment: string }>,
    action: string,
  ): Promise<void> {
    const audit = { action, targetType: 'firewall_rollout', targetId: r.id };
    if (this.authz.can(user, perm)) return;
    for (const t of r.targets) {
      const s = t.serverId ? names.get(t.serverId) : undefined;
      await this.authz.enforce(
        user,
        perm,
        s ? { serverId: t.serverId!, environment: s.environment } : undefined,
        audit,
      );
    }
  }

  private async view(
    user: AuthUser,
    r: RolloutWithTargets,
    names: Map<string, { name: string; environment: string }>,
  ): Promise<FirewallRolloutView> {
    const labels = await userLabels(this.prisma, [r.createdBy, r.approvedBy]);
    const counts = Object.fromEntries(FIREWALL_TARGET_STATUSES.map((s) => [s, 0])) as Record<
      FirewallTargetStatus,
      number
    >;
    for (const t of r.targets) counts[t.status as FirewallTargetStatus]++;
    const plan = r.plan as unknown as StoredPlan;
    const status = r.status as FirewallRolloutStatus;
    const can = (perm: Permission) =>
      this.authz.can(user, perm) ||
      r.targets.every((t) => !!t.serverId && this.canSee(user, perm, t, names));
    const actions = rolloutActions(status, r.targets).filter((a) =>
      a === 'approve' ? can('approvals.decide') && r.createdBy !== user.id : can('policies.manage'),
    );
    return {
      id: r.id,
      policyId: r.policyId,
      policyName: r.policy.name,
      versionId: r.versionId,
      version: r.version.version,
      status,
      planHash: r.planHash,
      risk: plan.risk,
      requiredAcknowledgements:
        plan.requiredAcknowledgements as FirewallRolloutView['requiredAcknowledgements'],
      approvalRequired: r.approvalRequired,
      approvedBy: r.approvedBy,
      approvedByLabel: r.approvedBy ? (labels.get(r.approvedBy) ?? null) : null,
      approvedAt: r.approvedAt?.toISOString() ?? null,
      canaryTargetIds: r.canaryTargetIds,
      batchSize: r.batchSize,
      rollbackAfterSec: r.rollbackAfterSec,
      acknowledgedRisks: r.acknowledgedRisks,
      createdBy: r.createdBy,
      createdByLabel: labels.get(r.createdBy) ?? null,
      createdAt: r.createdAt.toISOString(),
      startedAt: r.startedAt?.toISOString() ?? null,
      finishedAt: r.finishedAt?.toISOString() ?? null,
      counts: { ...counts, total: r.targets.length },
      allowedActions: actions,
    };
  }

  async get(user: AuthUser, id: string): Promise<FirewallRolloutDetail> {
    const { r, names, visible } = await this.loadVisible(user, id);
    const plan = r.plan as unknown as StoredPlan;
    const visibleBackends = new Set(visible.map((t) => t.backendId));
    return {
      ...(await this.view(user, r, names)),
      targets: visible.map((t) => toTargetView(t, names)),
      plan: plan.targets
        .filter((p) => p.backendId && visibleBackends.has(p.backendId))
        .map((p) => ({
          backendId: p.backendId,
          serverId: p.serverId,
          preflight: p.preflight,
          effectiveSha256: p.effectiveSha256,
        })),
    };
  }

  async list(user: AuthUser, pq: ParsedQuery): Promise<Paginated<FirewallRolloutView>> {
    const filters = buildWhere(pq, ROLLOUT_FIELDS) as Prisma.FirewallRolloutWhereInput;
    let where: Prisma.FirewallRolloutWhereInput = filters;
    if (!this.authz.can(user, 'fleet.read')) {
      const sw = this.authz.serverWhere(user, 'fleet.read');
      const ids = sw
        ? (await this.prisma.server.findMany({ where: sw, select: { id: true } })).map((s) => s.id)
        : [];
      where = { AND: [filters, { targets: { some: { serverId: { in: ids } } } }] };
    }
    const [total, rows] = await Promise.all([
      this.prisma.firewallRollout.count({ where }),
      this.prisma.firewallRollout.findMany({
        where,
        orderBy: [{ [pq.sort]: pq.order }, { id: 'asc' }],
        skip: pq.skip,
        take: pq.limit,
        include: {
          targets: {
            orderBy: { position: 'asc' },
            include: { backend: { select: { kind: true } } },
          },
          policy: { select: { name: true } },
          version: { select: { version: true } },
        },
      }),
    ]);
    const names = await this.scopes(rows.flatMap((r) => r.targets));
    const out: FirewallRolloutView[] = [];
    for (const r of rows) out.push(await this.view(user, r, names));
    return new Paginated(out, paginate(pq, total));
  }

  // ---------------------------------------------------------------- create

  async create(user: AuthUser, input: CreateFirewallRolloutInput): Promise<FirewallRolloutDetail> {
    await this.authz.enforce(user, 'policies.manage', undefined, {
      action: 'firewall.rollout.create',
      targetType: 'firewall_policy',
      targetId: input.policyId,
    });
    const { policy, version } = await this.firewall.loadPolicyVersion(
      input.policyId,
      input.versionId,
    );
    if (policy.archivedAt)
      throw AppError.conflict('Policy is archived', ERROR_CODES.FIREWALL_STATE_INVALID);
    const plan = await this.planner.plan(policy, version);
    if (plan.targets.length === 0)
      throw AppError.validation({ policyId: ['the policy reaches no firewall target'] });
    const blocked = plan.targets.filter((t) => t.preflight.blocking);
    if (blocked.length) {
      const codes = [
        ...new Set(
          blocked.flatMap((t) =>
            t.preflight.findings.filter((f) => f.severity === 'blocking').map((f) => f.code),
          ),
        ),
      ].sort();
      const code = codes.some((c) => LOCKOUT_CODES.has(c)) ? 'MANAGEMENT_LOCKOUT' : codes[0]!;
      const details: FirewallPlanBlockedDetails = {
        targets: blocked.map((t) => ({
          backendId: t.backendId,
          serverId: t.serverId,
          serverName: t.serverName,
          findings: t.preflight.findings.filter((f) => f.severity === 'blocking'),
        })),
      };
      await this.audit.record({
        actorId: user.id,
        action: 'firewall.plan.blocked',
        targetType: 'firewall_policy',
        targetId: policy.id,
        result: 'denied',
        metadata: {
          versionId: version.id,
          version: version.version,
          code,
          findingCodes: codes,
          blockedTargets: blocked.length,
          targets: plan.targets.length,
          planHash: plan.view.planHash,
        },
      });
      throw new AppError(
        422,
        code,
        code === 'MANAGEMENT_LOCKOUT'
          ? 'The plan would cut a protected management path'
          : `The plan is blocked: ${codes.join(', ')}`,
        details,
      );
    }
    await this.assertCloudWritable(plan);
    const ordered = orderTargets(plan.targets, input.canaryServerIds);
    const approvalRequired = plan.targets.some((t) => t.production);
    const id = uuidv7();
    const targetIds = ordered.map(() => uuidv7());
    const stored: StoredPlan = {
      versionSha256: version.sha256,
      risk: plan.view.risk,
      requiredAcknowledgements: plan.view.requiredAcknowledgements,
      targets: plan.targets.map((t) => ({
        backendId: t.backendId,
        serverId: t.serverId,
        preflight: t.preflight,
        effectiveSha256: t.effectiveSha256,
        observedSha256: t.observedSha256,
      })),
    };
    await this.prisma.$transaction(async (tx) => {
      await tx.firewallRollout.create({
        data: {
          id,
          policyId: policy.id,
          versionId: version.id,
          status: approvalRequired ? 'awaiting_approval' : 'ready',
          plan: json(stored),
          planHash: plan.view.planHash,
          approvalRequired,
          canaryTargetIds: ordered
            .map((t, i) => (t.stage === 'canary' ? targetIds[i]! : null))
            .filter((x): x is string => !!x),
          batchSize: input.batchSize,
          rollbackAfterSec: input.rollbackAfterSec,
          createdBy: user.id,
        },
      });
      await tx.firewallRolloutTarget.createMany({
        data: ordered.map((t, i) => ({
          id: targetIds[i]!,
          rolloutId: id,
          backendId: t.backendId!,
          serverId: t.serverId,
          stage: t.stage,
          position: t.position,
          status: 'pending',
          // the backend kind is pinned here: the worker refuses (BACKEND_CHANGED) if the server's backend changes
          desired: json(t.desired ? { ...t.desired, backendKind: t.backendKind } : t.desired),
          previousRules: t.previous ? json(t.previous) : undefined,
        })),
      });
      await this.audit.record(
        {
          actorId: user.id,
          action: 'firewall.rollout.create',
          targetType: 'firewall_rollout',
          targetId: id,
          result: 'success',
          metadata: {
            policyId: policy.id,
            versionId: version.id,
            version: version.version,
            targets: ordered.length,
            approvalRequired,
            planHash: plan.view.planHash,
            risk: plan.view.risk,
          },
        },
        tx,
      );
    });
    return this.get(user, id);
  }

  private async assertCloudWritable(plan: Plan): Promise<void> {
    const cloud = plan.targets.filter((t) => t.backendKind === 'do_cloud' && t.backendId);
    if (!cloud.length) return;
    const rows = await this.prisma.firewallBackend.findMany({
      where: { id: { in: cloud.map((t) => t.backendId!) } },
      include: { integration: { select: { firewallWrite: true } } },
    });
    if (rows.some((b) => !b.integration?.firewallWrite))
      throw AppError.conflict(
        'DigitalOcean firewall writes are not enabled for this integration',
        ERROR_CODES.CLOUD_WRITE_DISABLED,
      );
  }

  /** Recompute the plan of an existing rollout (same policy + version) → PLAN_STALE when changed. */
  private async assertFresh(r: RolloutWithTargets): Promise<void> {
    const { policy, version } = await this.firewall.loadPolicyVersion(r.policyId, r.versionId);
    const plan = await this.planner.plan(policy, version);
    const sameTargets =
      plan.targets
        .map((t) => t.backendId)
        .sort()
        .join(',') ===
      r.targets
        .map((t) => t.backendId)
        .sort()
        .join(',');
    if (!sameTargets || plan.view.planHash !== r.planHash || plan.view.blocking)
      throw AppError.conflict(
        'The plan inputs changed since this rollout was created; create a new rollout',
        ERROR_CODES.PLAN_STALE,
        { planHash: r.planHash, currentPlanHash: plan.view.planHash, blocking: plan.view.blocking },
      );
  }

  // ---------------------------------------------------------------- approve / start

  async approve(
    user: AuthUser,
    id: string,
    pinned: string | undefined,
    stepUp: string | undefined,
  ): Promise<FirewallRolloutDetail> {
    const { r, names } = await this.loadVisible(user, id);
    await this.enforceAll(user, 'approvals.decide', r, names, 'firewall.rollout.approve');
    if (r.createdBy === user.id) {
      await this.audit.record({
        actorId: user.id,
        action: 'firewall.rollout.approve',
        targetType: 'firewall_rollout',
        targetId: id,
        result: 'denied',
        metadata: { reason: 'self_approval' },
      });
      throw AppError.forbidden(
        'The creator of a rollout cannot approve it',
        ERROR_CODES.SELF_APPROVAL_FORBIDDEN,
      );
    }
    this.auth.assertStepUp(user, stepUp);
    if (r.status !== 'awaiting_approval')
      throw AppError.conflict(`Rollout is ${r.status}`, ERROR_CODES.FIREWALL_STATE_INVALID);
    if (pinned !== undefined && pinned !== r.planHash)
      throw AppError.conflict(
        'planHash does not match the rollout',
        ERROR_CODES.PLAN_HASH_MISMATCH,
        {
          planHash: r.planHash,
        },
      );
    await this.assertFresh(r);
    await this.prisma.$transaction(async (tx) => {
      const u = await tx.firewallRollout.updateMany({
        where: { id, status: 'awaiting_approval', planHash: r.planHash, approvedBy: null },
        data: { status: 'ready', approvedBy: user.id, approvedAt: new Date() },
      });
      if (u.count !== 1)
        throw AppError.conflict(
          'Rollout changed concurrently',
          ERROR_CODES.APPROVAL_ALREADY_EXISTS,
        );
      await this.audit.record(
        {
          actorId: user.id,
          action: 'firewall.rollout.approve',
          targetType: 'firewall_rollout',
          targetId: id,
          result: 'success',
          diff: { planHash: r.planHash },
          metadata: { creatorId: r.createdBy, planHash: r.planHash, policyId: r.policyId },
        },
        tx,
      );
    });
    return this.get(user, id);
  }

  private async writeGate(
    user: AuthUser,
    id: string,
    action: string,
    stepUp: string | undefined,
  ): Promise<RolloutWithTargets> {
    const { r, names } = await this.loadVisible(user, id);
    await this.enforceAll(user, 'policies.manage', r, names, action);
    if (r.approvalRequired) this.auth.assertStepUp(user, stepUp);
    return r;
  }

  async start(
    user: AuthUser,
    id: string,
    acknowledged: string[],
    stepUp: string | undefined,
  ): Promise<FirewallRolloutDetail> {
    const r = await this.writeGate(user, id, 'firewall.rollout.start', stepUp);
    if (r.status === 'awaiting_approval')
      throw AppError.conflict('The rollout needs an approval first', ERROR_CODES.APPROVAL_REQUIRED);
    if (r.status !== 'ready')
      throw AppError.conflict(`Rollout is ${r.status}`, ERROR_CODES.FIREWALL_STATE_INVALID);
    const plan = r.plan as unknown as StoredPlan;
    const missing = plan.requiredAcknowledgements.filter((c) => !acknowledged.includes(c));
    if (missing.length)
      throw new AppError(
        422,
        ERROR_CODES.RISK_NOT_ACKNOWLEDGED,
        'High findings must be acknowledged before the rollout starts',
        { missing },
      );
    await this.assertFresh(r);
    await this.prisma.$transaction(async (tx) => {
      const u = await tx.firewallRollout.updateMany({
        where: { id, status: 'ready' },
        data: {
          status: 'running',
          startedAt: new Date(),
          acknowledgedRisks: [...new Set(acknowledged)].sort(),
        },
      });
      if (u.count !== 1)
        throw AppError.conflict('Rollout changed concurrently', ERROR_CODES.FIREWALL_STATE_INVALID);
      await this.audit.record(
        {
          actorId: user.id,
          action: 'firewall.rollout.start',
          targetType: 'firewall_rollout',
          targetId: id,
          result: 'success',
          metadata: { acknowledgedRisks: acknowledged, targets: r.targets.length },
        },
        tx,
      );
    });
    await this.worker.advance(id);
    return this.get(user, id);
  }

  // ---------------------------------------------------------------- resume / retry / restore / cancel

  private async transition(
    user: AuthUser,
    r: RolloutWithTargets,
    action: 'resume' | 'retry' | 'restore' | 'cancel',
    apply: (tx: Prisma.TransactionClient) => Promise<Record<string, unknown>>,
  ): Promise<void> {
    await this.prisma.$transaction(async (tx) => {
      const meta = await apply(tx);
      await this.audit.record(
        {
          actorId: user.id,
          action: `firewall.rollout.${action}`,
          targetType: 'firewall_rollout',
          targetId: r.id,
          result: 'success',
          metadata: { previousStatus: r.status, ...meta },
        },
        tx,
      );
    });
  }

  private assertAllowed(r: RolloutWithTargets, action: FirewallRolloutAction): void {
    if (!rolloutActions(r.status as FirewallRolloutStatus, r.targets).includes(action))
      throw AppError.conflict(
        `Cannot ${action} a rollout that is ${r.status}`,
        ERROR_CODES.FIREWALL_STATE_INVALID,
      );
  }

  private casStatus(
    tx: Prisma.TransactionClient,
    r: RolloutWithTargets,
    data: Prisma.FirewallRolloutUpdateManyMutationInput,
  ) {
    return tx.firewallRollout
      .updateMany({ where: { id: r.id, status: r.status, updatedAt: r.updatedAt }, data })
      .then((u) => {
        if (u.count !== 1)
          throw AppError.conflict(
            'Rollout changed concurrently',
            ERROR_CODES.FIREWALL_STATE_INVALID,
          );
      });
  }

  async resume(user: AuthUser, id: string, stepUp: string | undefined) {
    const r = await this.writeGate(user, id, 'firewall.rollout.resume', stepUp);
    this.assertAllowed(r, 'resume');
    await this.transition(user, r, 'resume', async (tx) => {
      await this.casStatus(tx, r, { status: 'running', finishedAt: null });
      return { pending: r.targets.filter((t) => t.status === 'pending').length };
    });
    await this.worker.advance(id);
    return this.get(user, id);
  }

  async retry(user: AuthUser, id: string, stepUp: string | undefined) {
    const r = await this.writeGate(user, id, 'firewall.rollout.retry', stepUp);
    this.assertAllowed(r, 'retry');
    await this.transition(user, r, 'retry', async (tx) => {
      await this.casStatus(tx, r, { status: 'running', finishedAt: null });
      const u = await tx.firewallRolloutTarget.updateMany({
        where: { rolloutId: id, status: { in: ['failed', 'rolled_back'] } },
        data: {
          status: 'pending',
          phase: null,
          jobId: null,
          applyId: null,
          appliedAt: null,
          deadline: null,
          errorCode: null,
          error: null,
          verification: json(null),
        },
      });
      return { retried: u.count };
    });
    await this.worker.advance(id);
    return this.get(user, id);
  }

  async restore(user: AuthUser, id: string, stepUp: string | undefined) {
    const r = await this.writeGate(user, id, 'firewall.rollout.restore', stepUp);
    this.assertAllowed(r, 'restore');
    await this.transition(user, r, 'restore', async (tx) => {
      await this.casStatus(tx, r, { status: 'restoring', finishedAt: null });
      const u = await tx.firewallRolloutTarget.updateMany({
        where: { rolloutId: id, status: 'committed' },
        data: { status: 'restoring', phase: null, jobId: null, errorCode: null, error: null },
      });
      return { restoring: u.count };
    });
    await this.worker.advance(id);
    return this.get(user, id);
  }

  async cancel(user: AuthUser, id: string, stepUp: string | undefined) {
    const r = await this.writeGate(user, id, 'firewall.rollout.cancel', stepUp);
    this.assertAllowed(r, 'cancel');
    await this.transition(user, r, 'cancel', async (tx) => {
      await this.casStatus(tx, r, { status: 'cancelled', finishedAt: new Date() });
      const u = await tx.firewallRolloutTarget.updateMany({
        where: { rolloutId: id, status: 'pending' },
        data: { status: 'skipped' },
      });
      return { skipped: u.count };
    });
    return this.get(user, id);
  }

  /** test/ops seam: the plan of a rollout's policy version as it would be computed now. */
  async replan(id: string): Promise<PlannedTarget[]> {
    const r = await this.load(id);
    const { policy, version } = await this.firewall.loadPolicyVersion(r.policyId, r.versionId);
    return (await this.planner.plan(policy, version)).targets;
  }
}
