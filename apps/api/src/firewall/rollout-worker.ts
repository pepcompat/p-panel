/**
 * P11 durable rollout worker (§6). All state lives in `firewall_rollouts` / `firewall_rollout_targets`;
 * every transition is a compare-and-set on the target's (status, phase), so a restarted Center (or a
 * second instance) resumes exactly where the previous one stopped.
 *
 * Host target:  pending → applying[apply job] → verifying[verify] → verifying[confirm job] → committed
 *                                                            ↘ verifying[rollback job] → rolled_back
 *               unreachable agent: verifying[outcome] until a heartbeat reports the watchdog outcome
 *               or deadline + 5 min → failed OUTCOME_UNKNOWN.
 * Cloud target: pending → (GET + PUT) verifying[verify] → committed | PUT previous → rolled_back
 *               (Center-side timed rollback: the deadline is checked here, not in the request).
 * Restore re-applies `previous_rules` with the same safety; status `restoring` → `restored`.
 * A rollout stops on its first failed / rolled-back target and is never `completed` unless every
 * target is `committed`.
 */
import {
  Inject,
  Injectable,
  type OnApplicationBootstrap,
  type OnApplicationShutdown,
  type OnModuleInit,
} from '@nestjs/common';
import {
  FIREWALL_CONFIRM_MARGIN_SEC,
  FIREWALL_DEFAULTS_ACCEPT,
  FIREWALL_OUTCOME_UNKNOWN_AFTER_SEC,
  firewallApplyResultSchema,
  firewallConfirmResultSchema,
  type FirewallDefaults,
  type FirewallVerification,
  type HeartbeatFirewall,
  policyAllowsPath,
  type ResolvedFirewallRule,
} from '@ppanel/shared-contracts';
import type {
  FirewallBackend as BackendRow,
  FirewallRollout as RolloutRow,
  FirewallRolloutTarget as TargetRow,
  Prisma,
} from '@prisma/client';
import { AuditService } from '../audit/audit.service';
import { AppError } from '../common/app-error';
import { uuidv7 } from '../common/ids';
import { logger } from '../common/logger';
import { PrismaService } from '../common/prisma.service';
import { APP_CONFIG, type AppConfig } from '../config/config';
import { type FinishedJob, JobHooks } from '../jobs/job-hooks';
import { JobsService } from '../jobs/jobs.service';
import type { DoFirewall, DoFirewallRule } from '../network/do-client';
import { ProviderService } from '../network/provider.service';
import {
  canonicalSha,
  type CloudState,
  cloudStateOf,
  defaultTcpProbe,
  json,
  renderDoRules,
  type TcpProbe,
} from './firewall-common';
import { FirewallService } from './firewall.service';

export const APPLY_JOB_TTL_SEC = 600;
const SSH_PROBE_TIMEOUT_MS = 5_000;
const IN_FLIGHT = ['applying', 'verifying', 'restoring'];
const EXECUTED_CODES = new Set([
  'AGENT_INTERRUPTED',
  'HANDLER_TIMEOUT',
  'AGENT_STATE_WRITE_FAILED',
]);

type Target = TargetRow & { backend: BackendRow; rollout: RolloutRow };

/** Backend kind pinned on this target when the rollout was planned (desired.backendKind). */
function plannedBackendKind(t: Target): string | null {
  const d = t.desired as { backendKind?: string | null } | null;
  return d?.backendKind ?? null;
}

interface Desired {
  rules: ResolvedFirewallRule[];
  defaults: FirewallDefaults;
}
interface HostPrevious {
  present: boolean;
  rules: ResolvedFirewallRule[];
  defaults: FirewallDefaults | null;
  sha256: string | null;
}
interface CloudPrevious {
  inbound: DoFirewallRule[];
  outbound: DoFirewallRule[];
}

const sec = (n: number) => n * 1000;

@Injectable()
export class FirewallRolloutWorker
  implements OnModuleInit, OnApplicationBootstrap, OnApplicationShutdown
{
  /** test seam: Center → SSH endpoint TCP connect */
  tcpProbe: TcpProbe = defaultTcpProbe;
  /** test seam */
  clock: () => Date = () => new Date();
  private timer: NodeJS.Timeout | undefined;
  private ticking: Promise<void> | null = null;

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly jobs: JobsService,
    private readonly hooks: JobHooks,
    private readonly firewall: FirewallService,
    private readonly providers: ProviderService,
    @Inject(APP_CONFIG) private readonly config: AppConfig,
  ) {}

  onModuleInit(): void {
    for (const type of ['firewall.apply', 'firewall.confirm', 'firewall.rollback'])
      this.hooks.register(type, (j) => this.onJob(j));
    this.hooks.registerReconciler(() => this.tick());
  }

  onApplicationBootstrap(): void {
    if (this.config.NODE_ENV === 'test') return; // tests drive ticks explicitly
    this.timer = setInterval(() => void this.tick(), this.config.PPANEL_FIREWALL_SWEEP_INTERVAL_MS);
    this.timer.unref();
  }

  onApplicationShutdown(): void {
    if (this.timer) clearInterval(this.timer);
  }

  // ---------------------------------------------------------------- loop

  /** One pass: reconcile in-flight targets (missed hooks, verification, timeouts), advance rollouts. */
  tick(): Promise<void> {
    if (this.ticking) return this.ticking;
    this.ticking = this.runTick().finally(() => (this.ticking = null));
    return this.ticking;
  }

  private async runTick(): Promise<void> {
    try {
      const inflight = await this.prisma.firewallRolloutTarget.findMany({
        where: { status: { in: IN_FLIGHT }, phase: { not: null } },
        include: { backend: true, rollout: true },
        orderBy: { updatedAt: 'asc' },
        take: 100,
      });
      for (const t of inflight) {
        try {
          await this.step(t);
        } catch (err) {
          logger.emit('error', 'firewall target step failed', { targetId: t.id, err });
        }
      }
      const rollouts = await this.prisma.firewallRollout.findMany({
        where: { status: { in: ['running', 'restoring'] } },
        select: { id: true },
        orderBy: { createdAt: 'asc' },
      });
      for (const r of rollouts) {
        try {
          await this.advance(r.id);
        } catch (err) {
          logger.emit('error', 'firewall rollout advance failed', { rolloutId: r.id, err });
        }
      }
    } catch (err) {
      logger.emit('error', 'firewall worker tick failed', { err });
    }
  }

  private async step(t: Target): Promise<void> {
    const now = this.clock();
    if (t.jobId) {
      const job = await this.prisma.job.findUnique({ where: { id: t.jobId } });
      if (job && this.jobs.isTerminal(job.status)) return this.onJob(job);
    }
    if (t.phase === 'verify') return this.verify(t);
    // waiting for a confirm / rollback job or a heartbeat outcome
    if (
      t.deadline &&
      now.getTime() > t.deadline.getTime() + sec(FIREWALL_OUTCOME_UNKNOWN_AFTER_SEC) &&
      t.phase !== 'apply'
    )
      await this.finish(
        t,
        'failed',
        'OUTCOME_UNKNOWN',
        'no outcome reported 5 min after the deadline',
      );
  }

  /** Start the next target of a running / restoring rollout, or finalize it. */
  async advance(rolloutId: string): Promise<void> {
    const r = await this.prisma.firewallRollout.findUnique({
      where: { id: rolloutId },
      include: { targets: { orderBy: { position: 'asc' }, include: { backend: true } } },
    });
    if (!r) return;
    const now = this.clock();
    if (r.status === 'running') {
      if (r.targets.some((t) => t.status === 'applying' || t.status === 'verifying')) return;
      const canaryOpen = r.targets.some((t) => t.stage === 'canary' && t.status !== 'committed');
      const next = r.targets.find(
        (t) => t.status === 'pending' && (t.stage === 'canary' || !canaryOpen),
      );
      if (next) {
        if (await this.backendBusy(next.backendId, next.id)) return;
        return this.startApply({ ...next, rollout: r }, 'apply');
      }
      const committed = r.targets.filter((t) => t.status === 'committed').length;
      const status =
        committed === r.targets.length
          ? 'completed'
          : committed > 0
            ? 'partially_applied'
            : 'failed';
      await this.prisma.firewallRollout.updateMany({
        where: { id: r.id, status: 'running' },
        data: { status, finishedAt: now },
      });
      return;
    }
    if (r.status === 'restoring') {
      if (r.targets.some((t) => t.status === 'restoring' && t.phase !== null)) return;
      const queue = r.targets.filter((t) => t.status === 'restoring' && t.phase === null);
      const next = queue[queue.length - 1]; // reverse order: last applied first
      if (next) {
        if (await this.backendBusy(next.backendId, next.id)) return;
        return this.startApply({ ...next, rollout: r }, 'restore');
      }
      const restoreFailed = r.targets.some((t) => t.errorCode?.startsWith('RESTORE_'));
      await this.prisma.firewallRollout.updateMany({
        where: { id: r.id, status: 'restoring' },
        data: { status: restoreFailed ? 'partially_applied' : 'restored', finishedAt: now },
      });
    }
  }

  /** Another rollout has a target in flight on the same backend → wait. */
  private async backendBusy(backendId: string, exceptTargetId: string): Promise<boolean> {
    const n = await this.prisma.firewallRolloutTarget.count({
      where: {
        backendId,
        id: { not: exceptTargetId },
        status: { in: IN_FLIGHT },
        phase: { not: null },
      },
    });
    return n > 0;
  }

  // ---------------------------------------------------------------- start apply / restore

  private probeUrl(connectionPolicy: string): string | null {
    const allowed = this.config.gatewayEndpoints.filter((e) =>
      policyAllowsPath(connectionPolicy, e.path),
    );
    const preferPrivate = connectionPolicy.startsWith('private');
    const ep =
      allowed.find((e) => e.path === (preferPrivate ? 'private' : 'public')) ?? allowed[0] ?? null;
    return ep ? `${ep.url.replace(/\/$/, '')}/agent/v1/ping` : null;
  }

  private async startApply(t: Target, mode: 'apply' | 'restore'): Promise<void> {
    if (t.backend.kind === 'do_cloud') return this.startCloud(t, mode);
    const fromStatus = mode === 'apply' ? 'pending' : 'restoring';
    const server = t.serverId
      ? await this.prisma.server.findUnique({
          where: { id: t.serverId },
          select: { id: true, status: true, connectionPolicy: true },
        })
      : null;
    const failStart = async (code: string, message: string) => {
      const r = await this.prisma.firewallRolloutTarget.updateMany({
        where: { id: t.id, status: fromStatus, phase: null },
        data: { phase: 'apply' },
      });
      if (r.count === 1)
        await this.finish({ ...t, status: fromStatus, phase: 'apply' }, 'failed', code, message);
    };
    if (!server || server.status === 'revoked')
      return failStart('SERVER_UNAVAILABLE', 'server is revoked or gone');
    // Apply only to the backend the plan was made for. The backend row follows detection (e.g. UFW disabled →
    // nftables); a change since planning must stop the target, never redirect the rules to another backend.
    const planned = plannedBackendKind(t);
    if (t.backend.status !== 'ok' || (planned && planned !== t.backend.kind))
      return failStart(
        'BACKEND_CHANGED',
        `the server's firewall backend is now ${t.backend.kind} (${t.backend.status}); the plan was made for ${
          planned ?? t.backend.kind
        }. Create a new rollout`,
      );
    const probeUrl = this.probeUrl(server.connectionPolicy);
    if (!probeUrl) return failStart('BACKEND_UNAVAILABLE', 'no gateway endpoint allowed');
    const obs = await this.prisma.firewallObservation.findFirst({
      where: { backendId: t.backendId },
      orderBy: [{ inspectedAt: 'desc' }, { id: 'desc' }],
    });
    let rules: ResolvedFirewallRule[];
    let defaults: FirewallDefaults;
    let expected: string | null;
    if (mode === 'apply') {
      const d = t.desired as unknown as Desired;
      rules = d.rules;
      defaults = d.defaults;
      expected = obs?.ppanelSha256 ?? null;
    } else {
      const p = t.previousRules as unknown as HostPrevious | null;
      rules = p?.rules ?? [];
      defaults = p?.defaults ?? { ...FIREWALL_DEFAULTS_ACCEPT };
      expected = t.appliedSha256 ?? obs?.ppanelSha256 ?? null;
    }
    const applyId = uuidv7();
    try {
      const started = await this.prisma.$transaction(async (tx) => {
        const r = await tx.firewallRolloutTarget.updateMany({
          where: { id: t.id, status: fromStatus, phase: null },
          data: {
            status: mode === 'apply' ? 'applying' : 'restoring',
            phase: 'apply',
            applyId,
            attempt: { increment: 1 },
            errorCode: null,
            error: null,
            verification: json(null),
            deadline: null,
          },
        });
        if (r.count !== 1) return null;
        const job = await this.jobs.createInternal(tx, {
          serverId: server.id,
          type: 'firewall.apply',
          params: {
            applyId,
            backend: t.backend.kind,
            rules,
            defaults,
            expectedPpanelSha256: expected,
            rollbackAfterSec: t.rollout.rollbackAfterSec,
            center: { probeUrl },
          },
          actorId: t.rollout.createdBy,
          ttlSec: APPLY_JOB_TTL_SEC,
          metadata: { rolloutId: t.rolloutId, targetId: t.id, applyId, mode },
        });
        await tx.firewallRolloutTarget.update({ where: { id: t.id }, data: { jobId: job.id } });
        return job;
      });
      if (started) this.jobs.notify(server.id);
    } catch (e) {
      const code = e instanceof AppError ? e.code : 'APPLY_QUEUE_FAILED';
      await failStart(code, e instanceof Error ? e.message.slice(0, 300) : 'queue failed');
    }
  }

  // ---------------------------------------------------------------- job results

  async onJob(
    job: FinishedJob & { startedAt?: Date | null; finishedAt?: Date | null },
  ): Promise<void> {
    const t = await this.prisma.firewallRolloutTarget.findFirst({
      where: { jobId: job.id, status: { in: IN_FLIGHT } },
      include: { backend: true, rollout: true },
    });
    if (!t) return;
    const full =
      job.startedAt === undefined
        ? await this.prisma.job.findUnique({ where: { id: job.id } })
        : null;
    const startedAt = job.startedAt ?? full?.startedAt ?? null;
    const finishedAt = job.finishedAt ?? full?.finishedAt ?? this.clock();
    const restore = t.status === 'restoring';
    const errCode = (job.error as { code?: unknown } | null)?.code;
    const code = typeof errCode === 'string' ? errCode : `JOB_${job.status.toUpperCase()}`;
    const failed = restore ? 'failed' : 'rolled_back';

    if (job.type === 'firewall.apply' && t.phase === 'apply') {
      if (job.status === 'succeeded') {
        const res = firewallApplyResultSchema.safeParse(job.result);
        if (!res.success)
          return this.awaitOutcome(t, startedAt ?? finishedAt, 'APPLY_RESULT_INVALID');
        const out = res.data;
        if (out.status === 'rolled_back')
          return this.finish(
            t,
            restore ? 'failed' : 'rolled_back',
            restore ? 'RESTORE_ROLLED_BACK' : (out.reason ?? 'POST_PROBE_FAILED'),
            out.probe?.error ?? null,
            {
              appliedSha256: out.appliedSha256 ?? null,
              previousSha256: out.previousSha256 ?? null,
            },
          );
        const deadline =
          out.deadline && !Number.isNaN(Date.parse(out.deadline))
            ? new Date(out.deadline)
            : new Date(finishedAt.getTime() + sec(t.rollout.rollbackAfterSec));
        const verification: FirewallVerification = {
          probeOk: out.probe ? out.probe.ok : true,
          heartbeatAfterApply: null,
          sshTcp: [],
          checkedAt: null,
        };
        await this.prisma.firewallRolloutTarget.updateMany({
          where: { id: t.id, status: t.status, phase: 'apply', jobId: job.id },
          data: {
            status: restore ? 'restoring' : 'verifying',
            phase: 'verify',
            jobId: null,
            appliedSha256: out.appliedSha256 ?? null,
            previousSha256: out.previousSha256 ?? null,
            appliedAt: finishedAt,
            deadline,
            verification: json(verification),
          },
        });
        return;
      }
      const executed = startedAt !== null && (EXECUTED_CODES.has(code) || job.status === 'expired');
      if (executed) return this.awaitOutcome(t, startedAt, code);
      return this.finish(t, 'failed', restore ? `RESTORE_${code}` : code, this.jobMessage(job));
    }
    if (job.type === 'firewall.confirm' && t.phase === 'confirm') {
      if (job.status === 'succeeded') {
        const res = firewallConfirmResultSchema.safeParse(job.result);
        if (res.success && res.data.status === 'committed')
          return this.finish(t, restore ? 'restored' : 'committed', null, null);
        if (res.success)
          return this.finish(
            t,
            restore ? 'failed' : failed,
            restore ? 'RESTORE_ROLLED_BACK' : (res.data.reason ?? 'WATCHDOG_RESTORED'),
            null,
          );
      }
      return this.awaitOutcome(t, null, code);
    }
    if (job.type === 'firewall.rollback' && t.phase === 'rollback') {
      if (job.status === 'succeeded')
        return this.finish(
          t,
          restore ? 'failed' : 'rolled_back',
          restore ? 'RESTORE_ROLLED_BACK' : (t.errorCode ?? 'VERIFY_FAILED'),
          t.error,
        );
      return this.awaitOutcome(t, null, code);
    }
  }

  private jobMessage(job: FinishedJob): string | null {
    const m = (job.error as { message?: unknown } | null)?.message;
    return typeof m === 'string' ? m.slice(0, 500) : null;
  }

  /** The agent may have applied (and armed the watchdog): wait for the heartbeat outcome. */
  private async awaitOutcome(t: Target, startedAt: Date | null, code: string): Promise<void> {
    const deadline =
      t.deadline ??
      new Date((startedAt ?? this.clock()).getTime() + sec(t.rollout.rollbackAfterSec));
    await this.prisma.firewallRolloutTarget.updateMany({
      where: { id: t.id, status: t.status, phase: t.phase },
      data: {
        status: t.status === 'applying' ? 'verifying' : t.status,
        phase: 'outcome',
        jobId: null,
        deadline,
        errorCode: t.errorCode ?? code,
        verification: json({
          ...((t.verification as FirewallVerification | null) ?? {
            probeOk: null,
            heartbeatAfterApply: null,
            sshTcp: [],
            checkedAt: null,
          }),
          outcome: 'awaiting_heartbeat',
        }),
      },
    });
  }

  // ---------------------------------------------------------------- verification

  /** Center-side verification before `deadline − 15 s`: probe ok, heartbeat after apply, SSH TCP. */
  async verify(t: Target): Promise<void> {
    if (t.backend.kind === 'do_cloud') return this.verifyCloud(t);
    const now = this.clock();
    const v = (t.verification as FirewallVerification | null) ?? {
      probeOk: null,
      heartbeatAfterApply: null,
      sshTcp: [],
      checkedAt: null,
    };
    const cutoff = (t.deadline?.getTime() ?? now.getTime()) - sec(FIREWALL_CONFIRM_MARGIN_SEC);
    if (v.probeOk === false) return this.rollback(t, 'POST_PROBE_FAILED', v);
    const server = await this.prisma.server.findUnique({
      where: { id: t.serverId! },
      select: { lastHeartbeatAt: true },
    });
    const hb = !!(server?.lastHeartbeatAt && t.appliedAt && server.lastHeartbeatAt > t.appliedAt);
    if (!hb) {
      if (now.getTime() >= cutoff)
        return this.rollback(t, 'VERIFY_TIMEOUT', {
          ...v,
          heartbeatAfterApply: false,
          checkedAt: now.toISOString(),
        });
      return;
    }
    const sshTcp = await this.sshProbes([t.serverId!]);
    const verified: FirewallVerification = {
      ...v,
      heartbeatAfterApply: true,
      sshTcp,
      checkedAt: this.clock().toISOString(),
    };
    if (sshTcp.some((p) => !p.ok)) return this.rollback(t, 'SSH_UNREACHABLE', verified);
    if (this.clock().getTime() >= cutoff) return this.rollback(t, 'VERIFY_TIMEOUT', verified);
    await this.queueFollowUp(t, 'firewall.confirm', 'confirm', verified, null);
  }

  private async sshProbes(serverIds: string[]): Promise<FirewallVerification['sshTcp']> {
    const eps = await this.prisma.sshEndpoint.findMany({
      where: { serverId: { in: serverIds } },
      orderBy: [{ serverId: 'asc' }, { path: 'asc' }],
    });
    return Promise.all(
      eps.map(async (e) => {
        const r = await this.tcpProbe(e.host, e.port, SSH_PROBE_TIMEOUT_MS).catch(() => ({
          ok: false,
          error: 'ERROR',
        }));
        return { host: e.host, port: e.port, ok: r.ok, ...(r.error ? { error: r.error } : {}) };
      }),
    );
  }

  private async rollback(t: Target, code: string, v: FirewallVerification): Promise<void> {
    await this.queueFollowUp(t, 'firewall.rollback', 'rollback', v, code);
  }

  private async queueFollowUp(
    t: Target,
    type: 'firewall.confirm' | 'firewall.rollback',
    phase: 'confirm' | 'rollback',
    v: FirewallVerification,
    code: string | null,
  ): Promise<void> {
    try {
      const ok = await this.prisma.$transaction(async (tx) => {
        const r = await tx.firewallRolloutTarget.updateMany({
          where: { id: t.id, status: t.status, phase: 'verify' },
          data: { phase, verification: json(v), ...(code ? { errorCode: code } : {}) },
        });
        if (r.count !== 1) return false;
        const job = await this.jobs.createInternal(tx, {
          serverId: t.serverId!,
          type,
          params: { applyId: t.applyId! },
          actorId: null,
          ttlSec: Math.max(60, t.rollout.rollbackAfterSec),
          metadata: { rolloutId: t.rolloutId, targetId: t.id, applyId: t.applyId },
        });
        await tx.firewallRolloutTarget.update({ where: { id: t.id }, data: { jobId: job.id } });
        return true;
      });
      if (ok) this.jobs.notify(t.serverId!);
    } catch (err) {
      // e.g. AGENT_OUTDATED: the watchdog still restores at the deadline
      logger.emit('warn', 'firewall follow-up job not queued', { targetId: t.id, type, err });
      await this.prisma.firewallRolloutTarget.updateMany({
        where: { id: t.id, status: t.status, phase: { in: ['verify', phase] } },
        data: { phase: 'outcome', jobId: null, ...(code ? { errorCode: code } : {}) },
      });
    }
  }

  // ---------------------------------------------------------------- terminal transitions

  private async finish(
    t: Target | (TargetRow & { rollout: RolloutRow; backend: BackendRow }),
    status: 'committed' | 'rolled_back' | 'failed' | 'restored',
    errorCode: string | null,
    error: string | null,
    extra: Prisma.FirewallRolloutTargetUpdateManyMutationInput = {},
  ): Promise<void> {
    const now = this.clock();
    const done = await this.prisma.$transaction(async (tx) => {
      const r = await tx.firewallRolloutTarget.updateMany({
        where: { id: t.id, status: t.status, phase: t.phase },
        data: {
          status,
          phase: null,
          jobId: null,
          errorCode: status === 'committed' || status === 'restored' ? null : errorCode,
          error: status === 'committed' || status === 'restored' ? null : error,
          ...extra,
        },
      });
      if (r.count !== 1) return false;
      const fresh = await tx.firewallRolloutTarget.findUniqueOrThrow({ where: { id: t.id } });
      if (status === 'committed' || status === 'restored')
        await tx.firewallBackend.update({
          where: { id: t.backendId },
          data: {
            lastAppliedSha256: fresh.appliedSha256 ?? t.backend.lastAppliedSha256,
            lastAppliedAt: now,
          },
        });
      const action =
        status === 'committed' || status === 'restored'
          ? 'firewall.apply.committed'
          : status === 'rolled_back'
            ? 'firewall.apply.rolled_back'
            : 'firewall.apply.failed';
      await this.audit.record(
        {
          actorType: 'system',
          action,
          targetType: 'firewall_rollout',
          targetId: t.rolloutId,
          result: status === 'committed' || status === 'restored' ? 'success' : 'failure',
          metadata: {
            targetId: t.id,
            backendId: t.backendId,
            serverId: t.serverId,
            applyId: fresh.applyId,
            mode: t.status === 'restoring' ? 'restore' : 'apply',
            status,
            ...(errorCode && status !== 'committed' && status !== 'restored' ? { errorCode } : {}),
            appliedSha256: fresh.appliedSha256,
            previousSha256: fresh.previousSha256,
          },
        },
        tx,
      );
      // stop on the first failed / rolled-back target
      if (status === 'rolled_back' || status === 'failed') {
        const ro = await tx.firewallRollout.findUniqueOrThrow({
          where: { id: t.rolloutId },
          include: { targets: { select: { status: true } } },
        });
        if (ro.status === 'running' || ro.status === 'restoring') {
          const committed = ro.targets.filter((x) => x.status === 'committed').length;
          await tx.firewallRollout.update({
            where: { id: ro.id },
            data: {
              status: ro.status === 'restoring' || committed > 0 ? 'partially_applied' : 'failed',
              finishedAt: now,
            },
          });
          // queued restores that never started keep their applied (committed) state
          if (ro.status === 'restoring')
            await tx.firewallRolloutTarget.updateMany({
              where: { rolloutId: ro.id, status: 'restoring', phase: null },
              data: { status: 'committed' },
            });
        }
      }
      return true;
    });
    if (!done) return;
    // the Center inspects after every apply / rollback (host backends)
    if (t.backend.kind !== 'do_cloud' && t.serverId) {
      try {
        await this.prisma.$transaction((tx) => this.firewall.queueInspect(tx, t.serverId!, null));
        this.jobs.notify(t.serverId);
      } catch (err) {
        logger.emit('warn', 'post-apply inspect not queued', { targetId: t.id, err });
      }
    }
    await this.advance(t.rolloutId);
  }

  // ---------------------------------------------------------------- heartbeat reconciliation

  /** Heartbeat `firewall` block: detection facts, pending watchdogs, outcomes (§6). */
  async onHeartbeat(serverId: string, fw: HeartbeatFirewall): Promise<void> {
    if (fw.backends) await this.firewall.recordFacts(serverId, fw.backends);
    const backend = await this.prisma.firewallBackend.findUnique({ where: { serverId } });
    if (!backend || backend.status === 'ok')
      await this.maybeInitialInspect(serverId, backend?.id ?? null);
    for (const o of fw.outcomes) {
      const t = await this.prisma.firewallRolloutTarget.findUnique({
        where: { applyId: o.applyId },
        include: { backend: true, rollout: true },
      });
      if (!t || t.serverId !== serverId || !IN_FLIGHT.includes(t.status) || t.phase === null)
        continue;
      const restore = t.status === 'restoring';
      if (o.status === 'committed')
        await this.finish(t, restore ? 'restored' : 'committed', null, null);
      else if (o.status === 'rolled_back' || o.status === 'restored')
        await this.finish(
          t,
          restore ? 'failed' : 'rolled_back',
          restore ? 'RESTORE_ROLLED_BACK' : (o.reason ?? t.errorCode ?? 'WATCHDOG_RESTORED'),
          null,
        );
    }
    // a fresh heartbeat may complete a pending verification (SSH probes take up to 5 s: off the
    // heartbeat's request path; tests await it, the periodic tick covers it anyway)
    const verifying = this.verifyServer(serverId);
    if (this.config.NODE_ENV === 'test') await verifying;
    else
      void verifying.catch((err: unknown) =>
        logger.emit('warn', 'firewall verification after heartbeat failed', { serverId, err }),
      );
  }

  private async verifyServer(serverId: string): Promise<void> {
    const waiting = await this.prisma.firewallRolloutTarget.findMany({
      where: { serverId, phase: 'verify', status: { in: IN_FLIGHT } },
      include: { backend: true, rollout: true },
    });
    for (const t of waiting) await this.verify(t);
  }

  /** "The Center also inspects on enrollment": first detection without any observation. */
  private async maybeInitialInspect(serverId: string, backendId: string | null): Promise<void> {
    if (backendId && (await this.prisma.firewallObservation.count({ where: { backendId } })))
      return;
    // at most one automatic inspect per 10 min (an agent without P11 support fails it)
    const queued = await this.prisma.job.count({
      where: {
        serverId,
        type: 'firewall.inspect',
        OR: [
          { status: { in: ['queued', 'leased', 'running'] } },
          { createdAt: { gt: new Date(Date.now() - 600_000) } },
        ],
      },
    });
    if (queued) return;
    await this.prisma.$transaction((tx) => this.firewall.queueInspect(tx, serverId, null));
    this.jobs.notify(serverId);
  }

  // ---------------------------------------------------------------- DigitalOcean (Center-side)

  private async cloudContext(t: Target) {
    const integration = t.backend.providerIntegrationId
      ? await this.prisma.providerIntegration.findUnique({
          where: { id: t.backend.providerIntegrationId },
        })
      : null;
    return integration;
  }

  private async putRules(
    t: Target,
    inbound: DoFirewallRule[],
    outbound: DoFirewallRule[],
  ): Promise<DoFirewall> {
    const integration = await this.cloudContext(t);
    if (!integration) throw new AppError(409, 'CLOUD_WRITE_DISABLED', 'integration is gone');
    if (!integration.firewallWrite)
      throw new AppError(409, 'CLOUD_WRITE_DISABLED', 'firewall writes are disabled');
    const client = this.providers.clientFor(integration);
    const cur = (
      await client.get<{ firewall: DoFirewall }>(`/v2/firewalls/${t.backend.externalId}`)
    )?.firewall;
    if (!cur) throw new AppError(502, 'PROVIDER_UNAVAILABLE', 'malformed firewall response');
    const st = cloudStateOf(cur);
    const body = {
      name: typeof cur.name === 'string' ? cur.name : t.backend.name,
      // droplets and tags are preserved exactly as read
      droplet_ids: (cur.droplet_ids ?? [])
        .map((d) => Number(d))
        .filter((d) => Number.isSafeInteger(d)),
      tags: st.tags,
      inbound_rules: inbound,
      outbound_rules: outbound,
    };
    const res = (await client.putFirewall(t.backend.externalId!, body)) as {
      firewall?: DoFirewall;
    };
    return res?.firewall ?? { ...cur, inbound_rules: inbound, outbound_rules: outbound };
  }

  private async startCloud(t: Target, mode: 'apply' | 'restore'): Promise<void> {
    const fromStatus = mode === 'apply' ? 'pending' : 'restoring';
    const claimed = await this.prisma.firewallRolloutTarget.updateMany({
      where: { id: t.id, status: fromStatus, phase: null },
      data: {
        status: mode === 'apply' ? 'applying' : 'restoring',
        phase: 'apply',
        applyId: uuidv7(),
        attempt: { increment: 1 },
        errorCode: null,
        error: null,
        verification: json(null),
      },
    });
    if (claimed.count !== 1) return;
    const cur: Target = {
      ...t,
      status: mode === 'apply' ? 'applying' : 'restoring',
      phase: 'apply',
    };
    try {
      const integration = await this.cloudContext(t);
      if (!integration?.firewallWrite)
        return this.finish(cur, 'failed', 'CLOUD_WRITE_DISABLED', 'firewall writes are disabled');
      const client = this.providers.clientFor(integration);
      const before = (
        await client.get<{ firewall: DoFirewall }>(`/v2/firewalls/${t.backend.externalId}`)
      )?.firewall;
      if (!before) throw new AppError(502, 'PROVIDER_UNAVAILABLE', 'malformed firewall response');
      const beforeState = cloudStateOf(before);
      const previous: CloudPrevious =
        mode === 'apply'
          ? { inbound: beforeState.inboundRules, outbound: beforeState.outboundRules }
          : ((t.previousRules as unknown as CloudPrevious | null) ?? { inbound: [], outbound: [] });
      const rendered =
        mode === 'apply'
          ? renderDoRules((t.desired as unknown as Desired).rules)
          : { inbound_rules: previous.inbound, outbound_rules: previous.outbound };
      const after = await this.putRules(cur, rendered.inbound_rules, rendered.outbound_rules);
      const now = this.clock();
      await this.prisma.$transaction(async (tx) => {
        await tx.firewallRolloutTarget.updateMany({
          where: { id: t.id, status: cur.status, phase: 'apply' },
          data: {
            status: mode === 'apply' ? 'verifying' : 'restoring',
            phase: 'verify',
            appliedAt: now,
            deadline: new Date(now.getTime() + sec(t.rollout.rollbackAfterSec)),
            previousSha256: canonicalSha({
              inbound: beforeState.inboundRules,
              outbound: beforeState.outboundRules,
            }),
            appliedSha256: canonicalSha({
              inbound: rendered.inbound_rules,
              outbound: rendered.outbound_rules,
            }),
            ...(mode === 'apply' ? { previousRules: json(previous) } : {}),
            verification: json({
              probeOk: null,
              heartbeatAfterApply: null,
              sshTcp: [],
              checkedAt: null,
            } satisfies FirewallVerification),
          },
        });
        await tx.firewallBackend.update({
          where: { id: t.backendId },
          data: { cloudState: json(cloudStateOf(after)) },
        });
      });
    } catch (e) {
      const err = e instanceof AppError ? e : ProviderService.providerError(e);
      await this.finish(
        cur,
        'failed',
        mode === 'restore' ? `RESTORE_${err.code}` : err.code,
        err.message,
      );
    }
  }

  private async verifyCloud(t: Target): Promise<void> {
    const now = this.clock();
    const state = (t.backend.cloudState as CloudState | null) ?? null;
    const droplets = state?.dropletIds ?? [];
    const servers = droplets.length
      ? await this.prisma.server.findMany({
          where: {
            status: { not: 'revoked' },
            networkInventory: { some: { dropletId: { in: droplets } } },
          },
          select: { id: true, lastHeartbeatAt: true },
        })
      : [];
    const hb = servers.map((s) => ({
      serverId: s.id,
      heartbeatAfterApply: !!(s.lastHeartbeatAt && t.appliedAt && s.lastHeartbeatAt > t.appliedAt),
    }));
    const cutoff = (t.deadline?.getTime() ?? now.getTime()) - sec(FIREWALL_CONFIRM_MARGIN_SEC);
    const base: FirewallVerification = {
      probeOk: null,
      heartbeatAfterApply: hb.every((h) => h.heartbeatAfterApply),
      sshTcp: [],
      servers: hb,
      checkedAt: now.toISOString(),
    };
    if (!base.heartbeatAfterApply) {
      if (now.getTime() >= cutoff) return this.cloudRollback(t, 'VERIFY_TIMEOUT', base);
      return;
    }
    const sshTcp = await this.sshProbes(servers.map((s) => s.id));
    const v = { ...base, sshTcp };
    if (sshTcp.some((p) => !p.ok)) return this.cloudRollback(t, 'SSH_UNREACHABLE', v);
    if (this.clock().getTime() >= cutoff) return this.cloudRollback(t, 'VERIFY_TIMEOUT', v);
    await this.prisma.firewallRolloutTarget.updateMany({
      where: { id: t.id, status: t.status, phase: 'verify' },
      data: { verification: json(v) },
    });
    await this.finish(
      { ...t, phase: 'verify' },
      t.status === 'restoring' ? 'restored' : 'committed',
      null,
      null,
    );
  }

  /** Center-side timed rollback: PUT the rules read before the apply. */
  private async cloudRollback(t: Target, code: string, v: FirewallVerification): Promise<void> {
    const claimed = await this.prisma.firewallRolloutTarget.updateMany({
      where: { id: t.id, status: t.status, phase: 'verify' },
      data: { phase: 'rollback', errorCode: code, verification: json(v) },
    });
    if (claimed.count !== 1) return;
    const cur: Target = { ...t, phase: 'rollback', errorCode: code };
    const restore = t.status === 'restoring';
    const prev = (t.previousRules as unknown as CloudPrevious | null) ?? {
      inbound: [],
      outbound: [],
    };
    // restore rolls back to the state before the restore = the rules it replaced (the applied ones)
    const rules = restore
      ? renderDoRules((t.desired as unknown as Desired).rules)
      : { inbound_rules: prev.inbound, outbound_rules: prev.outbound };
    try {
      const after = await this.putRules(cur, rules.inbound_rules, rules.outbound_rules);
      await this.prisma.firewallBackend.update({
        where: { id: t.backendId },
        data: { cloudState: json(cloudStateOf(after)) },
      });
      await this.finish(
        cur,
        restore ? 'failed' : 'rolled_back',
        restore ? 'RESTORE_ROLLED_BACK' : code,
        null,
      );
    } catch (e) {
      const err = e instanceof AppError ? e : ProviderService.providerError(e);
      await this.finish(cur, 'failed', 'CLOUD_ROLLBACK_FAILED', err.message);
    }
  }
}
