/**
 * P12 plans (§2): create (strict options, Center preflight, agent `plugin.preflight` fan-out) →
 * preflight results → plan hash → awaiting_approval | ready | blocked → approve (approvals.decide,
 * step-up, approver ≠ creator, plan-hash CAS, PLAN_STALE) → execute (one PluginOperation + typed
 * job per target; artifacts only from the signed manifest snapshot).
 */
import { Injectable, type OnModuleInit } from '@nestjs/common';
import {
  type CreatePluginPlanInput,
  effectivePluginPorts,
  ERROR_CODES,
  HOST_RUNTIME_ADAPTERS,
  type JobType,
  type Permission,
  PLUGIN_BLOCKING_FINDINGS,
  type PluginAction,
  type PluginFinding,
  type PluginImpactItem,
  type PluginManifest,
  type PluginOptionValues,
  type PluginPlanAction,
  type PluginPlanStatus,
  type PluginPlanTargetStatus,
  type PluginPlanView,
  pluginPreflightResultSchema,
  type PluginRisk,
  pickPluginVersion,
  validatePluginOptions,
} from '@ppanel/shared-contracts';
import type { PluginPlan as PlanRow, PluginPlanTarget as TargetRow, Server } from '@prisma/client';
import { AuditService } from '../audit/audit.service';
import { AuthService } from '../auth/auth.service';
import { AuthzService } from '../auth/authz.service';
import { AppError } from '../common/app-error';
import { uuidv7 } from '../common/ids';
import { logger } from '../common/logger';
import { PrismaService } from '../common/prisma.service';
import type { AuthUser } from '../common/principal';
import { serverScope } from '../discovery/p3-common';
import type { FinishedJob } from '../jobs/job-hooks';
import { JobHooks } from '../jobs/job-hooks';
import { JobsService } from '../jobs/jobs.service';
import { serverNames, userLabels } from '../ssh/ssh-common';
import { notInstallableReason } from './catalog.service';
import {
  centerFindings,
  hasBlocking,
  json,
  MIN_FREE_BYTES,
  OPERATION_TTL_SEC,
  PLAN_TTL_MS,
  planActions,
  pluginPlanHash,
  PREFLIGHT_TTL_SEC,
  slotFor,
} from './plugins-common';
import { PluginsService } from './plugins.service';

type PlanWithTargets = PlanRow & { targets: TargetRow[] };

const findingsOf = (v: unknown): PluginFinding[] =>
  Array.isArray(v) ? (v as PluginFinding[]) : [];
const BLOCKING_CODES = new Set<string>(PLUGIN_BLOCKING_FINDINGS);

/** Which bound runtime an uninstall would remove (→ 409 RUNTIME_IN_USE). */
export function runtimeOf(
  m: Pick<PluginManifest, 'adapter'>,
  versionId: string,
): { runtime: 'node' | 'php'; scope: 'app' | 'system'; version: string | null } | null {
  if (m.adapter === 'nodejs-app') return { runtime: 'node', scope: 'app', version: versionId };
  if (m.adapter === 'nodejs-system') return { runtime: 'node', scope: 'system', version: null };
  if (m.adapter === 'php-fpm') return { runtime: 'php', scope: 'system', version: null };
  return null;
}

@Injectable()
export class PluginPlansService implements OnModuleInit {
  constructor(
    private readonly prisma: PrismaService,
    private readonly authz: AuthzService,
    private readonly auth: AuthService,
    private readonly audit: AuditService,
    private readonly jobs: JobsService,
    private readonly hooks: JobHooks,
    private readonly plugins: PluginsService,
  ) {}

  onModuleInit(): void {
    this.hooks.register('plugin.preflight', (j) => this.onPreflightJob(j));
    this.hooks.registerReconciler(() => this.reconcile());
  }

  // ---------------------------------------------------------------- views

  private async load(id: string): Promise<PlanWithTargets> {
    const p = await this.prisma.pluginPlan.findUnique({
      where: { id },
      include: { targets: { orderBy: { position: 'asc' } } },
    });
    if (!p) throw AppError.notFound('Plugin plan');
    return p;
  }

  private async scopes(p: PlanWithTargets) {
    return serverNames(
      this.prisma,
      p.targets.map((t) => t.serverId),
    );
  }

  private canAll(
    user: AuthUser,
    perm: Permission,
    p: PlanWithTargets,
    names: Map<string, { name: string; environment: string }>,
  ): boolean {
    return p.targets.every((t) => {
      const s = names.get(t.serverId);
      return (
        !!s && this.authz.can(user, perm, { serverId: t.serverId, environment: s.environment })
      );
    });
  }

  /** A plan is visible only when every target server is readable (no partial plans leak). */
  private async loadVisible(user: AuthUser, id: string) {
    const p = await this.load(id);
    const names = await this.scopes(p);
    if (!this.canAll(user, 'fleet.read', p, names)) throw AppError.notFound('Plugin plan');
    return { p, names };
  }

  private async enforceAll(
    user: AuthUser,
    perm: Permission,
    p: PlanWithTargets,
    names: Map<string, { name: string; environment: string }>,
    action: string,
  ): Promise<void> {
    for (const t of p.targets) {
      const s = names.get(t.serverId);
      await this.authz.enforce(
        user,
        perm,
        s ? { serverId: t.serverId, environment: s.environment } : undefined,
        { action, targetType: 'plugin_plan', targetId: p.id },
      );
    }
  }

  private async view(
    user: AuthUser,
    p: PlanWithTargets,
    names: Map<string, { name: string; environment: string }>,
  ): Promise<PluginPlanView> {
    const labels = await userLabels(this.prisma, [p.createdBy, p.approvedBy]);
    const m = p.manifest as PluginManifest;
    const status = p.status as PluginPlanStatus;
    const actions: PluginPlanAction[] = [];
    if (
      status === 'awaiting_approval' &&
      p.createdBy !== user.id &&
      this.canAll(user, 'approvals.decide', p, names)
    )
      actions.push('approve');
    if (status === 'ready' && this.canAll(user, 'plugins.install', p, names))
      actions.push('execute');
    return {
      planId: p.id,
      pluginId: p.pluginId,
      pluginName: m.name,
      action: p.action as PluginAction,
      versionId: p.versionId,
      options: p.options as PluginOptionValues,
      status,
      risk: p.risk as PluginRisk,
      manifestSha256: p.manifestSha256,
      planHash: p.planHash,
      approvalRequired: p.approvalRequired,
      approvalReasons: p.approvalReasons as PluginPlanView['approvalReasons'],
      approvedBy: p.approvedBy,
      approvedByLabel: p.approvedBy ? (labels.get(p.approvedBy) ?? null) : null,
      approvedAt: p.approvedAt?.toISOString() ?? null,
      createdBy: p.createdBy,
      createdByLabel: labels.get(p.createdBy) ?? null,
      createdAt: p.createdAt.toISOString(),
      expiresAt: p.expiresAt.toISOString(),
      targets: p.targets.map((t) => {
        const findings = [...findingsOf(t.centerFindings), ...findingsOf(t.agentFindings)];
        return {
          serverId: t.serverId,
          serverName: names.get(t.serverId)?.name ?? null,
          environment: names.get(t.serverId)?.environment ?? null,
          status: t.status as PluginPlanTargetStatus,
          preflight: { ok: !hasBlocking(findings), done: t.preflightDone, findings },
          actions: (t.actions as string[]) ?? [],
          impact: (t.impact as unknown as PluginImpactItem[]) ?? [],
          operationId: t.operationId,
        };
      }),
      allowedActions: actions,
    };
  }

  async get(user: AuthUser, id: string): Promise<PluginPlanView> {
    const { p, names } = await this.loadVisible(user, id);
    return this.view(user, p, names);
  }

  // ---------------------------------------------------------------- create

  private async impactFor(serverId: string): Promise<PluginImpactItem[]> {
    const apps = await this.prisma.application.findMany({
      where: { serverId },
      select: { id: true, name: true, kind: true, runtimeBinding: true },
      orderBy: { name: 'asc' },
    });
    return apps.map((a) => ({
      applicationId: a.id,
      name: a.name,
      kind: a.kind,
      binding: a.runtimeBinding
        ? {
            runtime: a.runtimeBinding.runtime,
            version: a.runtimeBinding.version,
            scope: a.runtimeBinding.scope as 'app' | 'system',
          }
        : null,
    }));
  }

  /** 409 RUNTIME_IN_USE when an uninstall would remove a runtime an application is bound to. */
  private async assertRuntimeFree(m: PluginManifest, versionId: string, serverIds: string[]) {
    const rt = runtimeOf(m, versionId);
    if (!rt) return;
    const bound = await this.prisma.runtimeBinding.findMany({
      where: {
        serverId: { in: serverIds },
        runtime: rt.runtime,
        scope: rt.scope,
        ...(rt.version ? { version: rt.version } : {}),
      },
      include: { application: { select: { name: true } } },
    });
    if (bound.length)
      throw AppError.conflict(
        `${m.name} ${rt.version ?? ''} is bound by ${bound.length} application(s)`.replace(
          /\s+/g,
          ' ',
        ),
        ERROR_CODES.RUNTIME_IN_USE,
        {
          applications: bound.map((b) => ({
            applicationId: b.applicationId,
            name: b.application.name,
            serverId: b.serverId,
          })),
        },
      );
  }

  private async assertNoDatabases(m: PluginManifest, serverIds: string[]) {
    if (m.adapter !== 'postgresql') return;
    const live = await this.prisma.managedDatabase.count({
      where: {
        status: { not: 'dropped' },
        instance: { serverId: { in: serverIds }, status: { not: 'removed' } },
      },
    });
    if (live)
      throw AppError.conflict(
        `${live} managed database(s) still exist on this PostgreSQL instance; drop them first`,
        ERROR_CODES.DATABASE_IN_USE,
        { databases: live },
      );
  }

  async create(
    user: AuthUser,
    pluginId: string,
    input: CreatePluginPlanInput,
  ): Promise<PluginPlanView> {
    const item = this.plugins.catalogItem(pluginId);
    const reason = notInstallableReason(item);
    if (reason)
      throw new AppError(
        422,
        reason,
        reason === 'PLUGIN_UNTRUSTED'
          ? `${pluginId} is not a trusted catalog entry${item.trustError ? ` (${item.trustError})` : ''}`
          : reason === 'PLUGIN_UNSUPPORTED'
            ? `${pluginId} has no verified adapter and is not installable`
            : `${pluginId} names an adapter the Center does not know`,
        { pluginId, trustError: item.trustError ?? null },
      );
    const m = item.manifest!;
    const action = input.action;
    if (!m.actions.includes(action))
      throw AppError.validation([
        { path: 'action', message: `${m.name} does not support ${action}` },
      ]);
    const version = pickPluginVersion(m, input.versionId);
    if (!version)
      throw new AppError(422, ERROR_CODES.INVALID_OPTION, 'Unknown version', [
        { path: 'versionId', message: `known: ${m.versions.map((v) => v.id).join(', ')}` },
      ]);
    const opts = validatePluginOptions(m, input.options);
    if (!opts.ok)
      throw new AppError(422, ERROR_CODES.INVALID_OPTION, 'Invalid plugin options', opts.issues);
    const options = opts.values;

    const servers: Server[] = [];
    for (const sid of input.serverIds) {
      const s = await this.prisma.server.findUnique({ where: { id: sid } });
      if (!s || !this.authz.can(user, 'fleet.read', serverScope(s)))
        throw AppError.notFound('Server');
      await this.authz.enforce(user, 'plugins.install', serverScope(s), {
        action: 'plugin.plan.create',
        targetType: 'server',
        targetId: s.id,
      });
      if (s.status === 'revoked')
        throw AppError.conflict('Server is revoked', ERROR_CODES.SERVER_REVOKED, {
          serverId: s.id,
        });
      servers.push(s);
    }
    if (action === 'uninstall') {
      await this.assertRuntimeFree(m, version.id, input.serverIds);
      await this.assertNoDatabases(m, input.serverIds);
    }
    const installations = await this.prisma.pluginInstallation.findMany({
      where: { serverId: { in: input.serverIds } },
    });
    const hostRuntime =
      !!m.adapter && (HOST_RUNTIME_ADAPTERS as readonly string[]).includes(m.adapter);
    const planned: Array<{
      server: Server;
      findings: PluginFinding[];
      blocked: boolean;
      actions: string[];
      impact: PluginImpactItem[];
      installationState: string | null;
    }> = [];
    for (const s of servers) {
      const findings = centerFindings({
        manifest: m,
        action,
        versionId: version.id,
        options,
        server: s,
        installations: installations.filter((i) => i.serverId === s.id),
      });
      const mine = installations.find(
        (i) => i.serverId === s.id && i.pluginId === m.id && i.slot === slotFor(m, version.id),
      );
      planned.push({
        server: s,
        findings,
        blocked: hasBlocking(findings),
        actions: planActions(m, action, version.id, options),
        impact: hostRuntime && action !== 'verify' ? await this.impactFor(s.id) : [],
        installationState: mine?.state ?? null,
      });
    }
    const reasons: Array<'production' | 'high_risk'> = [];
    if (action !== 'verify') {
      if (servers.some((s) => s.environment === 'production')) reasons.push('production');
      if (m.risk === 'high') reasons.push('high_risk');
    }
    const id = uuidv7();
    const now = new Date();
    const notify = new Set<string>();
    await this.prisma.$transaction(async (tx) => {
      await tx.pluginPlan.create({
        data: {
          id,
          pluginId: m.id,
          action,
          versionId: version.id,
          options: json(options),
          manifest: json(m),
          manifestSha256: item.manifestSha256!,
          risk: m.risk,
          status: 'preflighting',
          approvalRequired: reasons.length > 0,
          approvalReasons: reasons,
          createdBy: user.id,
          expiresAt: new Date(now.getTime() + PLAN_TTL_MS),
        },
      });
      for (const [position, t] of planned.entries()) {
        const targetId = uuidv7();
        let jobId: string | null = null;
        if (!t.blocked) {
          const job = await this.jobs.createInternal(tx, {
            serverId: t.server.id,
            type: 'plugin.preflight',
            params: {
              planId: id,
              targetId,
              action,
              pluginId: m.id,
              adapter: m.adapter,
              versionId: version.id,
              options,
              ...(version.artifacts ? { artifacts: version.artifacts } : {}),
              ports: effectivePluginPorts(m, options).map((p) => ({
                port: p.port,
                proto: p.proto,
              })),
              conflicts: { packages: m.conflicts.packages },
              services: m.services,
              minFreeBytes: MIN_FREE_BYTES,
            },
            actorId: user.id,
            ttlSec: PREFLIGHT_TTL_SEC,
            metadata: { planId: id, pluginId: m.id },
          });
          jobId = job.id;
          notify.add(t.server.id);
        }
        await tx.pluginPlanTarget.create({
          data: {
            id: targetId,
            planId: id,
            serverId: t.server.id,
            position,
            status: t.blocked ? 'blocked' : 'preflighting',
            centerFindings: json(t.findings),
            preflightDone: t.blocked,
            preflightJobId: jobId,
            actions: json(t.actions),
            impact: json(t.impact),
            installationState: t.installationState,
          },
        });
      }
      await this.audit.record(
        {
          actorId: user.id,
          action: 'plugin.plan.create',
          targetType: 'plugin_plan',
          targetId: id,
          result: 'success',
          metadata: {
            pluginId: m.id,
            action,
            versionId: version.id,
            manifestSha256: item.manifestSha256,
            serverIds: input.serverIds,
            optionKeys: Object.keys(options).sort(),
            blockedAtCenter: planned.filter((t) => t.blocked).length,
            approvalReasons: reasons,
          },
        },
        tx,
      );
    });
    for (const s of notify) this.jobs.notify(s);
    await this.finalizeIfDone(id);
    return this.get(user, id);
  }

  // ---------------------------------------------------------------- preflight results

  async onPreflightJob(job: FinishedJob): Promise<void> {
    const t = await this.prisma.pluginPlanTarget.findFirst({ where: { preflightJobId: job.id } });
    if (!t || t.preflightDone) return;
    let findings: PluginFinding[];
    const parsed = pluginPreflightResultSchema.safeParse(job.result);
    if (job.status === 'succeeded' && parsed.success) {
      findings = parsed.data.findings.map((f) => ({
        code: f.code,
        severity: f.severity,
        message: f.message.slice(0, 1000),
        ...(f.detail !== undefined ? { detail: f.detail } : {}),
      }));
      if (!parsed.data.ok && !hasBlocking(findings))
        findings.push({
          code: 'PREFLIGHT_FAILED',
          severity: 'blocking',
          message: 'the agent preflight did not pass',
        });
    } else {
      const err = (job.error ?? {}) as { code?: string; message?: string; details?: unknown };
      const code = err.code && BLOCKING_CODES.has(err.code) ? err.code : 'PREFLIGHT_FAILED';
      findings = [
        {
          code,
          severity: 'blocking',
          message:
            typeof err.message === 'string'
              ? err.message.slice(0, 500)
              : job.status === 'succeeded'
                ? 'the agent returned an unreadable preflight result'
                : `preflight job ${job.status}${err.code ? ` (${err.code})` : ''}`,
          ...(err.code && err.code !== code ? { detail: { agentCode: err.code } } : {}),
        },
      ];
    }
    const all = [...findingsOf(t.centerFindings), ...findings];
    const u = await this.prisma.pluginPlanTarget.updateMany({
      where: { id: t.id, preflightDone: false },
      data: {
        agentFindings: json(findings),
        preflightDone: true,
        status: hasBlocking(all) ? 'blocked' : 'ok',
      },
    });
    if (u.count === 1) await this.finalizeIfDone(t.planId);
  }

  /** preflighting → blocked | awaiting_approval | ready once every target has a preflight. */
  private async finalizeIfDone(planId: string): Promise<void> {
    const p = await this.load(planId);
    if (p.status !== 'preflighting' || p.targets.some((t) => !t.preflightDone)) return;
    const targets = p.targets.map((t) => ({
      serverId: t.serverId,
      findings: [...findingsOf(t.centerFindings), ...findingsOf(t.agentFindings)],
    }));
    const planHash = pluginPlanHash({
      pluginId: p.pluginId,
      manifestSha256: p.manifestSha256,
      action: p.action,
      versionId: p.versionId,
      options: p.options as PluginOptionValues,
      targets,
    });
    const blocked = targets.some((t) => hasBlocking(t.findings));
    const status: PluginPlanStatus = blocked
      ? 'blocked'
      : p.approvalRequired
        ? 'awaiting_approval'
        : 'ready';
    await this.prisma.pluginPlan.updateMany({
      where: { id: planId, status: 'preflighting' },
      data: { status, planHash, ...(blocked ? { finishedAt: new Date() } : {}) },
    });
  }

  /** Re-dispatch finished preflight jobs whose target never got the result (lost hook). */
  async reconcile(): Promise<number> {
    const stuck = await this.prisma.pluginPlanTarget.findMany({
      where: { preflightDone: false, preflightJobId: { not: null } },
      take: 100,
    });
    let n = 0;
    for (const t of stuck) {
      const job = await this.prisma.job.findUnique({ where: { id: t.preflightJobId! } });
      if (job && ['succeeded', 'failed', 'expired', 'cancelled'].includes(job.status)) {
        await this.onPreflightJob(job).catch((err: unknown) =>
          logger.emit('warn', 'plugin preflight reconcile failed', { targetId: t.id, err }),
        );
        n++;
      }
    }
    return n;
  }

  // ---------------------------------------------------------------- freshness

  /** PLAN_STALE when the catalog entry, the installations or the plan age changed. */
  private async assertFresh(p: PlanWithTargets): Promise<void> {
    const stale = async (why: string, details: Record<string, unknown> = {}) => {
      await this.prisma.pluginPlan.updateMany({
        where: { id: p.id, status: { in: ['awaiting_approval', 'ready'] } },
        data: { status: 'stale', finishedAt: new Date() },
      });
      return AppError.conflict(
        `The plan is stale (${why}); create a new plan`,
        ERROR_CODES.PLAN_STALE,
        { planHash: p.planHash, reason: why, ...details },
      );
    };
    if (p.expiresAt <= new Date()) throw await stale('expired');
    const item = this.plugins.catalog.get(p.pluginId);
    if (!item || notInstallableReason(item) !== null)
      throw await stale('catalog entry no longer installable');
    if (item.manifestSha256 !== p.manifestSha256)
      throw await stale('manifest changed', { manifestSha256: item.manifestSha256 });
    const m = p.manifest as PluginManifest;
    const rows = await this.prisma.pluginInstallation.findMany({
      where: {
        serverId: { in: p.targets.map((t) => t.serverId) },
        pluginId: p.pluginId,
        slot: slotFor(m, p.versionId),
      },
    });
    for (const t of p.targets) {
      const now = rows.find((r) => r.serverId === t.serverId)?.state ?? null;
      if (now !== t.installationState)
        throw await stale('installation state changed', { serverId: t.serverId, state: now });
    }
  }

  // ---------------------------------------------------------------- approve / execute

  async approve(
    user: AuthUser,
    id: string,
    pinned: string | undefined,
    stepUp: string | undefined,
  ): Promise<PluginPlanView> {
    const { p, names } = await this.loadVisible(user, id);
    await this.enforceAll(user, 'approvals.decide', p, names, 'plugin.plan.approve');
    if (p.createdBy === user.id) {
      await this.audit.record({
        actorId: user.id,
        action: 'plugin.plan.approve',
        targetType: 'plugin_plan',
        targetId: id,
        result: 'denied',
        metadata: { reason: 'self_approval' },
      });
      throw AppError.forbidden(
        'The creator of a plan cannot approve it',
        ERROR_CODES.SELF_APPROVAL_FORBIDDEN,
      );
    }
    this.auth.assertStepUp(user, stepUp);
    if (p.status !== 'awaiting_approval')
      throw AppError.conflict(`Plan is ${p.status}`, ERROR_CODES.PLUGIN_STATE_INVALID, {
        status: p.status,
      });
    if (pinned !== undefined && pinned !== p.planHash)
      throw AppError.conflict('planHash does not match the plan', ERROR_CODES.PLAN_HASH_MISMATCH, {
        planHash: p.planHash,
      });
    await this.assertFresh(p);
    await this.prisma.$transaction(async (tx) => {
      const u = await tx.pluginPlan.updateMany({
        where: { id, status: 'awaiting_approval', planHash: p.planHash, approvedBy: null },
        data: { status: 'ready', approvedBy: user.id, approvedAt: new Date() },
      });
      if (u.count !== 1)
        throw AppError.conflict('Plan changed concurrently', ERROR_CODES.APPROVAL_ALREADY_EXISTS);
      await this.audit.record(
        {
          actorId: user.id,
          action: 'plugin.plan.approve',
          targetType: 'plugin_plan',
          targetId: id,
          result: 'success',
          diff: { planHash: p.planHash },
          metadata: { creatorId: p.createdBy, planHash: p.planHash, pluginId: p.pluginId },
        },
        tx,
      );
    });
    return this.get(user, id);
  }

  async execute(
    user: AuthUser,
    id: string,
    pinned: string | undefined,
    stepUp: string | undefined,
    acknowledgedWarnings: string[] = [],
  ): Promise<PluginPlanView> {
    const { p, names } = await this.loadVisible(user, id);
    await this.enforceAll(user, 'plugins.install', p, names, 'plugin.plan.execute');
    if (p.targets.some((t) => names.get(t.serverId)?.environment === 'production'))
      this.auth.assertStepUp(user, stepUp);
    if (p.status === 'blocked')
      throw new AppError(422, ERROR_CODES.PREFLIGHT_FAILED, 'The plan has blocking findings', {
        targets: p.targets
          .filter((t) => t.status === 'blocked')
          .map((t) => ({
            serverId: t.serverId,
            findings: [...findingsOf(t.centerFindings), ...findingsOf(t.agentFindings)].filter(
              (f) => f.severity === 'blocking',
            ),
          })),
      });
    if (p.status === 'awaiting_approval')
      throw AppError.conflict('The plan needs an approval', ERROR_CODES.APPROVAL_REQUIRED);
    if (p.status !== 'ready')
      throw AppError.conflict(`Plan is ${p.status}`, ERROR_CODES.PLUGIN_STATE_INVALID, {
        status: p.status,
      });
    if (pinned !== undefined && pinned !== p.planHash)
      throw AppError.conflict('planHash does not match the plan', ERROR_CODES.PLAN_HASH_MISMATCH, {
        planHash: p.planHash,
      });
    const warnings = [
      ...new Set(
        p.targets.flatMap((t) =>
          [...findingsOf(t.centerFindings), ...findingsOf(t.agentFindings)]
            .filter((f) => f.severity === 'warning')
            .map((f) => f.code),
        ),
      ),
    ].sort();
    const missing = warnings.filter((c) => !acknowledgedWarnings.includes(c));
    if (missing.length)
      throw new AppError(
        422,
        ERROR_CODES.RISK_NOT_ACKNOWLEDGED,
        `Acknowledge the warnings first: ${missing.join(', ')}`,
        { missing, warnings },
      );
    await this.assertFresh(p);
    const m = p.manifest as PluginManifest;
    const action = p.action as PluginAction;
    const serverIds = p.targets.map((t) => t.serverId);
    if (action === 'uninstall') {
      await this.assertRuntimeFree(m, p.versionId, serverIds);
      await this.assertNoDatabases(m, serverIds);
    }
    const version = m.versions.find((v) => v.id === p.versionId)!;
    const slot = slotFor(m, p.versionId);
    const options = p.options as PluginOptionValues;
    const now = new Date();
    await this.prisma.$transaction(async (tx) => {
      const u = await tx.pluginPlan.updateMany({
        where: { id, status: 'ready', planHash: p.planHash },
        data: { status: 'executing', executedAt: now },
      });
      if (u.count !== 1)
        throw AppError.conflict('Plan changed concurrently', ERROR_CODES.PLUGIN_STATE_INVALID);
      for (const t of p.targets) {
        const existing = await tx.pluginInstallation.findUnique({
          where: { serverId_pluginId_slot: { serverId: t.serverId, pluginId: m.id, slot } },
        });
        const nextState =
          action === 'install' || action === 'update'
            ? 'installing'
            : action === 'uninstall'
              ? 'uninstalling'
              : null;
        const installationId = existing?.id ?? uuidv7();
        if (!existing)
          await tx.pluginInstallation.create({
            data: {
              id: installationId,
              serverId: t.serverId,
              pluginId: m.id,
              slot,
              versionId: p.versionId,
              adapter: m.adapter!,
              scope: m.scope,
              options: json(options),
              state: nextState ?? 'failed',
              manifestSha256: p.manifestSha256,
            },
          });
        const opId = uuidv7();
        const job = await this.jobs.createInternal(tx, {
          serverId: t.serverId,
          type: `plugin.${action}` as JobType,
          params: {
            operationId: opId,
            pluginId: m.id,
            adapter: m.adapter,
            versionId: p.versionId,
            options,
            ...(m.scope === 'app' && version.artifacts ? { artifacts: version.artifacts } : {}),
            services: m.services,
          },
          actorId: user.id,
          ttlSec: OPERATION_TTL_SEC,
          metadata: { planId: id, pluginId: m.id, operationId: opId },
        });
        await tx.pluginOperation.create({
          data: {
            id: opId,
            planId: id,
            serverId: t.serverId,
            pluginId: m.id,
            installationId,
            action,
            versionId: p.versionId,
            status: 'queued',
            jobId: job.id,
            createdBy: user.id,
          },
        });
        await tx.pluginInstallation.update({
          where: { id: installationId },
          data: {
            lastOperationId: opId,
            ...(existing && nextState
              ? {
                  state: nextState,
                  manifestSha256: p.manifestSha256,
                  ...(action === 'install'
                    ? { options: json(options), versionId: p.versionId }
                    : {}),
                }
              : {}),
          },
        });
        await tx.pluginPlanTarget.update({ where: { id: t.id }, data: { operationId: opId } });
      }
      await this.audit.record(
        {
          actorId: user.id,
          action: 'plugin.plan.execute',
          targetType: 'plugin_plan',
          targetId: id,
          result: 'success',
          metadata: {
            pluginId: m.id,
            action,
            versionId: p.versionId,
            planHash: p.planHash,
            serverIds,
            approvedBy: p.approvedBy,
          },
        },
        tx,
      );
    });
    for (const s of serverIds) this.jobs.notify(s);
    return this.get(user, id);
  }
}
