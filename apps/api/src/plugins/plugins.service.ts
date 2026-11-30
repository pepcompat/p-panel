/**
 * P12 catalog + installations (§1, §2): catalog views, per-server state, operations, agent facts
 * (adapters / plugins drift / runtimes / databases) and the completion hooks of the plugin
 * operation jobs (→ PluginOperation + PluginInstallation states, DatabaseInstance for postgresql).
 */
import { Injectable, type OnModuleInit } from '@nestjs/common';
import {
  type AgentDatabaseFact,
  type AgentPluginFact,
  type AgentRuntimeFacts,
  ERROR_CODES,
  type HeartbeatInput,
  type PluginAction,
  type PluginCatalogEntry,
  type PluginDetail,
  type PluginInstallationState,
  type PluginInstallationView,
  type PluginManifest,
  type PluginOperationResult,
  pluginOperationResultSchema,
  type PluginOperationView,
  type PluginPlanAction,
  type PluginPlanSummary,
  type Permission,
  type PluginOperationStatus,
  type PluginOptionValues,
  type PluginServerState,
  type ServerPluginFacts,
  type ServerPluginsView,
} from '@ppanel/shared-contracts';
import type {
  PluginInstallation as InstallationRow,
  PluginOperation as OperationRow,
  Prisma,
} from '@prisma/client';
import { AuditService } from '../audit/audit.service';
import { AuthService } from '../auth/auth.service';
import { AuthzService } from '../auth/authz.service';
import { AppError } from '../common/app-error';
import { Paginated } from '../common/envelope';
import { uuidv7 } from '../common/ids';
import { logger } from '../common/logger';
import { PrismaService } from '../common/prisma.service';
import type { AuthUser } from '../common/principal';
import { paginate, type ParsedQuery } from '../common/query-builder';
import { serverScope } from '../discovery/p3-common';
import type { FinishedJob } from '../jobs/job-hooks';
import { JobHooks } from '../jobs/job-hooks';
import { serverNames, userLabels } from '../ssh/ssh-common';
import { type CatalogItem, notInstallableReason, PluginCatalogService } from './catalog.service';
import {
  defaultRecovery,
  type DriftItem,
  driftOf,
  factsOf,
  json,
  outcomeFor,
} from './plugins-common';

export const PLUGIN_OPERATION_JOB_TYPES = [
  'plugin.install',
  'plugin.uninstall',
  'plugin.update',
  'plugin.restart',
  'plugin.verify',
] as const;

const str = (v: unknown, max = 200) => (typeof v === 'string' ? v.slice(0, max) : null);

export const ATTENTION_STATES = ['rolled_back', 'requires_manual_recovery', 'verify_failed'];

/** Distinct servers per plugin whose installation needs attention (state or drift). */
export function attentionCounts(
  rows: Array<{ pluginId: string; serverId: string; state: string; drift: boolean }>,
): Map<string, number> {
  const sets = new Map<string, Set<string>>();
  for (const r of rows)
    if (ATTENTION_STATES.includes(r.state) || r.drift) {
      const set = sets.get(r.pluginId) ?? new Set<string>();
      set.add(r.serverId);
      sets.set(r.pluginId, set);
    }
  return new Map([...sets].map(([k, v]) => [k, v.size]));
}

export function catalogEntry(
  item: CatalogItem,
  installedOn: number,
  attentionOn = 0,
): PluginCatalogEntry {
  const m = item.manifest;
  const raw = item.raw ?? {};
  const reason = notInstallableReason(item);
  return {
    id: item.id,
    name: m?.name ?? str(raw.name, 80) ?? item.id,
    summary: m?.summary ?? str(raw.summary) ?? '',
    category: m?.category ?? null,
    publisher: m?.publisher ?? null,
    support: m?.support ?? 'unsupported',
    adapter: m?.adapter ?? null,
    scope: m?.scope ?? null,
    risk: m?.risk ?? null,
    versions: (m?.versions ?? []).map((v) => ({
      id: v.id,
      label: v.label ?? null,
      default: !!v.default,
    })),
    actions: m?.actions ?? [],
    trust: item.trusted ? 'trusted' : 'untrusted',
    ...(item.trustError ? { trustError: item.trustError } : {}),
    ...(item.trustDetail ? { trustDetail: item.trustDetail } : {}),
    installable: reason === null,
    notInstallableReason: reason,
    manifestSha256: item.manifestSha256,
    installedOn,
    os: m?.os ?? [],
    attentionOn,
  };
}

export function operationView(
  o: OperationRow,
  names: Map<string, { name: string }>,
  labels: Map<string, string>,
): PluginOperationView {
  return {
    id: o.id,
    planId: o.planId,
    serverId: o.serverId,
    serverName: names.get(o.serverId)?.name ?? null,
    pluginId: o.pluginId,
    action: o.action as PluginAction,
    versionId: o.versionId,
    status: o.status as PluginOperationStatus,
    jobId: o.jobId,
    result: (o.result as PluginOperationResult | null) ?? null,
    error: (o.error as { code: string; message?: string } | null) ?? null,
    recovery: o.recovery,
    createdBy: o.createdBy,
    createdByLabel: o.createdBy ? (labels.get(o.createdBy) ?? null) : null,
    createdAt: o.createdAt.toISOString(),
    finishedAt: o.finishedAt?.toISOString() ?? null,
  };
}

@Injectable()
export class PluginsService implements OnModuleInit {
  constructor(
    private readonly prisma: PrismaService,
    private readonly authz: AuthzService,
    private readonly auth: AuthService,
    private readonly audit: AuditService,
    private readonly hooks: JobHooks,
    readonly catalog: PluginCatalogService,
  ) {}

  onModuleInit(): void {
    for (const t of PLUGIN_OPERATION_JOB_TYPES)
      this.hooks.register(t, (j) => this.onOperationJob(j));
    this.hooks.registerReconciler(() => this.reconcile());
  }

  // ---------------------------------------------------------------- access

  async serverFor(user: AuthUser, serverId: string) {
    const s = await this.prisma.server.findUnique({ where: { id: serverId } });
    if (!s || !this.authz.can(user, 'fleet.read', serverScope(s)))
      throw AppError.notFound('Server');
    return s;
  }

  /** Visible server ids for `perm` (null = every server). */
  async visibleServerIds(user: AuthUser): Promise<string[] | null> {
    if (this.authz.can(user, 'fleet.read')) return null;
    const where = this.authz.serverWhere(user, 'fleet.read');
    if (!where) return [];
    return (await this.prisma.server.findMany({ where, select: { id: true } })).map((s) => s.id);
  }

  // ---------------------------------------------------------------- catalog

  async list(user: AuthUser, pq: ParsedQuery): Promise<Paginated<PluginCatalogEntry>> {
    const visible = await this.visibleServerIds(user);
    const counts = await this.prisma.pluginInstallation.groupBy({
      by: ['pluginId'],
      where: { state: 'installed', ...(visible ? { serverId: { in: visible } } : {}) },
      _count: { _all: true },
    });
    const byId = new Map(counts.map((c) => [c.pluginId, c._count._all]));
    const attention = attentionCounts(
      await this.prisma.pluginInstallation.findMany({
        where: {
          OR: [{ state: { in: ATTENTION_STATES } }, { drift: true }],
          ...(visible ? { serverId: { in: visible } } : {}),
        },
        select: { pluginId: true, serverId: true, state: true, drift: true },
      }),
    );
    let all = this.catalog
      .list()
      .map((i) => catalogEntry(i, byId.get(i.id) ?? 0, attention.get(i.id) ?? 0));
    const q = pq.q?.toLowerCase();
    if (q) all = all.filter((e) => `${e.id} ${e.name} ${e.summary}`.toLowerCase().includes(q));
    for (const f of pq.filters) {
      const v = Array.isArray(f.value) ? f.value.map(String) : [String(f.value)];
      if (f.field === 'category') all = all.filter((e) => v.includes(String(e.category)));
      else if (f.field === 'support') all = all.filter((e) => v.includes(e.support));
      else if (f.field === 'trust') all = all.filter((e) => v.includes(e.trust));
      else if (f.field === 'installable')
        all = all.filter((e) => v.includes(String(e.installable)));
      else throw AppError.badRequest(`Unknown filter field: ${f.field}`);
    }
    return new Paginated(all.slice(pq.skip, pq.skip + pq.limit), paginate(pq, all.length));
  }

  catalogItem(id: string): CatalogItem {
    const item = this.catalog.get(id);
    if (!item) throw AppError.notFound('Plugin');
    return item;
  }

  async get(user: AuthUser, id: string): Promise<PluginDetail> {
    const item = this.catalogItem(id);
    const visible = await this.visibleServerIds(user);
    const servers = await this.prisma.server.findMany({
      where: { status: { not: 'revoked' }, ...(visible ? { id: { in: visible } } : {}) },
      select: { id: true, name: true, environment: true, pluginFacts: true },
      orderBy: { name: 'asc' },
    });
    const installs = await this.prisma.pluginInstallation.findMany({
      where: { pluginId: id, serverId: { in: servers.map((s) => s.id) } },
      orderBy: [{ serverId: 'asc' }, { slot: 'asc' }],
    });
    const views = await this.installationViews(installs);
    const out: PluginServerState[] = servers.map((s) => {
      const adapters = factsOf(s)?.adapters ?? null;
      return {
        serverId: s.id,
        serverName: s.name,
        environment: s.environment,
        adapterAvailable:
          adapters === null
            ? null
            : !!item.manifest?.adapter && adapters.includes(item.manifest.adapter),
        installations: views.filter((v) => v.serverId === s.id),
      };
    });
    return {
      ...catalogEntry(
        item,
        installs.filter((i) => i.state === 'installed').length,
        attentionCounts(installs).get(id) ?? 0,
      ),
      manifest: item.manifest,
      servers: out,
      plans: await this.openPlans(user, id),
    };
  }

  /** Approver inbox: open plans of a plugin whose every target the user can read. */
  private async openPlans(user: AuthUser, pluginId: string): Promise<PluginPlanSummary[]> {
    const rows = await this.prisma.pluginPlan.findMany({
      where: {
        pluginId,
        status: { in: ['awaiting_approval', 'ready'] },
        expiresAt: { gt: new Date() },
      },
      include: { targets: { select: { serverId: true }, orderBy: { position: 'asc' } } },
      orderBy: { createdAt: 'desc' },
      take: 50,
    });
    const names = await serverNames(
      this.prisma,
      rows.flatMap((r) => r.targets.map((t) => t.serverId)),
    );
    const canAll = (perm: Permission, ids: string[]) =>
      ids.every((sid) => {
        const s = names.get(sid);
        return !!s && this.authz.can(user, perm, { serverId: sid, environment: s.environment });
      });
    const visible = rows.filter((r) =>
      canAll(
        'fleet.read',
        r.targets.map((t) => t.serverId),
      ),
    );
    const labels = await userLabels(
      this.prisma,
      visible.map((r) => r.createdBy),
    );
    return visible.map((r) => {
      const ids = r.targets.map((t) => t.serverId);
      const actions: PluginPlanAction[] = [];
      if (
        r.status === 'awaiting_approval' &&
        r.createdBy !== user.id &&
        canAll('approvals.decide', ids)
      )
        actions.push('approve');
      if (r.status === 'ready' && canAll('plugins.install', ids)) actions.push('execute');
      return {
        planId: r.id,
        action: r.action as PluginAction,
        versionId: r.versionId,
        status: r.status as PluginPlanSummary['status'],
        approvalRequired: r.approvalRequired,
        approvalReasons: r.approvalReasons as PluginPlanSummary['approvalReasons'],
        serverIds: ids,
        createdBy: r.createdBy,
        createdByLabel: labels.get(r.createdBy) ?? null,
        createdAt: r.createdAt.toISOString(),
        expiresAt: r.expiresAt.toISOString(),
        allowedActions: actions,
      };
    });
  }

  async reload(user: AuthUser, stepUp: string | undefined) {
    await this.authz.enforce(user, 'plugins.install', undefined, {
      action: 'plugin.catalog.reload',
      targetType: 'plugin_catalog',
      targetId: null,
    });
    this.auth.assertStepUp(user, stepUp);
    const r = this.catalog.reload();
    await this.audit.record({
      actorId: user.id,
      action: 'plugin.catalog.reload',
      targetType: 'plugin_catalog',
      result: 'success',
      metadata: r,
    });
    return r;
  }

  // ---------------------------------------------------------------- installations

  async installationViews(rows: InstallationRow[]): Promise<PluginInstallationView[]> {
    const opIds = rows.map((r) => r.lastOperationId).filter((x): x is string => !!x);
    const ops = opIds.length
      ? await this.prisma.pluginOperation.findMany({ where: { id: { in: opIds } } })
      : [];
    const names = await serverNames(
      this.prisma,
      rows.map((r) => r.serverId),
    );
    const labels = await userLabels(
      this.prisma,
      ops.map((o) => o.createdBy),
    );
    const opById = new Map(ops.map((o) => [o.id, operationView(o, names, labels)]));
    return rows.map((r) => ({
      id: r.id,
      serverId: r.serverId,
      serverName: names.get(r.serverId)?.name ?? null,
      pluginId: r.pluginId,
      slot: r.slot,
      versionId: r.versionId,
      adapter: r.adapter,
      scope: r.scope as PluginInstallationView['scope'],
      options: r.options as PluginOptionValues,
      state: r.state as PluginInstallationState,
      packagesInstalled: r.packagesInstalled,
      services: (r.services as PluginInstallationView['services']) ?? [],
      verify: (r.verify as PluginInstallationView['verify']) ?? null,
      recovery: r.recovery,
      drift: r.drift,
      driftDetail: (r.driftDetail as DriftItem[]) ?? [],
      driftCheckedAt: r.driftCheckedAt?.toISOString() ?? null,
      lastOperation: r.lastOperationId ? (opById.get(r.lastOperationId) ?? null) : null,
      installedAt: r.installedAt?.toISOString() ?? null,
      updatedAt: r.updatedAt.toISOString(),
    }));
  }

  async serverPlugins(user: AuthUser, serverId: string): Promise<ServerPluginsView> {
    const s = await this.serverFor(user, serverId);
    const rows = await this.prisma.pluginInstallation.findMany({
      where: { serverId },
      orderBy: [{ pluginId: 'asc' }, { slot: 'asc' }],
    });
    const facts = factsOf(s);
    return {
      serverId,
      adapters: facts?.adapters ?? null,
      factsReportedAt: facts?.reportedAt ?? null,
      installations: await this.installationViews(rows),
    };
  }

  async getOperation(user: AuthUser, id: string): Promise<PluginOperationView> {
    const o = await this.prisma.pluginOperation.findUnique({ where: { id } });
    if (!o) throw AppError.notFound('Plugin operation');
    await this.serverFor(user, o.serverId).catch(() => {
      throw AppError.notFound('Plugin operation');
    });
    const names = await serverNames(this.prisma, [o.serverId]);
    const labels = await userLabels(this.prisma, [o.createdBy]);
    return operationView(o, names, labels);
  }

  // ---------------------------------------------------------------- agent facts

  /** Heartbeat facts (undefined = not reported → kept). Recomputes drift. Never throws. */
  async ingestFacts(serverId: string, hb: HeartbeatInput, now = new Date()): Promise<void> {
    if (
      hb.adapters === undefined &&
      hb.plugins === undefined &&
      hb.runtimes === undefined &&
      hb.databases === undefined
    )
      return;
    const s = await this.prisma.server.findUnique({
      where: { id: serverId },
      select: { pluginFacts: true },
    });
    const prev = factsOf(s ?? { pluginFacts: null });
    const next: ServerPluginFacts = {
      adapters: hb.adapters !== undefined ? hb.adapters : (prev?.adapters ?? null),
      plugins:
        hb.plugins !== undefined ? (hb.plugins as AgentPluginFact[]) : (prev?.plugins ?? null),
      runtimes:
        hb.runtimes !== undefined
          ? ((hb.runtimes ?? null) as AgentRuntimeFacts | null)
          : (prev?.runtimes ?? null),
      databases:
        hb.databases !== undefined
          ? (hb.databases as AgentDatabaseFact[])
          : (prev?.databases ?? null),
      reportedAt: now.toISOString(),
    };
    await this.prisma.server.update({
      where: { id: serverId },
      data: { pluginFacts: json(next) },
    });
    if (hb.plugins !== undefined) await this.refreshDrift(serverId, next.plugins, now);
    if (hb.databases !== undefined) await this.refreshInstances(serverId, next.databases ?? []);
  }

  private async refreshDrift(serverId: string, plugins: AgentPluginFact[] | null, now: Date) {
    const rows = await this.prisma.pluginInstallation.findMany({
      where: { serverId, state: { in: ['installed', 'verify_failed'] } },
    });
    for (const r of rows) {
      const d = driftOf(r, plugins);
      if (d === null) continue;
      await this.prisma.pluginInstallation.update({
        where: { id: r.id },
        data: { drift: d.length > 0, driftDetail: json(d), driftCheckedAt: now },
      });
    }
  }

  private async refreshInstances(serverId: string, dbs: AgentDatabaseFact[]) {
    const rows = await this.prisma.databaseInstance.findMany({
      where: { serverId, status: { in: ['active', 'inactive'] } },
    });
    for (const r of rows) {
      const f = dbs.find((d) => d.engine === r.engine && d.port === r.port);
      const status = f?.active ? 'active' : 'inactive';
      if (status !== r.status)
        await this.prisma.databaseInstance.update({ where: { id: r.id }, data: { status } });
    }
  }

  // ---------------------------------------------------------------- job results

  /** Idempotent per job: only a non-terminal operation is advanced. */
  async onOperationJob(job: FinishedJob): Promise<void> {
    const op = await this.prisma.pluginOperation.findFirst({ where: { jobId: job.id } });
    if (!op || !['queued', 'running'].includes(op.status)) return;
    const parsed = pluginOperationResultSchema.safeParse(job.result);
    const result = job.status === 'succeeded' && parsed.success ? parsed.data : null;
    const action = op.action as PluginAction;
    const outcome = outcomeFor(action, job.status, result);
    const inst = op.installationId
      ? await this.prisma.pluginInstallation.findUnique({ where: { id: op.installationId } })
      : null;
    const plan = op.planId
      ? await this.prisma.pluginPlan.findUnique({
          where: { id: op.planId },
          select: { manifest: true },
        })
      : null;
    const manifest = (plan?.manifest as PluginManifest | null) ?? null;
    const err = job.error as { code?: string; message?: string } | null;
    const recovery =
      outcome.op === 'succeeded'
        ? []
        : result?.recovery?.length
          ? result.recovery
          : defaultRecovery(
              manifest,
              outcome.op === 'rolled_back'
                ? 'rolled_back'
                : outcome.op === 'requires_manual_recovery'
                  ? 'requires_manual_recovery'
                  : 'failed',
              result?.packagesInstalled ?? inst?.packagesInstalled ?? [],
            );
    const now = new Date();
    const advanced = await this.prisma.$transaction(async (tx) => {
      const u = await tx.pluginOperation.updateMany({
        where: { id: op.id, status: { in: ['queued', 'running'] } },
        data: {
          status: outcome.op,
          result: result ? json(result) : undefined,
          error:
            outcome.op === 'succeeded'
              ? undefined
              : json(
                  result
                    ? {
                        code:
                          outcome.op === 'requires_manual_recovery'
                            ? ERROR_CODES.REQUIRES_MANUAL_RECOVERY
                            : ERROR_CODES.VERIFY_FAILED,
                        message: `adapter reported ${result.status}`,
                      }
                    : {
                        code:
                          err?.code ??
                          (job.status === 'succeeded'
                            ? 'RESULT_INVALID'
                            : job.status.toUpperCase()),
                        ...(err?.message ? { message: String(err.message).slice(0, 500) } : {}),
                      },
                ),
          recovery,
          finishedAt: now,
        },
      });
      if (u.count !== 1) return false;
      if (inst && outcome.state) {
        const data: Prisma.PluginInstallationUpdateInput = {
          state: outcome.state,
          recovery,
          ...(result
            ? {
                ...(result.packagesInstalled.length || action === 'install'
                  ? { packagesInstalled: result.packagesInstalled }
                  : {}),
                services: json(result.services),
                ...(result.verify ? { verify: json(result.verify) } : {}),
              }
            : {}),
          ...(outcome.state === 'installed'
            ? {
                drift: false,
                driftDetail: json([]),
                ...(action === 'install' || action === 'update'
                  ? { installedAt: now, versionId: op.versionId }
                  : {}),
              }
            : {}),
        };
        await tx.pluginInstallation.update({ where: { id: inst.id }, data });
      } else if (inst && action === 'verify' && result?.verify) {
        await tx.pluginInstallation.update({
          where: { id: inst.id },
          data: {
            verify: json(result.verify),
            ...(result.verify.ok
              ? inst.state === 'verify_failed'
                ? { state: 'installed' }
                : {}
              : inst.state === 'installed'
                ? { state: 'verify_failed' }
                : {}),
          },
        });
      }
      // postgresql: the instance pPanel manages from now on (§4)
      if (inst && inst.adapter === 'postgresql')
        await this.syncInstance(tx, inst, outcome.state, result);
      await this.audit.record(
        {
          actorId: op.createdBy,
          ...(op.createdBy ? {} : { actorType: 'system' as const }),
          action: `plugin.${action}.${outcome.audit}`,
          targetType: 'plugin_operation',
          targetId: op.id,
          result: outcome.audit === 'succeeded' ? 'success' : 'failure',
          metadata: {
            serverId: op.serverId,
            pluginId: op.pluginId,
            versionId: op.versionId,
            planId: op.planId,
            jobId: job.id,
            status: outcome.op,
            installationState: outcome.state,
            ...(result ? { resultStatus: result.status, verifyOk: result.verify?.ok ?? null } : {}),
            ...(err?.code ? { errorCode: err.code } : {}),
          },
        },
        tx,
      );
      return true;
    });
    if (advanced && op.planId) await this.finishPlanIfDone(op.planId);
  }

  private async syncInstance(
    tx: Prisma.TransactionClient,
    inst: InstallationRow,
    state: PluginInstallationState | null,
    result: PluginOperationResult | null,
  ): Promise<void> {
    const existing = await tx.databaseInstance.findFirst({
      where: { pluginInstallationId: inst.id, status: { not: 'removed' } },
    });
    if (state === 'uninstalled') {
      if (existing)
        await tx.databaseInstance.update({
          where: { id: existing.id },
          data: { status: 'removed' },
        });
      return;
    }
    if (state !== 'installed') return;
    const opts = inst.options as PluginOptionValues;
    const bind = result?.database?.bind ?? (opts.bind === 'private' ? 'private' : 'localhost');
    const port = result?.database?.port ?? (typeof opts.port === 'number' ? opts.port : 5432);
    const version = result?.database?.version ?? result?.version ?? inst.versionId;
    let listenAddress = '127.0.0.1';
    if (bind === 'private') {
      const fromResult = result?.database?.listen.find(
        (a) => /^\d+\.\d+\.\d+\.\d+$/.test(a) && a !== '127.0.0.1',
      );
      const priv = await tx.serverAddress.findFirst({
        where: { serverId: inst.serverId, scope: 'private', family: 'ipv4' },
        orderBy: { createdAt: 'asc' },
      });
      listenAddress = fromResult ?? priv?.address ?? '127.0.0.1';
    }
    if (existing) {
      await tx.databaseInstance.update({
        where: { id: existing.id },
        data: { version, port, bind, listenAddress, status: 'active' },
      });
      return;
    }
    // an instance removed earlier on the same port is revived (unique server/engine/port)
    const samePort = await tx.databaseInstance.findUnique({
      where: { serverId_engine_port: { serverId: inst.serverId, engine: 'postgresql', port } },
    });
    if (samePort) {
      await tx.databaseInstance.update({
        where: { id: samePort.id },
        data: { version, bind, listenAddress, status: 'active', pluginInstallationId: inst.id },
      });
      return;
    }
    await tx.databaseInstance.create({
      data: {
        id: uuidv7(),
        serverId: inst.serverId,
        engine: 'postgresql',
        version,
        pluginInstallationId: inst.id,
        port,
        bind,
        listenAddress,
        status: 'active',
      },
    });
  }

  /** executing → completed | partially_failed | failed once every operation is terminal. */
  async finishPlanIfDone(planId: string): Promise<void> {
    const ops = await this.prisma.pluginOperation.findMany({
      where: { planId },
      select: { status: true },
    });
    if (ops.length === 0 || ops.some((o) => ['queued', 'running'].includes(o.status))) return;
    const ok = ops.filter((o) => o.status === 'succeeded').length;
    const status = ok === ops.length ? 'completed' : ok === 0 ? 'failed' : 'partially_failed';
    await this.prisma.pluginPlan.updateMany({
      where: { id: planId, status: 'executing' },
      data: { status, finishedAt: new Date() },
    });
  }

  /** Re-dispatch terminal jobs whose operation is still queued/running (lost hook). */
  async reconcile(): Promise<number> {
    const stuck = await this.prisma.pluginOperation.findMany({
      where: { status: { in: ['queued', 'running'] }, jobId: { not: null } },
      take: 100,
    });
    let n = 0;
    for (const o of stuck) {
      const job = await this.prisma.job.findUnique({ where: { id: o.jobId! } });
      if (job && ['succeeded', 'failed', 'expired', 'cancelled'].includes(job.status)) {
        await this.onOperationJob(job).catch((err: unknown) =>
          logger.emit('warn', 'plugin operation reconcile failed', { operationId: o.id, err }),
        );
        n++;
      }
    }
    return n;
  }
}
