/**
 * P11 firewall: backends + detection, observations + drift, policies (immutable versions, diff,
 * archive), assignments, dry-run validation, DigitalOcean cloud firewalls (§2, §4, §5).
 * Rollouts live in FirewallRolloutsService / FirewallRolloutWorker.
 */
import { Inject, Injectable, type OnModuleInit } from '@nestjs/common';
import {
  canonicalJson,
  chooseHostBackend,
  FIREWALL_BASELINE_RULES,
  type FirewallBackendStatus,
  type FirewallCapabilities,
  type FirewallExternalRules,
  type FirewallServerSummary,
  type FirewallTargetStatus,
  type CloudFirewallView,
  type CreateFirewallAssignmentInput,
  type CreateFirewallPolicyInput,
  type CreateFirewallVersionInput,
  diffFirewallRules,
  ERROR_CODES,
  type FirewallAssignmentView,
  type FirewallBackendKind,
  type FirewallDefaults,
  type FirewallDetection,
  firewallInspectResultSchema,
  type FirewallJobQueued,
  type FirewallLayerView,
  type FirewallPlanView,
  type FirewallPolicyDetail,
  type FirewallPolicyVersionView,
  type FirewallPolicyView,
  type FirewallRule,
  type FirewallScopeType,
  type FirewallVersionDiffView,
  mergeEffectiveRules,
  type ResolvedFirewallRule,
  resolveFirewallRules,
  type ServerFirewallView,
  type Environment,
  type ValidateFirewallInput,
} from '@ppanel/shared-contracts';
import type {
  FirewallBackend as BackendRow,
  FirewallPolicy as PolicyRow,
  Prisma,
} from '@prisma/client';
import { AuditService } from '../audit/audit.service';
import { AuthService } from '../auth/auth.service';
import { AuthzService } from '../auth/authz.service';
import { AppError } from '../common/app-error';
import { Paginated } from '../common/envelope';
import { uuidv7 } from '../common/ids';
import { logger } from '../common/logger';
import { isUniqueViolation, PrismaService } from '../common/prisma.service';
import type { AuthUser } from '../common/principal';
import { buildWhere, type FieldMap, paginate, type ParsedQuery } from '../common/query-builder';
import { APP_CONFIG, type AppConfig } from '../config/config';
import { JobHooks, type FinishedJob } from '../jobs/job-hooks';
import { JobsService } from '../jobs/jobs.service';
import { scopeOf } from '../servers/servers.service';
import { serverNames, userLabels } from '../ssh/ssh-common';
import {
  capabilitiesOf,
  type CloudState,
  externalLines,
  json,
  toAssignmentView,
  toBackendView,
  toObservationView,
  toTargetView,
  toVersionView,
  versionSha,
} from './firewall-common';
import { FirewallPlanner } from './firewall-planner';

export const INSPECT_TTL_SEC = 300;
const IN_FLIGHT = ['applying', 'verifying', 'restoring'];
const SERVER_FIELDS: FieldMap = {
  environment: { prop: 'environment', type: 'string' },
  group_id: { prop: 'groupId', type: 'uuid' },
  name: { prop: 'name', type: 'string' },
};

type Db = PrismaService | Prisma.TransactionClient;

/** Create / update the single host backend row of a server from detection facts. */
export async function upsertHostBackend(
  db: Db,
  serverId: string,
  detection: FirewallDetection,
  now: Date,
): Promise<BackendRow> {
  const chosen = chooseHostBackend(detection);
  const existing = await db.firewallBackend.findUnique({ where: { serverId } });
  const kind: FirewallBackendKind =
    chosen ?? (existing?.kind as FirewallBackendKind | undefined) ?? 'nftables';
  const data = {
    kind,
    name: kind,
    capabilities: json(capabilitiesOf(kind)),
    status: chosen ? 'ok' : 'unavailable',
    detectedAt: now,
  };
  if (existing) return db.firewallBackend.update({ where: { id: existing.id }, data });
  return db.firewallBackend.create({ data: { id: uuidv7(), serverId, ...data } });
}

@Injectable()
export class FirewallService implements OnModuleInit {
  constructor(
    private readonly prisma: PrismaService,
    private readonly authz: AuthzService,
    private readonly auth: AuthService,
    private readonly audit: AuditService,
    private readonly jobs: JobsService,
    private readonly hooks: JobHooks,
    private readonly planner: FirewallPlanner,
    @Inject(APP_CONFIG) private readonly config: AppConfig,
  ) {}

  onModuleInit(): void {
    this.hooks.register('firewall.inspect', (j) => this.onInspectFinished(j));
  }

  // ---------------------------------------------------------------- scope helpers

  /** fleet.read scope check → 404 for out-of-scope servers; then the write permission (403). */
  async loadServer(
    user: AuthUser,
    id: string,
    perm: 'fleet.read' | 'policies.manage',
    action: string,
  ) {
    const s = await this.prisma.server.findUnique({
      where: { id },
      select: {
        id: true,
        name: true,
        environment: true,
        status: true,
        groupId: true,
        connectionPolicy: true,
        firewallFacts: true,
      },
    });
    if (!s || !this.authz.can(user, 'fleet.read', scopeOf(s))) throw AppError.notFound('Server');
    if (perm !== 'fleet.read')
      await this.authz.enforce(user, perm, scopeOf(s), {
        action,
        targetType: 'server',
        targetId: id,
      });
    return s;
  }

  private globalReader(user: AuthUser): boolean {
    return this.authz.can(user, 'fleet.read');
  }

  private async enforceGlobal(user: AuthUser, action: string, targetType: string, id?: string) {
    await this.authz.enforce(user, 'policies.manage', undefined, {
      action,
      targetType,
      targetId: id ?? null,
    });
  }

  // ---------------------------------------------------------------- inspection + observations

  /** Queue a read-only `firewall.inspect` (Center-driven; caller notifies after commit). */
  async queueInspect(tx: Prisma.TransactionClient, serverId: string, actorId: string | null) {
    return this.jobs.createInternal(tx, {
      serverId,
      type: 'firewall.inspect',
      params: {},
      actorId,
      ttlSec: INSPECT_TTL_SEC,
      metadata: { workflow: 'firewall' },
    });
  }

  async inspect(user: AuthUser, id: string): Promise<FirewallJobQueued> {
    const s = await this.loadServer(user, id, 'policies.manage', 'firewall.inspect');
    if (s.status === 'revoked' || s.status === 'enrolling')
      throw AppError.conflict('Server is not active', ERROR_CODES.FIREWALL_STATE_INVALID);
    const job = await this.prisma.$transaction((tx) => this.queueInspect(tx, s.id, user.id));
    this.jobs.notify(s.id);
    return { jobId: job.id };
  }

  /** Acceptable pPanel shas of a backend: last committed + every in-flight apply's before/after. */
  private async acceptableShas(db: Db, backend: BackendRow): Promise<Set<string>> {
    const set = new Set<string>();
    if (backend.lastAppliedSha256) set.add(backend.lastAppliedSha256);
    const inflight = await db.firewallRolloutTarget.findMany({
      where: { backendId: backend.id, status: { in: IN_FLIGHT } },
      select: { appliedSha256: true, previousSha256: true },
    });
    for (const t of inflight) {
      if (t.appliedSha256) set.add(t.appliedSha256);
      if (t.previousSha256) set.add(t.previousSha256);
    }
    return set;
  }

  /** firewall.inspect finished → observation (+ drift). Idempotent per job id. */
  async onInspectFinished(job: FinishedJob): Promise<void> {
    if (job.status !== 'succeeded') {
      const code = (job.error as { code?: unknown } | null)?.code;
      if (code === 'BACKEND_UNAVAILABLE')
        await this.prisma.firewallBackend.updateMany({
          where: { serverId: job.serverId },
          data: { status: 'unavailable' },
        });
      return;
    }
    const parsed = firewallInspectResultSchema.safeParse(job.result);
    if (!parsed.success) {
      logger.emit('warn', 'malformed firewall.inspect result', { jobId: job.id });
      return;
    }
    const r = parsed.data;
    const now = new Date();
    const drifted = await this.prisma.$transaction(async (tx) => {
      if (
        await tx.firewallObservation.findFirst({ where: { jobId: job.id }, select: { id: true } })
      )
        return null;
      await tx.server.update({
        where: { id: job.serverId },
        data: { firewallFacts: json(r.backends) },
      });
      const backend = await upsertHostBackend(tx, job.serverId, r.backends, now);
      const prev = await tx.firewallObservation.findFirst({
        where: { backendId: backend.id },
        orderBy: [{ inspectedAt: 'desc' }, { id: 'desc' }],
      });
      const acceptable = await this.acceptableShas(tx, backend);
      const drift = acceptable.size === 0 ? r.ppanel.present : !acceptable.has(r.ppanel.sha256);
      // a reviewed drift stays reviewed while the drifted state is unchanged
      const carried =
        drift && prev?.drift && prev.ppanelSha256 === r.ppanel.sha256 && prev.driftReviewedAt
          ? {
              driftReviewedAt: prev.driftReviewedAt,
              driftReviewedBy: prev.driftReviewedBy,
              driftReviewNote: prev.driftReviewNote,
            }
          : {};
      await tx.firewallObservation.create({
        data: {
          id: uuidv7(),
          serverId: job.serverId,
          backendId: backend.id,
          jobId: job.id,
          inspectedAt: now,
          ppanelPresent: r.ppanel.present,
          ppanelSha256: r.ppanel.sha256,
          ppanelRules: json(r.ppanel.rules),
          ppanelDefaults: r.ppanel.defaults ? json(r.ppanel.defaults) : undefined,
          external: json(r.external),
          rawSha256: r.rawSha256,
          drift,
          ...carried,
        },
      });
      const isNew = drift && !(prev?.drift && prev.ppanelSha256 === r.ppanel.sha256);
      if (isNew)
        await this.audit.record(
          {
            actorType: 'system',
            action: 'firewall.drift.detected',
            targetType: 'server',
            targetId: job.serverId,
            result: 'success',
            metadata: {
              backendId: backend.id,
              observedSha256: r.ppanel.sha256,
              lastAppliedSha256: backend.lastAppliedSha256,
            },
          },
          tx,
        );
      return drift;
    });
    if (drifted) logger.emit('warn', 'firewall drift observed', { serverId: job.serverId });
  }

  async reviewDrift(
    user: AuthUser,
    id: string,
    note: string,
    stepUp: string | undefined,
  ): Promise<ServerFirewallView> {
    const s = await this.loadServer(user, id, 'policies.manage', 'firewall.drift.review');
    this.auth.assertStepUp(user, stepUp);
    const backend = await this.prisma.firewallBackend.findUnique({ where: { serverId: s.id } });
    const obs = backend
      ? await this.prisma.firewallObservation.findFirst({
          where: { backendId: backend.id },
          orderBy: [{ inspectedAt: 'desc' }, { id: 'desc' }],
        })
      : null;
    if (!obs || !obs.drift || obs.driftReviewedAt)
      throw AppError.conflict(
        'No unreviewed drift on this server',
        ERROR_CODES.FIREWALL_STATE_INVALID,
      );
    await this.prisma.$transaction(async (tx) => {
      const r = await tx.firewallObservation.updateMany({
        where: { id: obs.id, driftReviewedAt: null },
        data: { driftReviewedAt: new Date(), driftReviewedBy: user.id, driftReviewNote: note },
      });
      if (r.count !== 1)
        throw AppError.conflict(
          'Drift review changed concurrently',
          ERROR_CODES.FIREWALL_STATE_INVALID,
        );
      await this.audit.record(
        {
          actorId: user.id,
          action: 'firewall.drift.reviewed',
          targetType: 'server',
          targetId: s.id,
          result: 'success',
          metadata: { observationId: obs.id, observedSha256: obs.ppanelSha256, note },
        },
        tx,
      );
    });
    return this.serverView(user, s.id);
  }

  // ---------------------------------------------------------------- GET /firewall/servers/:id

  async serverView(user: AuthUser, id: string): Promise<ServerFirewallView> {
    const s = await this.loadServer(user, id, 'fleet.read', 'firewall.server.read');
    const backend = await this.prisma.firewallBackend.findUnique({ where: { serverId: s.id } });
    const [obs, prev] = backend
      ? await this.prisma.firewallObservation.findMany({
          where: { backendId: backend.id },
          orderBy: [{ inspectedAt: 'desc' }, { id: 'desc' }],
          take: 2,
        })
      : [];
    // desired: every host policy reaching the server, current (latest) versions
    const assignments = await this.prisma.firewallAssignment.findMany({
      where: {
        policy: { archivedAt: null, targetKind: 'host' },
        OR: [
          { scopeType: 'server', scopeId: s.id },
          { scopeType: 'environment', scopeId: s.environment },
          ...(s.groupId ? [{ scopeType: 'group', scopeId: s.groupId }] : []),
        ],
      },
      include: { policy: { include: { versions: { orderBy: { version: 'desc' }, take: 1 } } } },
    });
    const layers = assignments
      .filter((a) => a.policy.versions[0])
      .map((a) => {
        const v = a.policy.versions[0]!;
        return {
          policyId: a.policyId,
          policyName: a.policy.name,
          versionId: v.id,
          version: v.version,
          scopeType: a.scopeType as FirewallScopeType,
          scopeId: a.scopeId,
          priority: a.priority,
          rules: v.rules as unknown as FirewallRule[],
          defaults: v.defaults as unknown as FirewallDefaults,
        };
      });
    const merged = mergeEffectiveRules(layers, {
      backend: (backend?.kind as FirewallBackendKind | undefined) ?? 'nftables',
    });
    const book = await this.planner.addressBook([layers]);
    const resolved = resolveFirewallRules(FirewallPlanner.policyRules(merged.rules), book).rules;
    const lastTarget = backend
      ? await this.prisma.firewallRolloutTarget.findFirst({
          where: { backendId: backend.id },
          orderBy: { updatedAt: 'desc' },
          include: { backend: { select: { kind: true } } },
        })
      : null;
    const labels = await userLabels(this.prisma, [obs?.driftReviewedBy]);
    const names = new Map([[s.id, { name: s.name, environment: s.environment }]]);
    return {
      serverId: s.id,
      serverName: s.name,
      environment: s.environment as Environment,
      detection: (s.firewallFacts as FirewallDetection | null) ?? null,
      backend: backend ? toBackendView(backend, s.name) : null,
      observation: obs ? toObservationView(obs, prev ?? null, labels) : null,
      desired: {
        rules: merged.rules,
        resolvedRules: resolved,
        defaults: merged.defaults,
        layers: merged.layers as FirewallLayerView[],
      },
      diff: obs
        ? diffFirewallRules(obs.ppanelRules as unknown as ResolvedFirewallRule[], resolved)
        : null,
      drift: {
        drift: !!obs?.drift,
        reviewed: !!obs?.driftReviewedAt,
        lastAppliedSha256: backend?.lastAppliedSha256 ?? null,
      },
      lastRolloutTarget: lastTarget ? toTargetView(lastTarget, names) : null,
    };
  }

  // ---------------------------------------------------------------- GET /firewall/servers

  async listServers(user: AuthUser, pq: ParsedQuery): Promise<Paginated<FirewallServerSummary>> {
    const sw = this.authz.serverWhere(user, 'fleet.read');
    if (!sw) return new Paginated([], paginate(pq, 0));
    const filters = buildWhere(pq, SERVER_FIELDS, [
      'drift',
      'backend_kind',
    ]) as Prisma.ServerWhereInput;
    const and: Prisma.ServerWhereInput[] = [sw, filters, { status: { not: 'revoked' } }];
    const kind = pq.filters.find((f) => f.field === 'backend_kind')?.value;
    if (kind !== undefined) {
      if (!['nftables', 'ufw', 'do_cloud'].includes(kind))
        throw AppError.validation({ backend_kind: ['nftables | ufw'] });
      and.push({ firewallBackends: { some: { kind } } });
    }
    const driftRaw = pq.filters.find((f) => f.field === 'drift')?.value;
    if (driftRaw !== undefined) {
      if (driftRaw !== 'true' && driftRaw !== 'false')
        throw AppError.validation({ drift: ['true | false'] });
      const latest = await this.prisma.firewallObservation.findMany({
        orderBy: [{ backendId: 'asc' }, { inspectedAt: 'desc' }, { id: 'desc' }],
        distinct: ['backendId'],
        select: { serverId: true, drift: true },
      });
      const drifted = latest.filter((o) => o.drift && o.serverId).map((o) => o.serverId!);
      and.push(driftRaw === 'true' ? { id: { in: drifted } } : { id: { notIn: drifted } });
    }
    const where: Prisma.ServerWhereInput = { AND: and };
    const [total, rows] = await Promise.all([
      this.prisma.server.count({ where }),
      this.prisma.server.findMany({
        where,
        orderBy: [{ [pq.sort]: pq.order }, { id: 'asc' }],
        skip: pq.skip,
        take: pq.limit,
        select: { id: true, name: true, environment: true, firewallBackends: true },
      }),
    ]);
    const backends = rows.flatMap((r) => r.firewallBackends);
    const obs = await this.planner.latestObservations(backends.map((b) => b.id));
    const targets = backends.length
      ? await this.prisma.firewallRolloutTarget.findMany({
          where: { backendId: { in: backends.map((b) => b.id) } },
          orderBy: [{ backendId: 'asc' }, { updatedAt: 'desc' }],
          distinct: ['backendId'],
          select: { backendId: true, rolloutId: true, status: true, updatedAt: true },
        })
      : [];
    const lastT = new Map(targets.map((x) => [x.backendId, x]));
    return new Paginated(
      rows.map((r) => {
        const b = r.firewallBackends[0] ?? null;
        const o = b ? (obs.get(b.id) ?? null) : null;
        const t = b ? lastT.get(b.id) : undefined;
        return {
          serverId: r.id,
          serverName: r.name,
          environment: r.environment as Environment,
          backend: b
            ? {
                kind: b.kind as FirewallBackendKind,
                capabilities: b.capabilities as unknown as FirewallCapabilities,
                status: b.status as FirewallBackendStatus,
              }
            : null,
          ruleCounts: {
            baseline: b && b.kind !== 'do_cloud' ? FIREWALL_BASELINE_RULES.length : 0,
            policy: o ? (o.ppanelRules as unknown[]).length : 0,
            external: o ? externalLines(o.external as FirewallExternalRules).length : 0,
          },
          drift: !!o?.drift,
          driftReviewedAt: o?.driftReviewedAt?.toISOString() ?? null,
          lastApply: t
            ? {
                rolloutId: t.rolloutId,
                status: t.status as FirewallTargetStatus,
                at: t.updatedAt.toISOString(),
              }
            : null,
          lastInspectedAt: o?.inspectedAt.toISOString() ?? null,
        };
      }),
      paginate(pq, total),
    );
  }

  // ---------------------------------------------------------------- policies

  private async policyViews(rows: PolicyRow[]): Promise<FirewallPolicyView[]> {
    const ids = rows.map((r) => r.id);
    const [latest, counts, labels] = await Promise.all([
      this.prisma.firewallPolicyVersion.findMany({
        where: { policyId: { in: ids } },
        orderBy: [{ policyId: 'asc' }, { version: 'desc' }],
        distinct: ['policyId'],
        select: { policyId: true, version: true, id: true },
      }),
      this.prisma.firewallAssignment.groupBy({
        by: ['policyId'],
        where: { policyId: { in: ids } },
        _count: { _all: true },
      }),
      userLabels(
        this.prisma,
        rows.map((r) => r.createdBy),
      ),
    ]);
    const lv = new Map(latest.map((v) => [v.policyId, v]));
    const cnt = new Map(counts.map((c) => [c.policyId, c._count._all]));
    return rows.map((r) => ({
      id: r.id,
      name: r.name,
      description: r.description,
      targetKind: r.targetKind as 'host' | 'cloud',
      createdBy: r.createdBy,
      createdByLabel: r.createdBy ? (labels.get(r.createdBy) ?? null) : null,
      createdAt: r.createdAt.toISOString(),
      archivedAt: r.archivedAt?.toISOString() ?? null,
      latestVersion: lv.get(r.id)?.version ?? null,
      latestVersionId: lv.get(r.id)?.id ?? null,
      assignmentCount: cnt.get(r.id) ?? 0,
    }));
  }

  async listPolicies(pq: ParsedQuery): Promise<Paginated<FirewallPolicyView>> {
    const archived = pq.raw.get('archived');
    const where: Prisma.FirewallPolicyWhereInput = archived === 'true' ? {} : { archivedAt: null };
    const [total, rows] = await Promise.all([
      this.prisma.firewallPolicy.count({ where }),
      this.prisma.firewallPolicy.findMany({
        where,
        orderBy: [{ [pq.sort]: pq.order }, { id: 'asc' }],
        skip: pq.skip,
        take: pq.limit,
      }),
    ]);
    return new Paginated(await this.policyViews(rows), paginate(pq, total));
  }

  async loadPolicy(id: string): Promise<PolicyRow> {
    const p = await this.prisma.firewallPolicy.findUnique({ where: { id } });
    if (!p) throw AppError.notFound('Firewall policy');
    return p;
  }

  async createPolicy(
    user: AuthUser,
    input: CreateFirewallPolicyInput,
  ): Promise<FirewallPolicyDetail> {
    await this.enforceGlobal(user, 'firewall.policy.create', 'firewall_policy');
    const id = uuidv7();
    try {
      await this.prisma.$transaction(async (tx) => {
        await tx.firewallPolicy.create({
          data: {
            id,
            name: input.name,
            description: input.description ?? null,
            targetKind: input.targetKind,
            createdBy: user.id,
          },
        });
        await this.audit.record(
          {
            actorId: user.id,
            action: 'firewall.policy.create',
            targetType: 'firewall_policy',
            targetId: id,
            result: 'success',
            metadata: { name: input.name, targetKind: input.targetKind },
          },
          tx,
        );
      });
    } catch (e) {
      if (isUniqueViolation(e)) throw AppError.conflict('A firewall policy with this name exists');
      throw e;
    }
    return this.getPolicy(user, id);
  }

  /** Assignments a non-global reader may see: servers / environments in scope only. */
  private async visibleAssignments(user: AuthUser, policyIds: string[]) {
    const rows = await this.prisma.firewallAssignment.findMany({
      where: { policyId: { in: policyIds } },
      orderBy: [{ scopeType: 'asc' }, { priority: 'asc' }, { createdAt: 'asc' }],
      include: { policy: { select: { name: true } } },
    });
    const serverIds = rows.filter((a) => a.scopeType === 'server').map((a) => a.scopeId);
    const servers = await serverNames(this.prisma, serverIds);
    const groups = await this.prisma.serverGroup.findMany({
      where: { id: { in: rows.filter((a) => a.scopeType === 'group').map((a) => a.scopeId) } },
      select: { id: true, name: true },
    });
    const clouds = await this.prisma.firewallBackend.findMany({
      where: {
        id: { in: rows.filter((a) => a.scopeType === 'cloud_firewall').map((a) => a.scopeId) },
      },
      select: { id: true, name: true },
    });
    const global = this.globalReader(user);
    const labels = await userLabels(
      this.prisma,
      rows.map((a) => a.createdBy),
    );
    const out: FirewallAssignmentView[] = [];
    for (const a of rows) {
      let label: string | null = null;
      if (a.scopeType === 'server') {
        const s = servers.get(a.scopeId);
        if (
          !global &&
          !(
            s &&
            this.authz.can(user, 'fleet.read', { serverId: a.scopeId, environment: s.environment })
          )
        )
          continue;
        label = s?.name ?? null;
      } else if (a.scopeType === 'environment') {
        if (!global && !this.authz.can(user, 'fleet.read', { environment: a.scopeId })) continue;
        label = a.scopeId;
      } else if (a.scopeType === 'group') {
        if (!global) continue;
        label = groups.find((g) => g.id === a.scopeId)?.name ?? null;
      } else {
        if (!global) continue;
        label = clouds.find((c) => c.id === a.scopeId)?.name ?? null;
      }
      out.push(toAssignmentView(a, a.policy.name, label, labels));
    }
    return out;
  }

  async getPolicy(user: AuthUser, id: string): Promise<FirewallPolicyDetail> {
    const p = await this.loadPolicy(id);
    const [view] = await this.policyViews([p]);
    const versions = await this.prisma.firewallPolicyVersion.findMany({
      where: { policyId: id },
      orderBy: { version: 'desc' },
    });
    const labels = await userLabels(
      this.prisma,
      versions.map((v) => v.createdBy),
    );
    return {
      ...view!,
      versions: versions.map((v) => {
        const { rules, ...rest } = toVersionView(v, labels);
        return { ...rest, ruleCount: rules.length };
      }),
      assignments: await this.visibleAssignments(user, [id]),
    };
  }

  async createVersion(
    user: AuthUser,
    id: string,
    input: CreateFirewallVersionInput,
  ): Promise<FirewallPolicyVersionView> {
    await this.enforceGlobal(user, 'firewall.policy.version', 'firewall_policy', id);
    const p = await this.loadPolicy(id);
    if (p.archivedAt)
      throw AppError.conflict('Policy is archived', ERROR_CODES.FIREWALL_STATE_INVALID);
    const sha = versionSha(input.rules, input.defaults);
    const vid = uuidv7();
    for (let attempt = 0; ; attempt++) {
      try {
        await this.prisma.$transaction(async (tx) => {
          const last = await tx.firewallPolicyVersion.findFirst({
            where: { policyId: id },
            orderBy: { version: 'desc' },
            select: { version: true },
          });
          const version = (last?.version ?? 0) + 1;
          await tx.firewallPolicyVersion.create({
            data: {
              id: vid,
              policyId: id,
              version,
              rules: json(input.rules),
              defaults: json(input.defaults),
              sha256: sha,
              note: input.note ?? null,
              createdBy: user.id,
            },
          });
          await this.audit.record(
            {
              actorId: user.id,
              action: 'firewall.policy.version',
              targetType: 'firewall_policy',
              targetId: id,
              result: 'success',
              diff: { rules: input.rules, defaults: input.defaults },
              metadata: { version, versionId: vid, sha256: sha, ruleCount: input.rules.length },
            },
            tx,
          );
        });
        break;
      } catch (e) {
        if (isUniqueViolation(e) && attempt < 3) continue; // concurrent version number
        throw e;
      }
    }
    return this.getVersion(id, undefined, vid);
  }

  async getVersion(
    policyId: string,
    version: number | undefined,
    versionId?: string,
  ): Promise<FirewallPolicyVersionView> {
    await this.loadPolicy(policyId);
    const v = await this.prisma.firewallPolicyVersion.findFirst({
      where: versionId ? { id: versionId, policyId } : { policyId, version },
    });
    if (!v) throw AppError.notFound('Firewall policy version');
    return toVersionView(v, await userLabels(this.prisma, [v.createdBy]));
  }

  async diff(policyId: string, from: number, to: number): Promise<FirewallVersionDiffView> {
    const [a, b] = await Promise.all([
      this.getVersion(policyId, from),
      this.getVersion(policyId, to),
    ]);
    return {
      from,
      to,
      rules: diffFirewallRules(a.rules, b.rules),
      defaults: {
        from: a.defaults,
        to: b.defaults,
        changed:
          a.defaults.inbound !== b.defaults.inbound || a.defaults.outbound !== b.defaults.outbound,
      },
    };
  }

  async archive(user: AuthUser, id: string): Promise<FirewallPolicyDetail> {
    await this.enforceGlobal(user, 'firewall.policy.archive', 'firewall_policy', id);
    const p = await this.loadPolicy(id);
    if (p.archivedAt)
      throw AppError.conflict('Policy is already archived', ERROR_CODES.FIREWALL_STATE_INVALID);
    const active = await this.prisma.firewallRollout.count({
      where: { policyId: id, status: { in: ['running', 'restoring'] } },
    });
    if (active)
      throw AppError.conflict(
        'A rollout of this policy is running',
        ERROR_CODES.FIREWALL_STATE_INVALID,
      );
    await this.prisma.$transaction(async (tx) => {
      await tx.firewallPolicy.update({ where: { id }, data: { archivedAt: new Date() } });
      await this.audit.record(
        {
          actorId: user.id,
          action: 'firewall.policy.archive',
          targetType: 'firewall_policy',
          targetId: id,
          result: 'success',
          metadata: { name: p.name },
        },
        tx,
      );
    });
    return this.getPolicy(user, id);
  }

  // ---------------------------------------------------------------- assignments

  async addAssignment(
    user: AuthUser,
    policyId: string,
    input: CreateFirewallAssignmentInput,
  ): Promise<FirewallAssignmentView> {
    await this.enforceGlobal(user, 'firewall.assignment.add', 'firewall_policy', policyId);
    const p = await this.loadPolicy(policyId);
    if (p.archivedAt)
      throw AppError.conflict('Policy is archived', ERROR_CODES.FIREWALL_STATE_INVALID);
    const cloudScope = input.scopeType === 'cloud_firewall';
    if (cloudScope !== (p.targetKind === 'cloud'))
      throw AppError.validation({
        scopeType: [
          p.targetKind === 'cloud'
            ? 'cloud policies are assigned to cloud firewalls'
            : 'host policies are assigned to environments, groups or servers',
        ],
      });
    if (input.scopeType === 'server') {
      const s = await this.prisma.server.findUnique({ where: { id: input.scopeId } });
      if (!s || s.status === 'revoked') throw AppError.notFound('Server');
    } else if (input.scopeType === 'group') {
      if (!(await this.prisma.serverGroup.findUnique({ where: { id: input.scopeId } })))
        throw AppError.notFound('Server group');
    } else if (cloudScope) {
      const b = await this.prisma.firewallBackend.findUnique({ where: { id: input.scopeId } });
      if (!b || b.kind !== 'do_cloud') throw AppError.notFound('Cloud firewall');
    }
    const id = uuidv7();
    try {
      await this.prisma.$transaction(async (tx) => {
        await tx.firewallAssignment.create({
          data: {
            id,
            policyId,
            scopeType: input.scopeType,
            scopeId: input.scopeId,
            priority: input.priority,
            createdBy: user.id,
          },
        });
        await this.audit.record(
          {
            actorId: user.id,
            action: 'firewall.assignment.add',
            targetType: 'firewall_policy',
            targetId: policyId,
            result: 'success',
            metadata: {
              assignmentId: id,
              scopeType: input.scopeType,
              scopeId: input.scopeId,
              priority: input.priority,
            },
          },
          tx,
        );
      });
    } catch (e) {
      if (isUniqueViolation(e))
        throw AppError.conflict('The policy is already assigned to this scope');
      throw e;
    }
    const views = await this.visibleAssignments(user, [policyId]);
    return views.find((a) => a.id === id)!;
  }

  async removeAssignment(user: AuthUser, id: string): Promise<void> {
    await this.enforceGlobal(user, 'firewall.assignment.remove', 'firewall_assignment', id);
    const a = await this.prisma.firewallAssignment.findUnique({ where: { id } });
    if (!a) throw AppError.notFound('Firewall assignment');
    await this.prisma.$transaction(async (tx) => {
      await tx.firewallAssignment.delete({ where: { id } });
      await this.audit.record(
        {
          actorId: user.id,
          action: 'firewall.assignment.remove',
          targetType: 'firewall_policy',
          targetId: a.policyId,
          result: 'success',
          metadata: { assignmentId: id, scopeType: a.scopeType, scopeId: a.scopeId },
        },
        tx,
      );
    });
  }

  // ---------------------------------------------------------------- validate (dry-run)

  async loadPolicyVersion(policyId: string, versionId: string) {
    const policy = await this.loadPolicy(policyId);
    const version = await this.prisma.firewallPolicyVersion.findFirst({
      where: { id: versionId, policyId },
    });
    if (!version) throw AppError.notFound('Firewall policy version');
    return { policy, version };
  }

  async validate(user: AuthUser, input: ValidateFirewallInput): Promise<FirewallPlanView> {
    const { policy, version } = await this.loadPolicyVersion(input.policyId, input.versionId);
    if (input.serverIds) {
      if (policy.targetKind !== 'host')
        throw AppError.validation({ serverIds: ['only for host policies'] });
      for (const sid of input.serverIds)
        await this.loadServer(user, sid, 'fleet.read', 'firewall.validate');
    }
    const plan = await this.planner.plan(policy, version, { serverIds: input.serverIds });
    if (this.globalReader(user)) return plan.view;
    const visible = plan.targets.filter(
      (t) =>
        t.serverId !== null &&
        this.authz.can(user, 'fleet.read', {
          serverId: t.serverId,
          environment: t.environment ?? undefined,
        }),
    );
    return this.planner.view(policy, version, visible);
  }

  // ---------------------------------------------------------------- DigitalOcean cloud firewalls

  async listCloud(user: AuthUser): Promise<CloudFirewallView[]> {
    const rows = await this.prisma.firewallBackend.findMany({
      where: { kind: 'do_cloud' },
      include: { integration: { select: { id: true, name: true, firewallWrite: true } } },
      orderBy: [{ name: 'asc' }, { id: 'asc' }],
    });
    const droplets = [
      ...new Set(rows.flatMap((r) => (r.cloudState as CloudState | null)?.dropletIds ?? [])),
    ];
    const inv = droplets.length
      ? await this.prisma.serverNetworkInventory.findMany({
          where: { dropletId: { in: droplets } },
          select: {
            dropletId: true,
            server: { select: { id: true, name: true, environment: true, status: true } },
          },
        })
      : [];
    const managed = new Set(
      (
        await this.prisma.firewallAssignment.findMany({
          where: { scopeType: 'cloud_firewall', scopeId: { in: rows.map((r) => r.id) } },
          select: { scopeId: true },
        })
      ).map((a) => a.scopeId),
    );
    return rows.map((r) => {
      const st = (r.cloudState as CloudState | null) ?? null;
      const servers = new Map<
        string,
        { serverId: string; serverName: string; dropletId: string }
      >();
      for (const i of inv) {
        if (!i.dropletId || !st?.dropletIds.includes(i.dropletId) || i.server.status === 'revoked')
          continue;
        if (!this.authz.can(user, 'fleet.read', scopeOf(i.server))) continue;
        servers.set(i.server.id, {
          serverId: i.server.id,
          serverName: i.server.name,
          dropletId: i.dropletId,
        });
      }
      return {
        backendId: r.id,
        integrationId: r.providerIntegrationId ?? '',
        integrationName: r.integration?.name ?? null,
        firewallId: r.externalId ?? '',
        name: r.name,
        status: st?.status ?? null,
        inboundRuleCount: st?.inboundRules.length ?? 0,
        outboundRuleCount: st?.outboundRules.length ?? 0,
        dropletIds: st?.dropletIds ?? [],
        tags: st?.tags ?? [],
        servers: [...servers.values()],
        firewallWrite: !!r.integration?.firewallWrite,
        managed: managed.has(r.id),
      };
    });
  }

  async setFirewallWrite(
    user: AuthUser,
    integrationId: string,
    enabled: boolean,
    stepUp: string | undefined,
  ): Promise<{ id: string; firewallWrite: boolean }> {
    await this.authz.enforce(user, 'policies.manage', undefined, {
      action: 'firewall.cloud.write_enabled',
      targetType: 'provider_integration',
      targetId: integrationId,
    });
    this.auth.assertStepUp(user, stepUp);
    const r = await this.prisma.providerIntegration.findUnique({ where: { id: integrationId } });
    if (!r) throw AppError.notFound('Provider integration');
    await this.prisma.$transaction(async (tx) => {
      await tx.providerIntegration.update({
        where: { id: integrationId },
        data: { firewallWrite: enabled },
      });
      await this.audit.record(
        {
          actorId: user.id,
          action: 'firewall.cloud.write_enabled',
          targetType: 'provider_integration',
          targetId: integrationId,
          result: 'success',
          metadata: { enabled, previous: r.firewallWrite, name: r.name },
        },
        tx,
      );
    });
    return { id: integrationId, firewallWrite: enabled };
  }

  /** Agent detection facts (enroll / heartbeat) → servers.firewall_facts + host backend row. */
  async recordFacts(serverId: string, detection: FirewallDetection): Promise<BackendRow | null> {
    const now = new Date();
    try {
      // heartbeats repeat the same facts: no write unless something changed
      const [srv, existing] = await Promise.all([
        this.prisma.server.findUnique({ where: { id: serverId }, select: { firewallFacts: true } }),
        this.prisma.firewallBackend.findUnique({ where: { serverId } }),
      ]);
      const chosen = chooseHostBackend(detection);
      if (
        existing &&
        canonicalJson(srv?.firewallFacts ?? null) === canonicalJson(detection) &&
        existing.status === (chosen ? 'ok' : 'unavailable') &&
        (!chosen || existing.kind === chosen)
      )
        return existing;
      return await this.prisma.$transaction(async (tx) => {
        await tx.server.update({
          where: { id: serverId },
          data: { firewallFacts: json(detection) },
        });
        return upsertHostBackend(tx, serverId, detection, now);
      });
    } catch (err) {
      logger.emit('warn', 'firewall facts not recorded', { serverId, err });
      return null;
    }
  }
}
