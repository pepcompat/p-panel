/**
 * P11 planning (renderer-independent): which backends a policy version reaches, the effective
 * first-match ruleset per target (§1 precedence), literal address resolution, protected management
 * flows (P9 gateway endpoints + connection policy, P10 SSH endpoints, web presence) and the shared
 * §5 preflight. Pure DB reads; never writes and never queues jobs.
 */
import { Inject, Injectable } from '@nestjs/common';
import {
  buildProtectedFlows,
  chooseHostBackend,
  diffFirewallRules,
  type EffectiveFirewallRule,
  type Environment,
  evaluateFirewallPlan,
  type FirewallAddressBook,
  type FirewallBackendKind,
  type FirewallBackendStatus,
  type FirewallDefaults,
  type FirewallDetection,
  type FirewallPlanTarget,
  type FirewallPlanView,
  type FirewallPolicyLayer,
  type FirewallRisk,
  type FirewallRule,
  type FirewallScopeType,
  mergeEffectiveRules,
  policyAllowsPath,
  type ProtectedFlow,
  requiredAcknowledgements,
  type ResolvedFirewallRule,
  resolveFirewallRules,
} from '@ppanel/shared-contracts';
import type {
  FirewallBackend as BackendRow,
  FirewallObservation as ObservationRow,
  FirewallPolicy as PolicyRow,
  FirewallPolicyVersion as VersionRow,
} from '@prisma/client';
import { PrismaService } from '../common/prisma.service';
import { APP_CONFIG, type AppConfig } from '../config/config';
import { canonicalSha, type CloudState, sha256 } from './firewall-common';

export interface PreviousState {
  /** host: pPanel objects observed at plan time; cloud: the DO rules read at plan time */
  present: boolean;
  rules: ResolvedFirewallRule[];
  defaults: FirewallDefaults | null;
  sha256: string | null;
}

export interface PlannedTarget extends FirewallPlanTarget {
  production: boolean;
  desired: { rules: ResolvedFirewallRule[]; defaults: FirewallDefaults };
  previous: PreviousState | null;
  /** affected servers (host: the server; cloud: droplets mapped to servers) */
  affectedServerIds: string[];
}

export interface Plan {
  view: FirewallPlanView;
  targets: PlannedTarget[];
}

const RISK_ORDER: Record<FirewallRisk, number> = { low: 0, medium: 1, high: 2, critical: 3 };

interface ServerLite {
  id: string;
  name: string;
  environment: string;
  groupId: string | null;
  status: string;
  connectionPolicy: string;
  firewallFacts: unknown;
}

const serverSelect = {
  id: true,
  name: true,
  environment: true,
  groupId: true,
  status: true,
  connectionPolicy: true,
  firewallFacts: true,
} as const;

/** `https://host:port/...` → { host, port } (default 443). */
export function endpointHostPort(url: string): { host: string; port: number } | null {
  try {
    const u = new URL(url);
    return {
      host: u.hostname.replace(/^\[|\]$/g, ''),
      port: u.port ? Number(u.port) : u.protocol === 'http:' ? 80 : 443,
    };
  } catch {
    return null;
  }
}

/** plan_hash = sha256(versionSha + sorted per-target (backend, effective sha, observed sha) + preflight). */
export function computePlanHash(
  versionSha256: string,
  targets: Array<
    Pick<
      FirewallPlanTarget,
      'backendId' | 'serverId' | 'effectiveSha256' | 'observedSha256' | 'preflight'
    >
  >,
): string {
  const parts = targets
    .map((t) =>
      canonicalSha({
        backend: t.backendId ?? `server:${t.serverId}`,
        effective: t.effectiveSha256,
        observed: t.observedSha256,
        preflight: t.preflight,
      }),
    )
    .sort();
  return sha256(`${versionSha256}|${parts.join('|')}`);
}

@Injectable()
export class FirewallPlanner {
  constructor(
    private readonly prisma: PrismaService,
    @Inject(APP_CONFIG) private readonly config: AppConfig,
  ) {}

  /** Latest observation per backend id. */
  async latestObservations(backendIds: string[]): Promise<Map<string, ObservationRow>> {
    const out = new Map<string, ObservationRow>();
    if (backendIds.length === 0) return out;
    const rows = await this.prisma.firewallObservation.findMany({
      where: { backendId: { in: backendIds } },
      orderBy: [{ inspectedAt: 'desc' }, { id: 'desc' }],
      distinct: ['backendId'],
    });
    for (const r of rows) out.set(r.backendId, r);
    return out;
  }

  /** Servers a host policy reaches through its assignments (revoked / enrolling excluded). */
  async serversOfPolicy(policyId: string): Promise<ServerLite[]> {
    const as = await this.prisma.firewallAssignment.findMany({ where: { policyId } });
    const ids = as.filter((a) => a.scopeType === 'server').map((a) => a.scopeId);
    const groups = as.filter((a) => a.scopeType === 'group').map((a) => a.scopeId);
    const envs = as.filter((a) => a.scopeType === 'environment').map((a) => a.scopeId);
    if (!ids.length && !groups.length && !envs.length) return [];
    return this.prisma.server.findMany({
      where: {
        status: { notIn: ['revoked', 'enrolling'] },
        OR: [
          ...(ids.length ? [{ id: { in: ids } }] : []),
          ...(groups.length ? [{ groupId: { in: groups } }] : []),
          ...(envs.length ? [{ environment: { in: envs } }] : []),
        ],
      },
      select: serverSelect,
      orderBy: [{ name: 'asc' }, { id: 'asc' }],
    });
  }

  /** Every non-archived policy layer of `kind` reaching a server (or a cloud backend). */
  private async layersFor(
    target: { server?: ServerLite; cloudBackendId?: string },
    override: { policy: PolicyRow; version: VersionRow } | null,
    forceInclude: boolean,
  ): Promise<FirewallPolicyLayer[]> {
    const or =
      target.server !== undefined
        ? [
            { scopeType: 'server', scopeId: target.server.id },
            { scopeType: 'environment', scopeId: target.server.environment },
            ...(target.server.groupId
              ? [{ scopeType: 'group', scopeId: target.server.groupId }]
              : []),
          ]
        : [{ scopeType: 'cloud_firewall', scopeId: target.cloudBackendId! }];
    const kind = target.server !== undefined ? 'host' : 'cloud';
    const assignments = await this.prisma.firewallAssignment.findMany({
      where: { OR: or, policy: { archivedAt: null, targetKind: kind } },
      include: { policy: true },
    });
    const policyIds = [...new Set(assignments.map((a) => a.policyId))];
    const latest = new Map<string, VersionRow>();
    if (policyIds.length) {
      const vs = await this.prisma.firewallPolicyVersion.findMany({
        where: { policyId: { in: policyIds } },
        orderBy: [{ policyId: 'asc' }, { version: 'desc' }],
        distinct: ['policyId'],
      });
      for (const v of vs) latest.set(v.policyId, v);
    }
    const layers: FirewallPolicyLayer[] = [];
    for (const a of assignments) {
      const v =
        override && a.policyId === override.policy.id ? override.version : latest.get(a.policyId);
      if (!v) continue; // a policy without any version contributes nothing
      layers.push({
        policyId: a.policyId,
        policyName: a.policy.name,
        versionId: v.id,
        version: v.version,
        scopeType: a.scopeType as FirewallScopeType,
        scopeId: a.scopeId,
        priority: a.priority,
        rules: v.rules as unknown as FirewallRule[],
        defaults: v.defaults as unknown as FirewallDefaults,
      });
    }
    if (override && forceInclude && !layers.some((l) => l.policyId === override.policy.id))
      layers.push({
        policyId: override.policy.id,
        policyName: override.policy.name,
        versionId: override.version.id,
        version: override.version.version,
        scopeType: target.server !== undefined ? 'server' : 'cloud_firewall',
        scopeId: target.server?.id ?? target.cloudBackendId!,
        priority: 100,
        rules: override.version.rules as unknown as FirewallRule[],
        defaults: override.version.defaults as unknown as FirewallDefaults,
      });
    return layers;
  }

  /** server / group / center → literal IPv4s (P9 detected + override addresses, inventory rows). */
  async addressBook(layersList: FirewallPolicyLayer[][]): Promise<FirewallAddressBook> {
    const serverIds = new Set<string>();
    const groupIds = new Set<string>();
    for (const layers of layersList)
      for (const l of layers)
        for (const r of l.rules)
          for (const a of [...(r.sources ?? []), ...(r.destinations ?? [])]) {
            if (a.kind === 'server') serverIds.add(a.serverId);
            if (a.kind === 'group') groupIds.add(a.groupId);
          }
    const servers = await this.prisma.server.findMany({
      where: {
        status: { not: 'revoked' },
        OR: [{ id: { in: [...serverIds] } }, { groupId: { in: [...groupIds] } }],
      },
      select: {
        id: true,
        groupId: true,
        addresses: { where: { family: 'ipv4' }, select: { address: true } },
        networkInventory: { select: { privateIpv4: true, publicIpv4: true } },
      },
    });
    const book: FirewallAddressBook = {
      center: this.config.centerSourceCidrs,
      servers: {},
      groups: {},
    };
    for (const s of servers) {
      const ips = [
        ...s.addresses.map((a) => a.address),
        ...s.networkInventory.flatMap((n) => [n.privateIpv4, n.publicIpv4]),
      ].filter((x): x is string => !!x && /^\d{1,3}(\.\d{1,3}){3}$/.test(x));
      const uniq = [...new Set(ips)].sort();
      if (serverIds.has(s.id)) book.servers![s.id] = uniq;
      if (s.groupId && groupIds.has(s.groupId))
        book.groups![s.groupId] = [
          ...new Set([...(book.groups![s.groupId] ?? []), ...uniq]),
        ].sort();
    }
    return book;
  }

  /** Protected flows of one server (§5 table). */
  async protectedFlowsFor(server: ServerLite): Promise<ProtectedFlow[]> {
    const [ssh, apps, gw] = await Promise.all([
      this.prisma.sshEndpoint.findMany({
        where: { serverId: server.id },
        orderBy: { path: 'asc' },
      }),
      this.prisma.application.count({ where: { serverId: server.id } }),
      this.prisma.gateway.count({ where: { serverId: server.id } }),
    ]);
    const endpoints = this.config.gatewayEndpoints
      .filter((e) => policyAllowsPath(server.connectionPolicy, e.path))
      .map((e) => {
        const hp = endpointHostPort(e.url);
        return hp ? { ...hp, path: e.path } : null;
      })
      .filter((x): x is { host: string; port: number; path: 'public' | 'private' } => x !== null);
    return buildProtectedFlows({
      gatewayEndpoints: endpoints,
      centerDestCidrs: this.config.centerDestCidrs,
      sshEndpoints: ssh.map((e) => ({ host: e.host, port: e.port, path: e.path })),
      centerSourceCidrs: this.config.centerSourceCidrs,
      hasWeb: apps > 0 || gw > 0,
    });
  }

  /** Effective rules (non-baseline) with their unique keys as rule ids. */
  static policyRules(rules: EffectiveFirewallRule[]): FirewallRule[] {
    return rules.filter((r) => r.origin !== 'baseline').map((r) => ({ ...r.rule, id: r.key }));
  }

  private finishTarget(
    base: Omit<
      PlannedTarget,
      | 'effectiveRules'
      | 'resolvedRules'
      | 'defaults'
      | 'effectiveSha256'
      | 'diff'
      | 'preflight'
      | 'desired'
    >,
    layers: FirewallPolicyLayer[],
    book: FirewallAddressBook,
    ctx: {
      backendStatus: FirewallBackendStatus | null;
      drift: boolean;
      driftReviewed: boolean;
      observation: ObservationRow | null;
    },
  ): PlannedTarget {
    const merged = mergeEffectiveRules(layers, { backend: base.backendKind });
    const resolved = resolveFirewallRules(FirewallPlanner.policyRules(merged.rules), book).rules;
    const observedRules = ctx.observation
      ? (ctx.observation.ppanelRules as unknown as ResolvedFirewallRule[])
      : null;
    const preflight = evaluateFirewallPlan({
      effectiveRules: merged.rules,
      defaults: merged.defaults,
      backend: base.backendKind,
      protectedFlows: base.protectedFlows,
      context: {
        addressBook: book,
        drift: ctx.drift,
        driftReviewed: ctx.driftReviewed,
        backendStatus: ctx.backendStatus,
        observedRules: ctx.observation?.ppanelPresent ? observedRules : null,
        observedDefaults: (ctx.observation?.ppanelDefaults as FirewallDefaults | null) ?? null,
      },
    });
    return {
      ...base,
      effectiveRules: merged.rules,
      resolvedRules: resolved,
      defaults: merged.defaults,
      effectiveSha256: canonicalSha({ rules: resolved, defaults: merged.defaults }),
      diff: observedRules ? diffFirewallRules(observedRules, resolved) : null,
      preflight,
      desired: { rules: resolved, defaults: merged.defaults },
    };
  }

  /**
   * Plan a policy version. `serverIds` (validate only) evaluates those servers as if the version
   * were assigned to them in addition to their existing assignments.
   */
  async plan(
    policy: PolicyRow,
    version: VersionRow,
    opts: { serverIds?: string[] } = {},
  ): Promise<Plan> {
    const override = { policy, version };
    const targets: PlannedTarget[] = [];
    if (policy.targetKind === 'cloud') {
      const as = await this.prisma.firewallAssignment.findMany({
        where: { policyId: policy.id, scopeType: 'cloud_firewall' },
      });
      const backends = await this.prisma.firewallBackend.findMany({
        where: { id: { in: as.map((a) => a.scopeId) }, kind: 'do_cloud' },
        include: { integration: { select: { id: true } } },
        orderBy: { name: 'asc' },
      });
      const layersList = await Promise.all(
        backends.map((b) => this.layersFor({ cloudBackendId: b.id }, override, false)),
      );
      const book = await this.addressBook(layersList);
      for (let i = 0; i < backends.length; i++)
        targets.push(await this.cloudTarget(backends[i]!, layersList[i]!, book));
    } else {
      const servers = opts.serverIds
        ? await this.prisma.server.findMany({
            where: { id: { in: opts.serverIds }, status: { not: 'revoked' } },
            select: serverSelect,
            orderBy: [{ name: 'asc' }, { id: 'asc' }],
          })
        : await this.serversOfPolicy(policy.id);
      const layersList = await Promise.all(
        servers.map((s) => this.layersFor({ server: s }, override, !!opts.serverIds)),
      );
      const book = await this.addressBook(layersList);
      const backendRows = await this.prisma.firewallBackend.findMany({
        where: { serverId: { in: servers.map((s) => s.id) } },
      });
      const byServer = new Map(backendRows.map((b) => [b.serverId!, b]));
      const obs = await this.latestObservations(backendRows.map((b) => b.id));
      for (let i = 0; i < servers.length; i++) {
        const s = servers[i]!;
        const b = byServer.get(s.id) ?? null;
        const o = b ? (obs.get(b.id) ?? null) : null;
        const kind: FirewallBackendKind | null =
          b?.kind === 'nftables' || b?.kind === 'ufw'
            ? b.kind
            : chooseHostBackend(s.firewallFacts as FirewallDetection | null);
        targets.push(
          this.finishTarget(
            {
              backendId: b?.id ?? null,
              backendKind: b ? kind : null,
              serverId: s.id,
              serverName: s.name,
              environment: s.environment as Environment,
              cloudFirewallName: null,
              observedSha256: o?.ppanelSha256 ?? null,
              protectedFlows: await this.protectedFlowsFor(s),
              production: s.environment === 'production',
              previous: o
                ? {
                    present: o.ppanelPresent,
                    rules: o.ppanelRules as unknown as ResolvedFirewallRule[],
                    defaults: (o.ppanelDefaults as FirewallDefaults | null) ?? null,
                    sha256: o.ppanelSha256,
                  }
                : null,
              affectedServerIds: [s.id],
            },
            layersList[i]!,
            book,
            {
              backendStatus: b ? (b.status as FirewallBackendStatus) : null,
              drift: !!o?.drift,
              driftReviewed: !!o?.driftReviewedAt,
              observation: o,
            },
          ),
        );
      }
    }
    return { view: this.view(policy, version, targets), targets };
  }

  private async cloudTarget(
    b: BackendRow,
    layers: FirewallPolicyLayer[],
    book: FirewallAddressBook,
  ): Promise<PlannedTarget> {
    const state = (b.cloudState as CloudState | null) ?? null;
    const droplets = state?.dropletIds ?? [];
    const servers = droplets.length
      ? await this.prisma.server.findMany({
          where: {
            status: { not: 'revoked' },
            networkInventory: { some: { dropletId: { in: droplets } } },
          },
          select: serverSelect,
          orderBy: [{ name: 'asc' }, { id: 'asc' }],
        })
      : [];
    const flows: ProtectedFlow[] = [];
    for (const s of servers) flows.push(...(await this.protectedFlowsFor(s)));
    const prevRules = state ? { inbound: state.inboundRules, outbound: state.outboundRules } : null;
    return this.finishTarget(
      {
        backendId: b.id,
        backendKind: 'do_cloud',
        serverId: null,
        serverName: null,
        environment: servers.some((s) => s.environment === 'production')
          ? 'production'
          : ((servers[0]?.environment as Environment | undefined) ?? null),
        cloudFirewallName: b.name,
        observedSha256: prevRules ? canonicalSha(prevRules) : null,
        protectedFlows: flows,
        production: servers.length === 0 || servers.some((s) => s.environment === 'production'),
        previous: null,
        affectedServerIds: servers.map((s) => s.id),
      },
      layers,
      book,
      {
        backendStatus: b.status as FirewallBackendStatus,
        drift: false,
        driftReviewed: false,
        observation: null,
      },
    );
  }

  view(policy: PolicyRow, version: VersionRow, targets: PlannedTarget[]): FirewallPlanView {
    let risk: FirewallRisk = 'low';
    for (const t of targets)
      if (RISK_ORDER[t.preflight.risk] > RISK_ORDER[risk]) risk = t.preflight.risk;
    const strip = ({
      production: _p,
      desired: _d,
      previous: _v,
      affectedServerIds: _a,
      ...rest
    }: PlannedTarget): FirewallPlanTarget => rest;
    return {
      policyId: policy.id,
      policyName: policy.name,
      versionId: version.id,
      version: version.version,
      versionSha256: version.sha256,
      targets: targets.map(strip),
      risk,
      blocking: targets.some((t) => t.preflight.blocking),
      requiredAcknowledgements: requiredAcknowledgements(
        targets.flatMap((t) => t.preflight.findings),
      ),
      planHash: computePlanHash(version.sha256, targets),
    };
  }
}
