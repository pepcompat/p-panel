/** P11 shared helpers: hashing, view mappers, DigitalOcean rendering. Metadata only. */
import {
  canonicalJson,
  FIREWALL_BACKEND_CAPABILITIES,
  type FirewallAssignmentView,
  type FirewallBackendKind,
  type FirewallBackendStatus,
  type FirewallBackendView,
  type FirewallCapabilities,
  type FirewallDefaults,
  type FirewallExternalRules,
  type FirewallObservationView,
  type FirewallPolicyVersionView,
  type FirewallRule,
  type FirewallScopeType,
  type FirewallTargetStatus,
  type FirewallVerification,
  type FirewallRolloutTargetView,
  type ResolvedFirewallRule,
  type Environment,
} from '@ppanel/shared-contracts';
import type {
  FirewallAssignment as AssignmentRow,
  FirewallBackend as BackendRow,
  FirewallObservation as ObservationRow,
  FirewallPolicyVersion as VersionRow,
  FirewallRolloutTarget as TargetRow,
  Prisma,
} from '@prisma/client';
import { createHash } from 'node:crypto';
import net from 'node:net';
import { uuidv7 } from '../common/ids';
import type { DoFirewall, DoFirewallRule } from '../network/do-client';

export const sha256 = (s: string) => createHash('sha256').update(s).digest('hex');
export const canonicalSha = (v: unknown) => sha256(canonicalJson(v));

/** sha256 of an immutable version (rules + defaults). */
export function versionSha(rules: FirewallRule[], defaults: FirewallDefaults): string {
  return canonicalSha({ rules, defaults });
}

export function capabilitiesOf(kind: FirewallBackendKind): FirewallCapabilities {
  return { ...FIREWALL_BACKEND_CAPABILITIES[kind] };
}

export function toBackendView(b: BackendRow, serverName: string | null): FirewallBackendView {
  return {
    id: b.id,
    kind: b.kind as FirewallBackendKind,
    serverId: b.serverId,
    serverName,
    providerIntegrationId: b.providerIntegrationId,
    externalId: b.externalId,
    name: b.name,
    capabilities: b.capabilities as unknown as FirewallCapabilities,
    status: b.status as FirewallBackendStatus,
    detectedAt: b.detectedAt.toISOString(),
  };
}

/** External rule lines as comparable strings (nft chains summarised, ufw rule text). */
export function externalLines(e: FirewallExternalRules | null | undefined): string[] {
  if (!e) return [];
  const out: string[] = [];
  for (const t of e.nftables ?? [])
    for (const c of t.chains ?? [])
      out.push(
        `nft ${t.family} ${t.table} ${c.name} hook=${c.hook ?? '-'} policy=${c.policy ?? '-'} rules=${c.ruleCount}`,
      );
  for (const u of e.ufw ?? []) out.push(`ufw ${u.rule}`);
  return out;
}

export function toObservationView(
  o: ObservationRow,
  prev: ObservationRow | null,
  labels: Map<string, string>,
): FirewallObservationView {
  const now = externalLines(o.external as FirewallExternalRules);
  const before = prev ? externalLines(prev.external as FirewallExternalRules) : now;
  return {
    id: o.id,
    backendId: o.backendId,
    serverId: o.serverId,
    inspectedAt: o.inspectedAt.toISOString(),
    ppanelPresent: o.ppanelPresent,
    ppanelSha256: o.ppanelSha256,
    ppanelRules: o.ppanelRules as unknown as ResolvedFirewallRule[],
    ppanelDefaults: (o.ppanelDefaults as FirewallDefaults | null) ?? null,
    external: o.external as FirewallExternalRules,
    externalChanges: {
      added: now.filter((l) => !before.includes(l)),
      removed: before.filter((l) => !now.includes(l)),
    },
    rawSha256: o.rawSha256,
    drift: o.drift,
    driftReviewedAt: o.driftReviewedAt?.toISOString() ?? null,
    driftReviewedBy: o.driftReviewedBy,
    driftReviewedByLabel: o.driftReviewedBy ? (labels.get(o.driftReviewedBy) ?? null) : null,
  };
}

export function toVersionView(
  v: VersionRow,
  labels: Map<string, string>,
): FirewallPolicyVersionView {
  return {
    id: v.id,
    policyId: v.policyId,
    version: v.version,
    rules: v.rules as unknown as FirewallRule[],
    defaults: v.defaults as unknown as FirewallDefaults,
    sha256: v.sha256,
    note: v.note,
    createdBy: v.createdBy,
    createdByLabel: v.createdBy ? (labels.get(v.createdBy) ?? null) : null,
    createdAt: v.createdAt.toISOString(),
  };
}

export function toAssignmentView(
  a: AssignmentRow,
  policyName: string | null,
  scopeLabel: string | null,
  labels: Map<string, string>,
): FirewallAssignmentView {
  return {
    id: a.id,
    policyId: a.policyId,
    policyName,
    scopeType: a.scopeType as FirewallScopeType,
    scopeId: a.scopeId,
    scopeLabel,
    priority: a.priority,
    createdBy: a.createdBy,
    createdByLabel: a.createdBy ? (labels.get(a.createdBy) ?? null) : null,
    createdAt: a.createdAt.toISOString(),
  };
}

export function toTargetView(
  t: TargetRow & { backend: Pick<BackendRow, 'kind'> },
  servers: Map<string, { name: string; environment: string }>,
): FirewallRolloutTargetView {
  const s = t.serverId ? servers.get(t.serverId) : undefined;
  return {
    id: t.id,
    rolloutId: t.rolloutId,
    backendId: t.backendId,
    backendKind: t.backend.kind as FirewallBackendKind,
    serverId: t.serverId,
    serverName: s?.name ?? null,
    environment: (s?.environment as Environment | undefined) ?? null,
    stage: t.stage as 'canary' | 'batch',
    position: t.position,
    status: t.status as FirewallTargetStatus,
    applyId: t.applyId,
    previousSha256: t.previousSha256,
    appliedSha256: t.appliedSha256,
    deadline: t.deadline?.toISOString() ?? null,
    verification: (t.verification as FirewallVerification | null) ?? null,
    errorCode: t.errorCode,
    error: t.error,
    updatedAt: t.updatedAt.toISOString(),
  };
}

export const json = (v: unknown) => v as Prisma.InputJsonValue;

// ---------------------------------------------------------------- DigitalOcean

const DO_ANY = ['0.0.0.0/0', '::/0'];

/** Resolved (allow-only) rules → DO inbound/outbound rules. `any` protocol fans out to tcp/udp/icmp. */
export function renderDoRules(rules: ResolvedFirewallRule[]): {
  inbound_rules: DoFirewallRule[];
  outbound_rules: DoFirewallRule[];
} {
  const inbound: DoFirewallRule[] = [];
  const outbound: DoFirewallRule[] = [];
  for (const r of rules) {
    if (r.action !== 'allow') continue; // refused by the preflight (CAPABILITY_UNSUPPORTED)
    const list = r.direction === 'in' ? r.sources : r.destinations;
    const addresses =
      !list || list.some((a) => a.kind === 'any')
        ? DO_ANY
        : list.map((a) => (a.kind === 'cidr' ? a.value : '0.0.0.0/0'));
    const protos = r.protocol === 'any' ? (['tcp', 'udp', 'icmp'] as const) : [r.protocol];
    for (const protocol of protos) {
      const portsList = protocol === 'icmp' ? [undefined] : r.ports ? r.ports.split(',') : ['all'];
      for (const ports of portsList) {
        const base: DoFirewallRule = { protocol, ...(ports ? { ports } : {}) };
        if (r.direction === 'in') inbound.push({ ...base, sources: { addresses } });
        else outbound.push({ ...base, destinations: { addresses } });
      }
    }
  }
  return { inbound_rules: inbound, outbound_rules: outbound };
}

export interface CloudState {
  status: string | null;
  dropletIds: string[];
  tags: string[];
  inboundRules: DoFirewallRule[];
  outboundRules: DoFirewallRule[];
}

export function cloudStateOf(f: DoFirewall): CloudState {
  return {
    status: typeof f.status === 'string' ? f.status.slice(0, 32) : null,
    dropletIds: (f.droplet_ids ?? [])
      .map((d) => String(d))
      .filter((d) => /^\d{1,20}$/.test(d))
      .slice(0, 1000),
    tags: (f.tags ?? []).filter((t) => typeof t === 'string').slice(0, 100),
    inboundRules: Array.isArray(f.inbound_rules) ? f.inbound_rules.slice(0, 500) : [],
    outboundRules: Array.isArray(f.outbound_rules) ? f.outbound_rules.slice(0, 500) : [],
  };
}

/** Upsert do_cloud backends for every firewall an integration lists (provider sync). */
export async function upsertCloudFirewalls(
  tx: Prisma.TransactionClient,
  integrationId: string,
  firewalls: DoFirewall[],
  now: Date,
): Promise<number> {
  let n = 0;
  for (const f of firewalls) {
    if (typeof f.id !== 'string' || !/^[A-Za-z0-9-]{1,64}$/.test(f.id)) continue;
    const state = cloudStateOf(f);
    const name = typeof f.name === 'string' && f.name ? f.name.slice(0, 255) : f.id;
    await tx.firewallBackend.upsert({
      where: {
        providerIntegrationId_externalId: {
          providerIntegrationId: integrationId,
          externalId: f.id,
        },
      },
      create: {
        id: uuidv7(),
        kind: 'do_cloud',
        providerIntegrationId: integrationId,
        externalId: f.id,
        name,
        capabilities: json(capabilitiesOf('do_cloud')),
        status: 'ok',
        detectedAt: now,
        cloudState: json(state),
      },
      update: { name, status: 'ok', detectedAt: now, cloudState: json(state) },
    });
    n++;
  }
  return n;
}

// ---------------------------------------------------------------- probes

export type TcpProbe = (
  host: string,
  port: number,
  timeoutMs: number,
) => Promise<{ ok: boolean; error?: string }>;

/**
 * Center → host SSH reachability after an apply: TCP connect AND the server's `SSH-2.0-` banner
 * within the timeout (a port publish / proxy can accept a connect while the host drops the traffic).
 */
export const defaultTcpProbe: TcpProbe = (host, port, timeoutMs) =>
  new Promise((resolve) => {
    const sock = net.connect({ host, port });
    let buf = '';
    let settled = false;
    const done = (ok: boolean, error?: string) => {
      if (settled) return;
      settled = true;
      sock.destroy();
      resolve(error ? { ok, error } : { ok });
    };
    sock.setTimeout(timeoutMs, () => done(false, buf ? 'NO_SSH_BANNER' : 'TIMEOUT'));
    sock.on('data', (d: Buffer) => {
      buf = (buf + d.toString('latin1')).slice(0, 512);
      if (buf.includes('SSH-2.0-') || buf.includes('SSH-1.99-')) done(true);
      else if (buf.length >= 255 && !buf.includes('\n')) done(false, 'NO_SSH_BANNER');
    });
    sock.once('end', () => done(false, 'NO_SSH_BANNER'));
    sock.once('error', (e: NodeJS.ErrnoException) => done(false, e.code ?? 'ERROR'));
  });

export function isTerminalTarget(s: string): boolean {
  return ['committed', 'rolled_back', 'failed', 'skipped', 'restored'].includes(s);
}
