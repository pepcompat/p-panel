/**
 * P11 firewall against real Postgres with a fake agent (lease → ack → result on the real JobsService,
 * heartbeats through the real AgentService) and a fake DigitalOcean API. Covers T1 (422
 * MANAGEMENT_LOCKOUT, nothing queued), T3 (approval, self-approval 403, canary before batch, partial
 * failure → retry → restore), T4 (drift blocks until reviewed; external rules never in apply params),
 * verification failures (post-probe, SSH TCP, outcome via heartbeat, OUTCOME_UNKNOWN) and the
 * DigitalOcean write gate + Center-side rollback.
 */
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { canonicalJson, heartbeatSchema } from '@ppanel/shared-contracts';
import { createHash } from 'node:crypto';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { AgentService } from '../../src/agent/agent.service';
import { uuidv7 } from '../../src/common/ids';
import { FirewallRolloutWorker } from '../../src/firewall/rollout-worker';
import { ProviderService } from '../../src/network/provider.service';
import { bearer, bootApp, login, resetDb, stepUpToken, type TestApp } from './helpers';

const CENTER_SRC = '172.30.0.1/32';
const CENTER_DST = '172.30.0.10/32';
const DO_TOKEN = 'TEST_FAKE_DO_TOKEN_P11';

let t: TestApp;
let owner: string;
let admin: string;
let viewer: string;
let ownerStep: string;
let adminStep: string;
let worker: FirewallRolloutWorker;
let agents: AgentService;
let fakeDo: FakeDo;

const sha = (v: unknown) => createHash('sha256').update(canonicalJson(v)).digest('hex');

// ---------------------------------------------------------------- fake agent

interface HostState {
  rules: unknown[];
  defaults: { inbound: string; outbound: string } | null;
  present: boolean;
  snapshots: Map<string, { rules: unknown[]; defaults: unknown; present: boolean }>;
  /** how the next apply behaves */
  applyMode: 'ok' | 'post_probe_fail' | 'handler_failed' | 'drift';
  /** stop answering confirm / rollback (simulated loss of connectivity) */
  silent: boolean;
  applyParams: Array<Record<string, any>>;
  pendingOutcomes: Array<{ applyId: string; status: string; reason?: string; at: string }>;
  /** what the host's firewall detection reports (default DETECTION) */
  detection?: typeof DETECTION;
}
const hosts = new Map<string, HostState>();

function hostSha(h: HostState): string {
  return h.present ? sha({ rules: h.rules, defaults: h.defaults }) : sha({ absent: true });
}

function host(serverId: string): HostState {
  let h = hosts.get(serverId);
  if (!h) {
    h = {
      rules: [],
      defaults: null,
      present: false,
      snapshots: new Map(),
      applyMode: 'ok',
      silent: false,
      applyParams: [],
      pendingOutcomes: [],
    };
    hosts.set(serverId, h);
  }
  return h;
}

const DETECTION = {
  nftables: { available: true, version: '1.0.9' },
  ufw: { available: false, active: false, version: null },
  iptablesMode: 'nft',
};

/** Lease + run every queued job of a server; returns the job types handled. */
async function runAgent(serverId: string): Promise<string[]> {
  const h = host(serverId);
  const done: string[] = [];
  for (let round = 0; round < 5; round++) {
    const grants = await t.jobs.lease(serverId);
    if (grants.length === 0) break;
    for (const g of grants) {
      const p = g.params as Record<string, any>;
      if (h.silent && g.type !== 'firewall.inspect') continue; // leased, never answered
      await t.jobs.ack(serverId, g.jobId, g.leaseToken);
      done.push(g.type);
      const ok = (output: unknown) =>
        t.jobs.result(serverId, g.jobId, { leaseToken: g.leaseToken, status: 'succeeded', output });
      const fail = (code: string) =>
        t.jobs.result(serverId, g.jobId, {
          leaseToken: g.leaseToken,
          status: 'failed',
          error: { code, message: code },
        });
      if (g.type === 'firewall.inspect') {
        await ok({
          backends: h.detection ?? DETECTION,
          ppanel: { present: h.present, rules: h.rules, defaults: h.defaults, sha256: hostSha(h) },
          external: {
            nftables: [
              {
                family: 'inet',
                table: 'external',
                chains: [{ name: 'input', hook: 'input', policy: 'accept', ruleCount: 2 }],
              },
            ],
            ufw: [{ number: 1, rule: '22/tcp ALLOW IN Anywhere', normalized: null }],
            iptablesSaveSha256: 'a'.repeat(64),
          },
          rawSha256: 'b'.repeat(64),
        });
      } else if (g.type === 'firewall.apply') {
        h.applyParams.push(p);
        if (h.applyMode === 'handler_failed') {
          await fail('FIREWALL_APPLY_FAILED');
          continue;
        }
        if (p.expectedPpanelSha256 && p.expectedPpanelSha256 !== hostSha(h)) {
          await fail('FIREWALL_DRIFT');
          continue;
        }
        const previousSha256 = hostSha(h);
        h.snapshots.set(p.applyId, { rules: h.rules, defaults: h.defaults, present: h.present });
        if (h.applyMode === 'post_probe_fail') {
          await ok({
            status: 'rolled_back',
            reason: 'POST_PROBE_FAILED',
            previousSha256,
            appliedSha256: null,
            probe: { ok: false, error: 'TLS_FAILED' },
          });
          continue;
        }
        h.rules = p.rules;
        h.defaults = p.defaults;
        h.present = true;
        await ok({
          status: 'pending_confirm',
          appliedSha256: hostSha(h),
          previousSha256,
          deadline: new Date(Date.now() + p.rollbackAfterSec * 1000).toISOString(),
          watchdogPid: 4242,
          probe: { ok: true, latencyMs: 3 },
        });
      } else if (g.type === 'firewall.confirm') {
        await ok({ status: 'committed' });
      } else if (g.type === 'firewall.rollback') {
        const snap = h.snapshots.get(p.applyId);
        if (snap) Object.assign(h, snap);
        await ok({ status: 'rolled_back' });
      }
    }
  }
  return done;
}

/** Watchdog fires on the host (no confirm arrived): restore the snapshot, remember the outcome. */
function watchdogRestore(serverId: string, applyId: string) {
  const h = host(serverId);
  const snap = h.snapshots.get(applyId);
  if (snap) Object.assign(h, snap);
  h.pendingOutcomes.push({
    applyId,
    status: 'rolled_back',
    reason: 'DEADLINE',
    at: new Date().toISOString(),
  });
}

let seq = 1;
async function heartbeat(serverId: string, withFirewall = true) {
  const h = host(serverId);
  const body = heartbeatSchema.parse({
    seq: seq++,
    sentAt: new Date().toISOString(),
    agentVersion: '0.1.0',
    metrics: {},
    addresses: [],
    capabilities: [],
    runningJobIds: [],
    ...(withFirewall
      ? {
          firewall: {
            backends: h.detection ?? DETECTION,
            pending: [],
            outcomes: h.pendingOutcomes,
          },
        }
      : {}),
  });
  await new Promise((r) => setTimeout(r, 5)); // strictly after the apply result
  await agents.heartbeat(
    {
      serverId,
      certId: uuidv7(),
      serial: 'x',
      notBefore: new Date(Date.now() - 1000),
      notAfter: new Date(Date.now() + 86_400_000),
      connectionPolicy: 'auto',
    },
    body,
  );
}

// ---------------------------------------------------------------- fake DigitalOcean

interface FakeDo {
  server: http.Server;
  base: string;
  calls: Array<{ method: string; path: string; body?: any }>;
  firewall: Record<string, any>;
}

async function startFakeDo(): Promise<FakeDo> {
  const f: FakeDo = {
    server: null as unknown as http.Server,
    base: '',
    calls: [],
    firewall: {
      id: 'fw-0001-lab',
      name: 'lab-fw',
      status: 'succeeded',
      droplet_ids: [424242],
      tags: ['lab'],
      inbound_rules: [{ protocol: 'tcp', ports: '22', sources: { addresses: ['0.0.0.0/0'] } }],
      outbound_rules: [
        { protocol: 'tcp', ports: 'all', destinations: { addresses: ['0.0.0.0/0', '::/0'] } },
      ],
    },
  };
  f.server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      f.calls.push({
        method: req.method ?? '',
        path: req.url ?? '',
        body: raw ? JSON.parse(raw) : undefined,
      });
      const send = (status: number, body: unknown) => {
        res.writeHead(status, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(body));
      };
      if (req.headers.authorization !== `Bearer ${DO_TOKEN}`) return send(401, {});
      const url = new URL(req.url ?? '/', 'http://x');
      if (url.pathname === '/v2/account') return send(200, { account: {} });
      if (url.pathname === '/v2/droplets') return send(200, { droplets: [], links: {} });
      if (url.pathname === '/v2/vpcs') return send(200, { vpcs: [], links: {} });
      if (url.pathname === '/v2/firewalls')
        return send(200, { firewalls: [f.firewall], links: {} });
      if (url.pathname === `/v2/firewalls/${f.firewall.id}`) {
        if (req.method === 'GET') return send(200, { firewall: f.firewall });
        if (req.method === 'PUT') {
          const b = JSON.parse(raw);
          f.firewall = { ...f.firewall, ...b, id: f.firewall.id };
          return send(200, { firewall: f.firewall });
        }
      }
      send(404, {});
    });
  });
  await new Promise<void>((r) => f.server.listen(0, '127.0.0.1', () => r()));
  f.base = `http://127.0.0.1:${(f.server.address() as AddressInfo).port}`;
  return f;
}

// ---------------------------------------------------------------- harness

async function api(
  method: 'get' | 'post' | 'delete',
  path: string,
  token: string,
  body?: unknown,
  headers: Record<string, string> = {},
) {
  let req = t.http[method](`/api/v1${path}`).set(bearer(token));
  for (const [k, v] of Object.entries(headers)) req = req.set(k, v);
  return body === undefined ? req : req.send(body as object);
}

async function createServer(environment: string, name: string): Promise<string> {
  const id = uuidv7();
  await t.prisma.server.create({
    data: {
      id,
      name,
      hostname: name,
      environment,
      status: 'online',
      lastHeartbeatAt: new Date(Date.now() - 60_000),
      agentVersion: '0.1.0',
      addresses: {
        create: [
          { id: uuidv7(), family: 'ipv4', scope: 'private', address: `10.99.0.${hosts.size + 10}` },
        ],
      },
      sshEndpoints: {
        create: [
          {
            id: uuidv7(),
            path: 'private',
            host: `10.99.0.${hosts.size + 10}`,
            port: 22,
            allowedUsers: ['ops'],
          },
        ],
      },
    },
  });
  host(id);
  await heartbeat(id); // detection → backend row + initial inspect
  await runAgent(id);
  return id;
}

const ALLOW_SSH = {
  id: 'ssh-center',
  direction: 'in',
  action: 'allow',
  protocol: 'tcp',
  ports: '22',
  sources: [{ kind: 'center' }],
};
const ALLOW_WEB = {
  id: 'web',
  direction: 'in',
  action: 'allow',
  protocol: 'tcp',
  ports: '80,443',
  sources: [{ kind: 'any' }],
};

async function policyWithVersion(
  name: string,
  rules: unknown[],
  defaults = { inbound: 'drop', outbound: 'accept' },
  targetKind: 'host' | 'cloud' = 'host',
) {
  const p = await api('post', '/firewall/policies', owner, { name, targetKind });
  expect(p.status).toBe(201);
  const v = await api('post', `/firewall/policies/${p.body.data.id}/versions`, owner, {
    rules,
    defaults,
    note: 'initial',
  });
  expect(v.status).toBe(201);
  return { policyId: p.body.data.id as string, versionId: v.body.data.id as string };
}

async function assign(policyId: string, scopeType: string, scopeId: string) {
  const r = await api('post', `/firewall/policies/${policyId}/assignments`, owner, {
    scopeType,
    scopeId,
  });
  expect(r.status).toBe(201);
  return r.body.data.id as string;
}

async function rollout(policyId: string, versionId: string, extra: Record<string, unknown> = {}) {
  return api('post', '/firewall/rollouts', owner, {
    policyId,
    versionId,
    rollbackAfterSec: 60,
    ...extra,
  });
}

async function getRollout(id: string) {
  const r = await api('get', `/firewall/rollouts/${id}`, owner);
  expect(r.status).toBe(200);
  return r.body.data;
}

/** Drive the fake agent + Center worker until nothing moves. */
async function settle(serverIds: string[], rounds = 6) {
  for (let i = 0; i < rounds; i++) {
    let moved = 0;
    for (const s of serverIds) {
      moved += (await runAgent(s)).length;
      await heartbeat(s);
    }
    await worker.tick();
    if (!moved && i > 1) break;
  }
}

const firewallJobs = (serverId: string, type: string) =>
  t.prisma.job.count({ where: { serverId, type } });

beforeAll(async () => {
  fakeDo = await startFakeDo();
  t = await bootApp({
    PPANEL_CENTER_SOURCE_CIDRS: CENTER_SRC,
    PPANEL_CENTER_DEST_CIDRS: CENTER_DST,
    PPANEL_DO_API_BASE: fakeDo.base,
  });
  worker = t.app.get(FirewallRolloutWorker);
  agents = t.app.get(AgentService);
});
afterAll(async () => {
  await t.close();
  await new Promise<void>((r) => fakeDo.server.close(() => r()));
});

beforeEach(async () => {
  await resetDb(t.prisma);
  t.limiter.reset();
  hosts.clear();
  worker.tcpProbe = async () => ({ ok: true });
  worker.clock = () => new Date();
  owner = await login(t, 'superadmin');
  admin = await login(t, 'admin');
  viewer = await login(t, 'user1');
  ownerStep = await stepUpToken(t, owner);
  adminStep = await stepUpToken(t, admin);
});

// ---------------------------------------------------------------- tests

describe('policies, versions, assignments', () => {
  it('versions are immutable and numbered; raw rule text is rejected; diff by rule id', async () => {
    const { policyId } = await policyWithVersion('base', [ALLOW_SSH]);
    const bad = await api('post', `/firewall/policies/${policyId}/versions`, owner, {
      rules: [{ ...ALLOW_SSH, comment: 'x; tcp dport 22 drop' }],
    });
    expect(bad.status).toBe(422);
    const raw = await api('post', `/firewall/policies/${policyId}/versions`, owner, {
      rules: [{ ...ALLOW_SSH, nft: 'add rule inet filter input accept' }],
    });
    expect(raw.status).toBe(422);
    const v2 = await api('post', `/firewall/policies/${policyId}/versions`, owner, {
      rules: [{ ...ALLOW_SSH, ports: '2222' }, ALLOW_WEB],
      defaults: { inbound: 'drop', outbound: 'accept' },
    });
    expect(v2.body.data.version).toBe(2);
    const d = await api('get', `/firewall/policies/${policyId}/diff?from=1&to=2`, viewer);
    expect(d.status).toBe(200);
    expect(d.body.data.rules.added.map((r: any) => r.id)).toEqual(['web']);
    expect(d.body.data.rules.changed[0].fields).toEqual(['ports']);
    const g = await api('get', `/firewall/policies/${policyId}`, viewer);
    expect(g.body.data.versions.map((v: any) => v.version)).toEqual([2, 1]);
    expect(g.body.data.createdByLabel).toBe('Super Admin');
    const v1 = await api('get', `/firewall/policies/${policyId}/versions/1`, viewer);
    expect(v1.body.data.rules[0].ports).toBe('22');
    // viewer cannot write; admin (ops_admin global) can
    expect((await api('post', '/firewall/policies', viewer, { name: 'x' })).status).toBe(403);
    const arch = await api('post', `/firewall/policies/${policyId}/archive`, admin);
    expect(arch.status).toBe(200);
    expect(arch.body.data.archivedAt).not.toBeNull();
    const after = await api('post', `/firewall/policies/${policyId}/versions`, owner, {
      rules: [],
    });
    expect(after.status).toBe(409);
    const audits = await t.prisma.auditEvent.findMany({
      where: { action: { startsWith: 'firewall.policy.' }, result: 'success' },
    });
    expect(audits.map((a) => a.action).sort()).toEqual([
      'firewall.policy.archive',
      'firewall.policy.create',
      'firewall.policy.version',
      'firewall.policy.version',
    ]);
  });

  it('server view: backend from facts, observation with external rules, desired effective rules', async () => {
    const s = await createServer('development', 'fw-dev-1');
    const { policyId } = await policyWithVersion('dev-base', [ALLOW_SSH]);
    await assign(policyId, 'environment', 'development');
    const v = await api('get', `/firewall/servers/${s}`, viewer);
    expect(v.status).toBe(200);
    const d = v.body.data;
    expect(d.backend.kind).toBe('nftables');
    expect(d.backend.capabilities.defaults).toBe(true);
    expect(d.observation.external.nftables[0].table).toBe('external');
    expect(d.desired.rules.slice(0, 4).every((r: any) => r.origin === 'baseline')).toBe(true);
    expect(d.desired.resolvedRules[0].sources).toEqual([{ kind: 'cidr', value: CENTER_SRC }]);
    expect(d.drift.drift).toBe(false);
    const insp = await api('post', `/firewall/servers/${s}/inspect`, admin);
    expect(insp.status).toBe(202);
    expect(insp.body.data.jobId).toBeTruthy();
    expect((await api('post', `/firewall/servers/${s}/inspect`, viewer)).status).toBe(403);
    expect((await api('get', `/firewall/servers/${uuidv7()}`, viewer)).status).toBe(404);
    const list = await api(
      'get',
      '/firewall/servers?environment=development&backend_kind=nftables',
      viewer,
    );
    expect(list.status).toBe(200);
    expect(list.body.paginate.total).toBe(1);
    expect(list.body.data[0]).toEqual(
      expect.objectContaining({
        serverId: s,
        serverName: 'fw-dev-1',
        backend: expect.objectContaining({ kind: 'nftables', status: 'ok' }),
        ruleCounts: { baseline: 4, policy: 0, external: 2 },
        drift: false,
        lastApply: null,
      }),
    );
    expect((await api('get', '/firewall/servers?drift=true', viewer)).body.data).toEqual([]);
    expect((await api('get', '/firewall/servers?drift=maybe', viewer)).status).toBe(422);
  });
});

describe('T1 management lockout', () => {
  it('default-deny without SSH from the Center → 422 MANAGEMENT_LOCKOUT, nothing queued, audit only', async () => {
    const s = await createServer('development', 'fw-t1');
    const before = await host(s).rules.length;
    const { policyId, versionId } = await policyWithVersion('lockout', [ALLOW_WEB]);
    await assign(policyId, 'server', s);
    const val = await api('post', '/firewall/validate', viewer, { policyId, versionId });
    expect(val.status).toBe(200);
    expect(val.body.data.blocking).toBe(true);
    const r = await rollout(policyId, versionId);
    expect(r.status).toBe(422);
    expect(r.body.error.code).toBe('MANAGEMENT_LOCKOUT');
    expect(r.body.error.details.targets[0].findings.map((f: any) => f.code)).toContain(
      'LOCKOUT_SSH',
    );
    expect(await firewallJobs(s, 'firewall.apply')).toBe(0);
    expect(await t.prisma.firewallRollout.count()).toBe(0);
    expect(await t.prisma.auditEvent.count({ where: { action: 'firewall.plan.blocked' } })).toBe(1);
    expect(host(s).rules.length).toBe(before);

    const egress = await policyWithVersion('egress-cut', [
      ALLOW_SSH,
      {
        id: 'no-center',
        direction: 'out',
        action: 'deny',
        protocol: 'tcp',
        ports: '4443',
        destinations: [{ kind: 'cidr', value: '172.30.0.0/24' }],
      },
    ]);
    await assign(egress.policyId, 'server', s);
    const r2 = await rollout(egress.policyId, egress.versionId);
    expect(r2.status).toBe(422);
    expect(r2.body.error.code).toBe('MANAGEMENT_LOCKOUT');
    const codes = r2.body.error.details.targets[0].findings.map((f: any) => f.code);
    expect(codes).toContain('LOCKOUT_CENTER_PATH');
    expect(await firewallJobs(s, 'firewall.apply')).toBe(0);
  });

  it('server without a usable backend → 422 BACKEND_UNAVAILABLE', async () => {
    const id = uuidv7();
    await t.prisma.server.create({
      data: { id, name: 'no-fw', hostname: 'h', environment: 'development', status: 'online' },
    });
    const { policyId, versionId } = await policyWithVersion('nobackend', [ALLOW_SSH]);
    await assign(policyId, 'server', id);
    const r = await rollout(policyId, versionId);
    expect(r.status).toBe(422);
    expect(r.body.error.code).toBe('BACKEND_UNAVAILABLE');
  });
});

describe('apply → verify → confirm', () => {
  it('dev rollout: literal params, heartbeat + SSH TCP verification, committed, completed, inspected', async () => {
    const s = await createServer('development', 'fw-dev-apply');
    const { policyId, versionId } = await policyWithVersion('dev-apply', [ALLOW_SSH, ALLOW_WEB]);
    await assign(policyId, 'server', s);
    const r = await rollout(policyId, versionId);
    expect(r.status).toBe(201);
    expect(r.body.data.status).toBe('ready');
    expect(r.body.data.approvalRequired).toBe(false);
    const st = await api('post', `/firewall/rollouts/${r.body.data.id}/start`, owner, {});
    expect(st.status).toBe(200);
    expect(st.body.data.status).toBe('running');
    const probes: string[] = [];
    worker.tcpProbe = async (h, p) => {
      probes.push(`${h}:${p}`);
      return { ok: true };
    };
    await settle([s]);
    const ro = await getRollout(r.body.data.id);
    expect(ro.status).toBe('completed');
    expect(ro.targets[0].status).toBe('committed');
    expect(ro.targets[0].verification.heartbeatAfterApply).toBe(true);
    expect(ro.targets[0].verification.sshTcp[0].ok).toBe(true);
    expect(probes.length).toBeGreaterThan(0);
    const params = host(s).applyParams[0]!;
    expect(params.backend).toBe('nftables');
    expect(params.center.probeUrl).toBe('https://localhost:4443/agent/v1/ping');
    // literal CIDRs only, no symbolic addresses, no external rules
    expect(JSON.stringify(params.rules)).not.toMatch(/"center"|"server"|"group"|external|ufw/);
    expect(params.rules.map((x: any) => x.id)).toEqual(['ssh-center', 'web']);
    const backend = await t.prisma.firewallBackend.findUniqueOrThrow({ where: { serverId: s } });
    expect(backend.lastAppliedSha256).toBe(ro.targets[0].appliedSha256);
    expect(await firewallJobs(s, 'firewall.inspect')).toBeGreaterThanOrEqual(2);
    const audit = await t.prisma.auditEvent.findMany({
      where: {
        action: {
          in: ['firewall.rollout.create', 'firewall.rollout.start', 'firewall.apply.committed'],
        },
      },
    });
    expect(audit.map((a) => a.action).sort()).toEqual([
      'firewall.apply.committed',
      'firewall.rollout.create',
      'firewall.rollout.start',
    ]);
  });

  it('post-apply probe failure → rolled_back; SSH TCP failure → rollback job → rolled_back', async () => {
    const s = await createServer('development', 'fw-dev-probe');
    const { policyId, versionId } = await policyWithVersion('probe', [ALLOW_SSH]);
    await assign(policyId, 'server', s);
    host(s).applyMode = 'post_probe_fail';
    const r = await rollout(policyId, versionId);
    await api('post', `/firewall/rollouts/${r.body.data.id}/start`, owner, {});
    await settle([s]);
    let ro = await getRollout(r.body.data.id);
    expect(ro.targets[0].status).toBe('rolled_back');
    expect(ro.targets[0].errorCode).toBe('POST_PROBE_FAILED');
    expect(ro.status).toBe('failed');

    host(s).applyMode = 'ok';
    worker.tcpProbe = async () => ({ ok: false, error: 'ECONNREFUSED' });
    const re = await api('post', `/firewall/rollouts/${r.body.data.id}/retry`, owner, {});
    expect(re.status).toBe(200);
    await settle([s]);
    ro = await getRollout(r.body.data.id);
    expect(ro.targets[0].status).toBe('rolled_back');
    expect(ro.targets[0].errorCode).toBe('SSH_UNREACHABLE');
    expect(await firewallJobs(s, 'firewall.rollback')).toBe(1);
    expect(host(s).present).toBe(false); // restored to the snapshot
  });

  it('agent unreachable after apply: outcome via heartbeat; no outcome → OUTCOME_UNKNOWN', async () => {
    const s = await createServer('development', 'fw-dev-cut');
    const { policyId, versionId } = await policyWithVersion('cut', [ALLOW_SSH]);
    await assign(policyId, 'server', s);
    const r = await rollout(policyId, versionId);
    await api('post', `/firewall/rollouts/${r.body.data.id}/start`, owner, {});
    await runAgent(s); // apply → pending_confirm
    host(s).silent = true; // connectivity lost: confirm never answered
    await heartbeat(s);
    await worker.tick();
    let ro = await getRollout(r.body.data.id);
    expect(ro.targets[0].status).toBe('verifying');
    await runAgent(s); // confirm leased but not answered
    const applyId = ro.targets[0].applyId as string;
    watchdogRestore(s, applyId);
    await heartbeat(s); // reconnect: watchdog outcome
    ro = await getRollout(r.body.data.id);
    expect(ro.targets[0].status).toBe('rolled_back');
    expect(ro.targets[0].errorCode).toBe('DEADLINE');

    // second variant: nothing ever reported → OUTCOME_UNKNOWN 5 min after the deadline
    // (the unanswered confirm lease lapses like the job sweeper would expire it)
    await t.prisma.job.updateMany({
      where: { serverId: s, status: 'leased' },
      data: { status: 'expired' },
    });
    host(s).silent = false;
    host(s).pendingOutcomes = [];
    await api('post', `/firewall/rollouts/${r.body.data.id}/retry`, owner, {});
    await runAgent(s);
    host(s).silent = true;
    await heartbeat(s);
    await worker.tick();
    await runAgent(s);
    worker.clock = () => new Date(Date.now() + 61_000 + 301_000);
    await worker.tick();
    ro = await getRollout(r.body.data.id);
    expect(ro.targets[0].status).toBe('failed');
    expect(ro.targets[0].errorCode).toBe('OUTCOME_UNKNOWN');
    expect(ro.status).toBe('failed');
  });
});

describe('durable worker', () => {
  it('a result committed without its hook (Center crash) is picked up by the next tick', async () => {
    const s = await createServer('development', 'fw-durable');
    const { policyId, versionId } = await policyWithVersion('durable', [ALLOW_SSH]);
    await assign(policyId, 'server', s);
    const r = await rollout(policyId, versionId);
    await api('post', `/firewall/rollouts/${r.body.data.id}/start`, owner, {});
    const [g] = await t.jobs.lease(s);
    expect(g!.type).toBe('firewall.apply');
    await t.jobs.ack(s, g!.jobId, g!.leaseToken);
    // the result row is written but the completion hook never ran
    await t.prisma.job.update({
      where: { id: g!.jobId },
      data: {
        status: 'succeeded',
        finishedAt: new Date(),
        result: {
          status: 'pending_confirm',
          appliedSha256: 'c'.repeat(64),
          previousSha256: 'd'.repeat(64),
          deadline: new Date(Date.now() + 60_000).toISOString(),
          watchdogPid: 1,
          probe: { ok: true },
        },
      },
    });
    let ro = await getRollout(r.body.data.id);
    expect(ro.targets[0].status).toBe('applying');
    await worker.tick();
    ro = await getRollout(r.body.data.id);
    expect(ro.targets[0].status).toBe('verifying');
    expect(ro.targets[0].appliedSha256).toBe('c'.repeat(64));
    await heartbeat(s);
    await runAgent(s);
    ro = await getRollout(r.body.data.id);
    expect(ro.targets[0].status).toBe('committed');
    expect(ro.status).toBe('completed');
  });
});

describe('T3 production approval, canary, partial failure', () => {
  it('approval rules, canary first, partial failure → retry → completed → restore', async () => {
    const a = await createServer('production', 'fw-prod-a');
    const b = await createServer('production', 'fw-prod-b');
    const { policyId, versionId } = await policyWithVersion('prod-shared', [ALLOW_SSH, ALLOW_WEB]);
    await assign(policyId, 'environment', 'production');
    const r = await rollout(policyId, versionId, { canaryServerIds: [b] });
    expect(r.status).toBe(201);
    const id = r.body.data.id as string;
    expect(r.body.data.status).toBe('awaiting_approval');
    expect(r.body.data.targets.map((x: any) => [x.serverId, x.stage])).toEqual([
      [b, 'canary'],
      [a, 'batch'],
    ]);
    // start before approval refused
    const early = await api(
      'post',
      `/firewall/rollouts/${id}/start`,
      owner,
      {},
      { 'X-Step-Up': ownerStep },
    );
    expect(early.status).toBe(409);
    // self-approval refused (creator = owner)
    const self = await api(
      'post',
      `/firewall/rollouts/${id}/approve`,
      owner,
      {},
      { 'X-Step-Up': ownerStep },
    );
    expect(self.status).toBe(403);
    expect(self.body.error.code).toBe('SELF_APPROVAL_FORBIDDEN');
    // second person without step-up → 403 STEP_UP_REQUIRED
    const noStep = await api('post', `/firewall/rollouts/${id}/approve`, admin, {});
    expect(noStep.status).toBe(403);
    expect(noStep.body.error.code).toBe('STEP_UP_REQUIRED');
    const wrongHash = await api(
      'post',
      `/firewall/rollouts/${id}/approve`,
      admin,
      { planHash: 'f'.repeat(64) },
      { 'X-Step-Up': adminStep },
    );
    expect(wrongHash.status).toBe(409);
    const ok = await api(
      'post',
      `/firewall/rollouts/${id}/approve`,
      admin,
      { planHash: r.body.data.planHash },
      { 'X-Step-Up': adminStep },
    );
    expect(ok.status).toBe(200);
    expect(ok.body.data.status).toBe('ready');
    expect(ok.body.data.approvedByLabel).toBe('Ops Admin');
    // production start needs step-up
    expect((await api('post', `/firewall/rollouts/${id}/start`, owner, {})).status).toBe(403);
    const st = await api(
      'post',
      `/firewall/rollouts/${id}/start`,
      owner,
      {},
      { 'X-Step-Up': ownerStep },
    );
    expect(st.status).toBe(200);
    // canary first: only b has an apply job
    expect(await firewallJobs(b, 'firewall.apply')).toBe(1);
    expect(await firewallJobs(a, 'firewall.apply')).toBe(0);
    await runAgent(b);
    await heartbeat(b);
    await worker.tick(); // verify → confirm job
    expect(await firewallJobs(a, 'firewall.apply')).toBe(0);
    await runAgent(b); // confirm → committed → batch starts
    let ro = await getRollout(id);
    expect(ro.targets.find((x: any) => x.serverId === b).status).toBe('committed');
    expect(await firewallJobs(a, 'firewall.apply')).toBe(1);
    // failing second target (agent stopped / apply failed)
    host(a).applyMode = 'handler_failed';
    await settle([a, b]);
    ro = await getRollout(id);
    expect(ro.status).toBe('partially_applied');
    expect(ro.counts.committed).toBe(1);
    expect(ro.targets.find((x: any) => x.serverId === a).status).toBe('failed');
    expect(ro.allowedActions).toEqual(expect.arrayContaining(['retry', 'restore', 'cancel']));
    // retry succeeds
    host(a).applyMode = 'ok';
    const re = await api(
      'post',
      `/firewall/rollouts/${id}/retry`,
      owner,
      {},
      { 'X-Step-Up': ownerStep },
    );
    expect(re.status).toBe(200);
    await settle([a, b]);
    ro = await getRollout(id);
    expect(ro.status).toBe('completed');
    expect(ro.targets.every((x: any) => x.status === 'committed')).toBe(true);
    // restore: previous rules re-applied with the same timed safety
    const rs = await api(
      'post',
      `/firewall/rollouts/${id}/restore`,
      owner,
      {},
      { 'X-Step-Up': ownerStep },
    );
    expect(rs.status).toBe(200);
    await settle([a, b], 10);
    ro = await getRollout(id);
    expect(ro.status).toBe('restored');
    expect(ro.targets.every((x: any) => x.status === 'restored')).toBe(true);
    const restoreParams = host(a).applyParams.at(-1)!;
    expect(restoreParams.rules).toEqual([]);
    expect(restoreParams.defaults).toEqual({ inbound: 'accept', outbound: 'accept' });
  });

  it('PLAN_STALE when inputs change before approval; rollout list filters', async () => {
    const a = await createServer('production', 'fw-prod-stale');
    const { policyId, versionId } = await policyWithVersion('stale', [ALLOW_SSH]);
    await assign(policyId, 'server', a);
    const r = await rollout(policyId, versionId);
    expect(r.status).toBe(201);
    const other = await policyWithVersion('other', [
      {
        id: 'extra',
        direction: 'in',
        action: 'allow',
        protocol: 'tcp',
        ports: '8080',
        sources: [{ kind: 'center' }],
      },
    ]);
    await assign(other.policyId, 'environment', 'production');
    const ap = await api(
      'post',
      `/firewall/rollouts/${r.body.data.id}/approve`,
      admin,
      {},
      { 'X-Step-Up': adminStep },
    );
    expect(ap.status).toBe(409);
    expect(ap.body.error.code).toBe('PLAN_STALE');
    const list = await api(
      'get',
      `/firewall/rollouts?status=awaiting_approval&policy_id=${policyId}`,
      viewer,
    );
    expect(list.status).toBe(200);
    expect(list.body.data).toHaveLength(1);
    expect(list.body.paginate.total).toBe(1);
    const cancel = await api(
      'post',
      `/firewall/rollouts/${r.body.data.id}/cancel`,
      owner,
      {},
      { 'X-Step-Up': ownerStep },
    );
    expect(cancel.body.data.status).toBe('cancelled');
    expect(cancel.body.data.targets[0].status).toBe('skipped');
  });

  it('high findings must be acknowledged at start', async () => {
    const s = await createServer('development', 'fw-ack');
    const { policyId, versionId } = await policyWithVersion('ack', [
      ALLOW_SSH,
      {
        id: 'pg',
        direction: 'in',
        action: 'allow',
        protocol: 'tcp',
        ports: '5432',
        sources: [{ kind: 'any' }],
      },
    ]);
    await assign(policyId, 'server', s);
    const r = await rollout(policyId, versionId);
    expect(r.body.data.requiredAcknowledgements).toEqual(['DB_PORT_PUBLIC']);
    const st = await api('post', `/firewall/rollouts/${r.body.data.id}/start`, owner, {});
    expect(st.status).toBe(422);
    expect(st.body.error.code).toBe('RISK_NOT_ACKNOWLEDGED');
    const ok = await api('post', `/firewall/rollouts/${r.body.data.id}/start`, owner, {
      acknowledgedRisks: ['DB_PORT_PUBLIC'],
    });
    expect(ok.status).toBe(200);
  });
});

describe('T4 drift', () => {
  it('pPanel table edited → drift → 422 DRIFT_UNREVIEWED until reviewed with step-up', async () => {
    const s = await createServer('development', 'fw-drift');
    const { policyId, versionId } = await policyWithVersion('drift', [ALLOW_SSH]);
    await assign(policyId, 'server', s);
    const r = await rollout(policyId, versionId);
    await api('post', `/firewall/rollouts/${r.body.data.id}/start`, owner, {});
    await settle([s]);
    expect((await getRollout(r.body.data.id)).status).toBe('completed');
    // someone edits inside `inet ppanel`
    host(s).rules = [
      ...host(s).rules,
      { id: 'manual', direction: 'in', action: 'allow', protocol: 'tcp', ports: '9999' },
    ];
    await api('post', `/firewall/servers/${s}/inspect`, owner);
    await runAgent(s);
    const v = await api('get', `/firewall/servers/${s}`, viewer);
    expect(v.body.data.drift).toEqual(expect.objectContaining({ drift: true, reviewed: false }));
    expect(v.body.data.observation.externalChanges).toBeDefined();
    expect(await t.prisma.auditEvent.count({ where: { action: 'firewall.drift.detected' } })).toBe(
      1,
    );
    const v2 = await api('post', `/firewall/policies/${policyId}/versions`, owner, {
      rules: [ALLOW_SSH, ALLOW_WEB],
      defaults: { inbound: 'drop', outbound: 'accept' },
    });
    const blocked = await rollout(policyId, v2.body.data.id);
    expect(blocked.status).toBe(422);
    expect(blocked.body.error.code).toBe('DRIFT_UNREVIEWED');
    const noStep = await api('post', `/firewall/servers/${s}/drift/review`, owner, {
      note: 'checked by hand',
    });
    expect(noStep.status).toBe(403);
    const rev = await api(
      'post',
      `/firewall/servers/${s}/drift/review`,
      owner,
      { note: 'checked by hand' },
      { 'X-Step-Up': ownerStep },
    );
    expect(rev.status).toBe(200);
    expect(rev.body.data.drift.reviewed).toBe(true);
    const r2 = await rollout(policyId, v2.body.data.id);
    expect(r2.status).toBe(201);
    await api('post', `/firewall/rollouts/${r2.body.data.id}/start`, owner, {});
    const driftedSha = hostSha(host(s));
    await settle([s]);
    expect((await getRollout(r2.body.data.id)).status).toBe('completed');
    const p = host(s).applyParams.at(-1)!;
    expect(p.expectedPpanelSha256).toBe(driftedSha);
    // the apply replaced only pPanel's objects: manual rule gone, external rules never sent
    expect(JSON.stringify(p.rules)).not.toMatch(/manual|external|ufw/);
    const after = await api('get', `/firewall/servers/${s}`, viewer);
    expect(after.body.data.drift.drift).toBe(false);
  });

  it('backend changed since planning: start → PLAN_STALE; retry → BACKEND_CHANGED, nothing sent', async () => {
    const flip = async (serverId: string) => {
      const b = await t.prisma.firewallBackend.findUniqueOrThrow({ where: { serverId } });
      await t.prisma.firewallBackend.update({
        where: { id: b.id },
        data: { kind: b.kind === 'ufw' ? 'nftables' : 'ufw' },
      });
    };
    // before start: the plan hash covers the backend
    const s1 = await createServer('development', 'fw-backend-changed-1');
    const p1 = await policyWithVersion('backend-changed-1', [ALLOW_SSH]);
    await assign(p1.policyId, 'server', s1);
    const r1 = await rollout(p1.policyId, p1.versionId);
    await flip(s1);
    const st = await api('post', `/firewall/rollouts/${r1.body.data.id}/start`, owner, {});
    expect(st.status).toBe(409);
    expect(st.body.error.code).toBe('PLAN_STALE');
    // after a failure, a retry must not redirect the rules to the server's new backend (e.g. UFW disabled)
    const s2 = await createServer('development', 'fw-backend-changed-2');
    const p2 = await policyWithVersion('backend-changed-2', [ALLOW_SSH]);
    await assign(p2.policyId, 'server', s2);
    const r2 = await rollout(p2.policyId, p2.versionId);
    await api('post', `/firewall/rollouts/${r2.body.data.id}/start`, owner, {});
    host(s2).present = true; // first attempt fails on the agent's drift guard
    host(s2).rules = [{ id: 'x' }];
    await settle([s2]);
    expect((await getRollout(r2.body.data.id)).targets[0].errorCode).toBe('FIREWALL_DRIFT');
    const sent = host(s2).applyParams.length;
    // UFW became active on the host: detection now selects ufw instead of the planned nftables
    host(s2).detection = {
      ...DETECTION,
      ufw: { available: true, active: true, version: '0.36.2' } as any,
    };
    await heartbeat(s2);
    expect(
      (await t.prisma.firewallBackend.findUniqueOrThrow({ where: { serverId: s2 } })).kind,
    ).toBe('ufw');
    const rt = await api('post', `/firewall/rollouts/${r2.body.data.id}/retry`, owner, {});
    expect(rt.status).toBe(200);
    await settle([s2]);
    const ro = await getRollout(r2.body.data.id);
    expect(ro.targets[0].status).toBe('failed');
    expect(ro.targets[0].errorCode).toBe('BACKEND_CHANGED');
    expect(host(s2).applyParams).toHaveLength(sent);
  });

  it('agent drift guard: FIREWALL_DRIFT fails the target without changes', async () => {
    const s = await createServer('development', 'fw-guard');
    const { policyId, versionId } = await policyWithVersion('guard', [ALLOW_SSH]);
    await assign(policyId, 'server', s);
    const r = await rollout(policyId, versionId);
    await api('post', `/firewall/rollouts/${r.body.data.id}/start`, owner, {});
    host(s).present = true; // changed after the last observation
    host(s).rules = [{ id: 'x' }];
    await settle([s]);
    const ro = await getRollout(r.body.data.id);
    expect(ro.targets[0].status).toBe('failed');
    expect(ro.targets[0].errorCode).toBe('FIREWALL_DRIFT');
  });
});

describe('DigitalOcean Cloud Firewall', () => {
  it('listed via sync; write refused until enabled (step-up); PUT apply + Center-side rollback', async () => {
    const created = await api(
      'post',
      '/provider-integrations',
      owner,
      { provider: 'digitalocean', name: 'lab-do', token: DO_TOKEN, apiBase: fakeDo.base },
      { 'X-Step-Up': ownerStep },
    );
    expect(created.status).toBe(201);
    const integrationId = created.body.data.id as string;
    expect(created.body.data.firewallWrite).toBe(false);
    await api('post', `/provider-integrations/${integrationId}/sync`, owner, {});
    await t.app.get(ProviderService).waitForSync(integrationId);
    const s = await createServer('development', 'fw-droplet');
    await t.prisma.serverNetworkInventory.create({
      data: {
        id: uuidv7(),
        serverId: s,
        source: 'provider',
        dropletId: '424242',
        observedAt: new Date(),
      },
    });
    const cloud = await api('get', '/firewall/cloud', viewer);
    expect(cloud.status).toBe(200);
    const fw = cloud.body.data[0];
    expect(fw.firewallId).toBe('fw-0001-lab');
    expect(fw.servers).toEqual([{ serverId: s, serverName: 'fw-droplet', dropletId: '424242' }]);
    expect(fw.firewallWrite).toBe(false);

    const { policyId, versionId } = await policyWithVersion(
      'cloud',
      [
        ALLOW_SSH,
        {
          id: 'egress',
          direction: 'out',
          action: 'allow',
          protocol: 'any',
          destinations: [{ kind: 'any' }],
        },
      ],
      { inbound: 'drop', outbound: 'drop' },
      'cloud',
    );
    await assign(policyId, 'cloud_firewall', fw.backendId);
    const refused = await rollout(policyId, versionId);
    expect(refused.status).toBe(409);
    expect(refused.body.error.code).toBe('CLOUD_WRITE_DISABLED');
    expect(
      (
        await api('post', `/provider-integrations/${integrationId}/firewall-write`, owner, {
          enabled: true,
        })
      ).status,
    ).toBe(403);
    const en = await api(
      'post',
      `/provider-integrations/${integrationId}/firewall-write`,
      owner,
      { enabled: true },
      { 'X-Step-Up': ownerStep },
    );
    expect(en.status).toBe(200);
    expect(
      await t.prisma.auditEvent.count({
        where: { action: 'firewall.cloud.write_enabled', result: 'success' },
      }),
    ).toBe(1);

    fakeDo.calls = [];
    const r = await rollout(policyId, versionId);
    expect(r.status).toBe(201);
    const st = await api('post', `/firewall/rollouts/${r.body.data.id}/start`, owner, {});
    expect(st.status).toBe(200);
    const put = fakeDo.calls.find((c) => c.method === 'PUT')!;
    expect(put.path).toBe('/v2/firewalls/fw-0001-lab');
    expect(put.body.droplet_ids).toEqual([424242]);
    expect(put.body.tags).toEqual(['lab']);
    expect(put.body.inbound_rules).toEqual([
      { protocol: 'tcp', ports: '22', sources: { addresses: [CENTER_SRC] } },
    ]);
    expect(fakeDo.firewall.inbound_rules[0].sources.addresses).toEqual([CENTER_SRC]);
    // no heartbeat from the droplet's server before the deadline → PUT previous rules
    worker.clock = () => new Date(Date.now() + 60_000);
    await worker.tick();
    const ro = await getRollout(r.body.data.id);
    expect(ro.targets[0].status).toBe('rolled_back');
    expect(ro.targets[0].errorCode).toBe('VERIFY_TIMEOUT');
    expect(fakeDo.firewall.inbound_rules).toEqual([
      { protocol: 'tcp', ports: '22', sources: { addresses: ['0.0.0.0/0'] } },
    ]);
    // the client never sent anything but GET, except PUT to the firewall path
    const nonGet = fakeDo.calls.filter((c) => c.method !== 'GET');
    expect(nonGet.map((c) => `${c.method} ${c.path}`)).toEqual([
      'PUT /v2/firewalls/fw-0001-lab',
      'PUT /v2/firewalls/fw-0001-lab',
    ]);
  });
});
