/**
 * P11 security cases for the firewall API (threats: raw rule text injection into nft/ufw, missing
 * step-up on lockout-capable actions, self-approval, scope leaks). The per-route authorization
 * matrix (401 / role / IDOR) covers every firewall route via authz/probes.ts.
 */
import { bearer, login, stepUpToken } from '../../../apps/api/test/integration/helpers';
import { uuidv7 } from '../../../apps/api/src/common/ids';
import { buildWorld, MARK_A, type World } from '../lib/world';

let w: World;
let ownerStep: string;

beforeAll(async () => {
  w = await buildWorld();
  ownerStep = await stepUpToken(w.t, w.p.owner);
});
afterAll(async () => w.t.close());

const post = (path: string, token: string, body: unknown, headers: Record<string, string> = {}) => {
  let req = w.t.http.post(`/api/v1${path}`).set(bearer(token));
  for (const [k, v] of Object.entries(headers)) req = req.set(k, v);
  return req.send(body as object);
};
const get = (path: string, token: string) => w.t.http.get(`/api/v1${path}`).set(bearer(token));

const RULE = {
  id: 'ssh',
  direction: 'in',
  action: 'allow',
  protocol: 'tcp',
  ports: '22',
  sources: [{ kind: 'cidr', value: '10.0.0.0/8' }],
};

describe('P11 no raw rule text is accepted', () => {
  it('nft / ufw / shell syntax in any rule field is rejected (422) and nothing is stored', async () => {
    const before = await w.t.prisma.firewallPolicyVersion.count();
    const bad: Array<Record<string, unknown>> = [
      { ...RULE, comment: 'ok; nft flush ruleset' },
      { ...RULE, comment: 'x"; drop' },
      { ...RULE, comment: '$(reboot)' },
      { ...RULE, comment: 'line\nadd rule inet ppanel input accept' },
      { ...RULE, interface: 'eth0 accept' },
      { ...RULE, interface: 'eth0;' },
      { ...RULE, interface: '{lo}' },
      { ...RULE, ports: '22 accept' },
      { ...RULE, ports: '22;23' },
      { ...RULE, id: 'ssh; drop' },
      { ...RULE, sources: [{ kind: 'cidr', value: '10.0.0.0/8 } accept' }] },
      { ...RULE, sources: [{ kind: 'cidr', value: '0.0.0.0/0, ::/0' }] },
      { ...RULE, nft: 'tcp dport 22 accept' },
      { ...RULE, raw: '-A INPUT -j ACCEPT' },
      { ...RULE, ufw: 'allow 22' },
      { ...RULE, protocol: 'tcp dport' },
    ];
    for (const rule of bad) {
      const r = await post(`/firewall/policies/${w.ids.fwPolicy}/versions`, w.p.owner, {
        rules: [rule],
      });
      expect(r.status, JSON.stringify(rule)).toBe(422);
    }
    const extra = await post(`/firewall/policies/${w.ids.fwPolicy}/versions`, w.p.owner, {
      rules: [RULE],
      script: 'nft -f /tmp/x',
    });
    expect(extra.status).toBe(422);
    expect(await w.t.prisma.firewallPolicyVersion.count()).toBe(before);
  });
});

describe('P11 step-up and approvals', () => {
  it('drift review requires step-up', async () => {
    const noStep = await post(`/firewall/servers/${w.ids.serverA}/drift/review`, w.p.owner, {
      note: 'reviewed',
    });
    expect(noStep.status).toBe(403);
    expect(noStep.body.error.code).toBe('STEP_UP_REQUIRED');
    const ok = await post(
      `/firewall/servers/${w.ids.serverA}/drift/review`,
      w.p.owner,
      { note: 'reviewed' },
      { 'X-Step-Up': ownerStep },
    );
    expect(ok.status).toBe(200);
    expect(ok.body.data.drift.reviewed).toBe(true);
  });

  it('enabling DigitalOcean firewall writes requires step-up and a global policies.manage', async () => {
    const path = `/provider-integrations/${w.ids.provider}/firewall-write`;
    const noStep = await post(path, w.p.owner, { enabled: true });
    expect(noStep.status).toBe(403);
    expect(noStep.body.error.code).toBe('STEP_UP_REQUIRED');
    const scoped = await post(path, w.p.scopedB, { enabled: true });
    expect(scoped.status).toBe(403);
    const row = await w.t.prisma.providerIntegration.findUniqueOrThrow({
      where: { id: w.ids.provider },
    });
    expect(row.firewallWrite).toBe(false);
  });

  it('production rollout: self-approval 403, approval and start need step-up', async () => {
    const sid = uuidv7();
    await w.t.prisma.server.create({
      data: {
        id: sid,
        name: 'srv-prod-fw',
        hostname: 'srv-prod-fw.lab',
        environment: 'production',
        status: 'online',
        lastHeartbeatAt: new Date(),
        agentVersion: '0.1.0',
        firewallFacts: { nftables: { available: true }, ufw: null, iptablesMode: 'nft' },
      },
    });
    const backend = (await w.t.prisma.firewallBackend.findUniqueOrThrow({
      where: { id: w.ids.fwBackendA },
    })) as { capabilities: object };
    await w.t.prisma.firewallBackend.create({
      data: {
        id: uuidv7(),
        kind: 'nftables',
        serverId: sid,
        name: 'nftables',
        capabilities: backend.capabilities,
      },
    });
    const p = await post('/firewall/policies', w.p.owner, { name: 'prod-sec' });
    const v = await post(`/firewall/policies/${p.body.data.id}/versions`, w.p.owner, {
      rules: [RULE],
    });
    expect(v.status).toBe(201);
    await post(`/firewall/policies/${p.body.data.id}/assignments`, w.p.owner, {
      scopeType: 'server',
      scopeId: sid,
    });
    const r = await post('/firewall/rollouts', w.p.owner, {
      policyId: p.body.data.id,
      versionId: v.body.data.id,
    });
    expect(r.status, JSON.stringify(r.body)).toBe(201);
    expect(r.body.data.status).toBe('awaiting_approval');
    const id = r.body.data.id as string;
    const self = await post(
      `/firewall/rollouts/${id}/approve`,
      w.p.owner,
      {},
      { 'X-Step-Up': ownerStep },
    );
    expect(self.status).toBe(403);
    expect(self.body.error.code).toBe('SELF_APPROVAL_FORBIDDEN');
    const admin = await login(w.t, 'admin');
    const noStep = await post(`/firewall/rollouts/${id}/approve`, admin, {});
    expect(noStep.status).toBe(403);
    expect(noStep.body.error.code).toBe('STEP_UP_REQUIRED');
    const viewerTry = await post(`/firewall/rollouts/${id}/approve`, w.p.viewer, {});
    expect(viewerTry.status).toBe(403);
    const adminStep = await stepUpToken(w.t, admin);
    const ok = await post(
      `/firewall/rollouts/${id}/approve`,
      admin,
      {},
      { 'X-Step-Up': adminStep },
    );
    expect(ok.status).toBe(200);
    // single use
    const again = await post(
      `/firewall/rollouts/${id}/approve`,
      admin,
      {},
      { 'X-Step-Up': adminStep },
    );
    expect(again.status).toBe(409);
    const start = await post(`/firewall/rollouts/${id}/start`, w.p.owner, {});
    expect(start.status).toBe(403);
    expect(start.body.error.code).toBe('STEP_UP_REQUIRED');
    expect(await w.t.prisma.job.count({ where: { serverId: sid, type: 'firewall.apply' } })).toBe(
      0,
    );
  });
});

describe('P11 scope', () => {
  it('server-A firewall data is 404 for a server-B principal; collection reads are filtered', async () => {
    expect((await get(`/firewall/servers/${w.ids.serverA}`, w.p.scopedViewerB)).status).toBe(404);
    expect((await get(`/firewall/rollouts/${w.ids.fwRolloutA}`, w.p.scopedViewerB)).status).toBe(
      404,
    );
    const list = await get('/firewall/rollouts', w.p.scopedViewerB);
    expect(list.status).toBe(200);
    expect(JSON.stringify(list.body)).not.toContain(w.ids.fwRolloutA);
    const pol = await get(`/firewall/policies/${w.ids.fwPolicy}`, w.p.scopedViewerB);
    expect(pol.status).toBe(200);
    expect(pol.body.data.assignments).toEqual([]);
    const val = await post('/firewall/validate', w.p.scopedViewerB, {
      policyId: w.ids.fwPolicy,
      versionId: w.ids.fwVersion,
    });
    expect(val.status).toBe(200);
    expect(JSON.stringify(val.body)).not.toContain(w.ids.serverA);
    expect(JSON.stringify(val.body)).not.toContain(MARK_A);
    // the global owner sees the server-A target
    const full = await get(`/firewall/rollouts/${w.ids.fwRolloutA}`, w.p.owner);
    expect(full.body.data.targets).toHaveLength(2);
    expect(full.body.data.status).toBe('partially_applied');
  });
});
