/**
 * P14-T4 high-risk production mutations (threat TB1-E/R, threat model §4). Sweeps the single inventory
 * `HIGH_RISK_MUTATIONS` (packages/shared-contracts/src/high-risk.ts) on PRODUCTION targets:
 *   1. without the approval (or step-up) the change is refused with the inventoried code and nothing
 *      runs (parked entries: the request is only stored as a plan awaiting approval, no job);
 *   2. through the proper flow (a second person with approvals.decide + step-up, never the requester)
 *      the change is accepted and the inventoried audit action is written;
 *   3. the resource then shows a reconciliation state (`pendingStates`): the Center never reports
 *      success before the agent did. Center-only changes show a final state instead.
 * Every inventory entry must have a scenario, and every inventoried route must exist with the
 * inventoried coarse permission. The agent is simulated (jobs are leased, never answered, except the
 * gateway read/validate/probe tasks a gateway plan needs before it can be approved).
 */
import { createHash } from 'node:crypto';
import {
  HIGH_RISK_MUTATIONS,
  type HighRiskMutation,
} from '../../../packages/shared-contracts/src/high-risk';
import { uuidv7 } from '../../../apps/api/src/common/ids';
import { computePlanHash } from '../../../apps/api/src/nginx/nginx-plan';
import { bearer, login, stepUpToken } from '../../../apps/api/test/integration/helpers';
import { key, nestRoutes } from '../lib/routes';
import { buildWorld, type World } from '../lib/world';

const H = (c: string) => c.repeat(64).slice(0, 64);
const sha = (s: string) => createHash('sha256').update(s, 'utf8').digest('hex');

let w: World;
let ownerId: string;
let ownerSU: string;
let admin: string;
let adminSU: string;

type Res = { status: number; body: any };
interface Outcome {
  /** the refused call */
  refused: Res;
  /** the accepted call (after the proper approval / step-up) */
  accepted: Res;
  /** observed state after acceptance (a status value or `field=value`) */
  state: string;
  /** extra checks (self-approval, approver step-up, nothing dispatched …): label → passed */
  extra?: Record<string, boolean>;
}

const call = (
  method: 'post' | 'patch' | 'delete',
  path: string,
  token: string,
  body: object = {},
  su?: string,
  headers: Record<string, string> = {},
) => {
  let r = w.t.http[method](path).set(bearer(token));
  if (su) r = r.set('X-Step-Up', su);
  for (const [k, v] of Object.entries(headers)) r = r.set(k, v);
  return (method === 'delete' ? r : r.send(body)) as unknown as Promise<Res>;
};
const post = (path: string, token: string, body: object = {}, su?: string) =>
  call('post', path, token, body, su);
const get = async (path: string, token = w.p.owner) => {
  const r = (await w.t.http.get(path).set(bearer(token))) as unknown as Res;
  return r.body?.data ?? r.body;
};
const code = (r: Res) => r.body?.error?.code as string | undefined;
const jobsFor = (serverId: string) => w.t.prisma.job.count({ where: { serverId } });

async function prodServer(name: string, priv: string, pub: string): Promise<string> {
  const id = uuidv7();
  await w.t.prisma.server.create({
    data: {
      id,
      name,
      hostname: `${name}.lab`,
      environment: 'production',
      status: 'online',
      lastHeartbeatAt: new Date(),
      agentVersion: '0.9.0',
      addresses: {
        create: [
          { id: uuidv7(), family: 'ipv4', scope: 'private', address: priv, source: 'detected' },
          { id: uuidv7(), family: 'ipv4', scope: 'public', address: pub, source: 'detected' },
        ],
      },
    },
  });
  return id;
}

async function newProdContainerApp(name: string): Promise<string> {
  const id = uuidv7();
  await w.t.prisma.application.create({
    data: {
      id,
      serverId: w.ids.serverA,
      name,
      kind: 'container',
      ownershipMode: 'managed',
      domains: [`${name}.example.test`],
      sourceFindingFingerprint: `container:${id}`,
    },
  });
  await w.t.prisma.containerApp.create({
    data: {
      applicationId: id,
      containerPort: 8080,
      healthcheck: { path: '/healthz' },
      resources: {},
      secretKeys: [],
      createdBy: ownerId,
    },
  });
  return id;
}

/** Simulated agent for the gateway tasks (nginx.read_files / nginx.validate / http.probe only). */
const disk: Record<string, string> = {};
const queued = new Map<string, any[]>();
async function serve(serverId: string): Promise<string> {
  for (let i = 0; i < 100; i++) {
    const q = queued.get(serverId) ?? [];
    if (q.length === 0) q.push(...(await w.t.jobs.lease(serverId)));
    queued.set(serverId, q);
    const g = q.shift();
    if (!g) {
      await new Promise((r) => setTimeout(r, 50));
      continue;
    }
    await w.t.jobs.ack(serverId, g.jobId, g.leaseToken);
    const p = g.params;
    let output: unknown;
    if (g.type === 'nginx.read_files')
      output = {
        files: (p.paths as string[]).map((path) => ({
          path,
          exists: disk[path] !== undefined,
          sha256: disk[path] === undefined ? null : sha(disk[path]!),
          sizeBytes: disk[path]?.length ?? 0,
          content: disk[path] ?? null,
          isSymlink: false,
          resolvedPath: path,
        })),
      };
    else if (g.type === 'nginx.validate')
      output = { valid: true, nginxTestOutput: 'test is successful', filesChecked: [] };
    else if (g.type === 'http.probe')
      output = { status: 200, bodySha256: H('a'), latencyMs: 3, bytesRead: 12, truncated: false };
    else throw new Error(`unexpected job ${g.type}`);
    await w.t.jobs.result(serverId, g.jobId, {
      leaseToken: g.leaseToken,
      status: 'succeeded',
      output,
    });
    return g.type as string;
  }
  throw new Error('no task');
}

/** the approval checks every second-person gate must show */
async function approvalGate(path: string, body: object) {
  const self = await post(path, w.p.owner, body, ownerSU);
  const noSU = await post(path, admin, body);
  return {
    self,
    noSU,
    extra: {
      'requester cannot approve (403)': self.status === 403,
      'approver needs step-up': noSU.status === 403 && code(noSU) === 'STEP_UP_REQUIRED',
    },
  };
}

const PRIVATE_OK = () => {
  const now = new Date();
  return {
    endpoints: [
      {
        path: 'private',
        url: 'https://10.77.0.1',
        ok: true,
        latencyMs: 2,
        checkedAt: now.toISOString(),
      },
    ],
    reportedAt: now,
  };
};

const SCENARIOS: Record<string, () => Promise<Outcome>> = {
  'deployment.create': async () => {
    const app = await newProdContainerApp('hr-deploy');
    const jobs0 = await jobsFor(w.ids.serverA);
    const created = await call(
      'post',
      `/api/v1/applications/${app}/deployments`,
      w.p.owner,
      { image: `registry.example.test/hr@sha256:${H('a')}` },
      undefined,
      { 'Idempotency-Key': 'hr-deploy-0001' },
    );
    expect(created.status, JSON.stringify(created.body)).toBeLessThan(300);
    const dep = created.body.data.deployment ?? created.body.data;
    const parked = dep.status === 'awaiting_approval' && (await jobsFor(w.ids.serverA)) === jobs0;
    const g = await approvalGate(`/api/v1/deployments/${dep.id}/approve`, {
      planHash: dep.planHash,
    });
    const accepted = await post(
      `/api/v1/deployments/${dep.id}/approve`,
      admin,
      { planHash: dep.planHash },
      adminSU,
    );
    const after = await get(`/api/v1/deployments/${dep.id}`);
    return {
      refused: g.noSU,
      accepted,
      state: (after.deployment ?? after).status,
      extra: { ...g.extra, 'parked awaiting_approval, no job': parked },
    };
  },

  'deployment.rollback': async () => {
    // the pending deployment of app A is cancelled first (one active deployment per app)
    const c = await post(`/api/v1/deployments/${w.ids.deploymentPendingA}/cancel`, w.p.owner, {});
    expect(c.status, JSON.stringify(c.body)).toBeLessThan(300);
    const db = w.t.prisma;
    await db.deployment.update({
      where: { id: w.ids.deploymentA },
      data: { containerName: 'ppanel-app-marka7x9-aaaaaaa1', hostPort: 20001 },
    });
    const cur = uuidv7();
    await db.deployment.create({
      data: {
        id: cur,
        applicationId: w.ids.appA,
        serverId: w.ids.serverA,
        number: 3,
        trigger: 'manual',
        image: `registry.example.test/a@sha256:${H('b')}`,
        status: 'succeeded',
        planHash: H('c'),
        approvalRequired: true,
        createdBy: ownerId,
        containerName: 'ppanel-app-marka7x9-aaaaaaa3',
        hostPort: 20003,
      },
    });
    await db.containerApp.update({
      where: { applicationId: w.ids.appA },
      data: { previousDeploymentId: w.ids.deploymentA, currentDeploymentId: cur },
    });
    const jobs0 = await jobsFor(w.ids.serverA);
    const rb = await call(
      'post',
      `/api/v1/applications/${w.ids.appA}/rollback`,
      w.p.owner,
      {},
      undefined,
      { 'Idempotency-Key': 'hr-rollback-001' },
    );
    expect(rb.status, JSON.stringify(rb.body)).toBeLessThan(300);
    const dep = rb.body.data.deployment ?? rb.body.data;
    const parked = dep.status === 'awaiting_approval' && (await jobsFor(w.ids.serverA)) === jobs0;
    const g = await approvalGate(`/api/v1/deployments/${dep.id}/approve`, {
      planHash: dep.planHash,
    });
    const accepted = await post(
      `/api/v1/deployments/${dep.id}/approve`,
      admin,
      { planHash: dep.planHash },
      adminSU,
    );
    const after = await get(`/api/v1/deployments/${dep.id}`);
    return {
      refused: g.noSU,
      accepted,
      state: (after.deployment ?? after).status,
      extra: { ...g.extra, 'parked awaiting_approval, no job': parked },
    };
  },

  'nginx.revision.apply': async () => {
    const r = await w.t.prisma.nginxConfigRevision.findUniqueOrThrow({
      where: { id: w.ids.revisionA },
    });
    const content = 'server { listen 80; server_name hr.example.test; }\n';
    const files = [
      {
        path: '/etc/nginx/sites-enabled/hr.conf',
        beforeSha256: null,
        afterSha256: sha(content),
        diff: '',
        content,
      },
    ];
    const planHash = computePlanHash(w.ids.serverA, files, (r.postchecks as unknown[]) ?? []);
    await w.t.prisma.nginxConfigRevision.update({
      where: { id: r.id },
      data: { status: 'awaiting_approval', planHash, files },
    });
    const noSUApply = await post(`/api/v1/nginx-revisions/${r.id}/apply`, w.p.owner, {});
    const refused = await post(`/api/v1/nginx-revisions/${r.id}/apply`, w.p.owner, {}, ownerSU);
    const g = await approvalGate(`/api/v1/nginx-revisions/${r.id}/approve`, { planHash });
    const ok = await post(`/api/v1/nginx-revisions/${r.id}/approve`, admin, { planHash }, adminSU);
    expect(ok.status, JSON.stringify(ok.body)).toBe(200);
    const accepted = await post(`/api/v1/nginx-revisions/${r.id}/apply`, w.p.owner, {}, ownerSU);
    const after = await get(`/api/v1/nginx-revisions/${r.id}`);
    return {
      refused,
      accepted,
      state: (after.revision ?? after).status,
      extra: {
        ...g.extra,
        'apply needs step-up in production': code(noSUApply) === 'STEP_UP_REQUIRED',
      },
    };
  },

  'restore.execute': async () => {
    await w.t.prisma.restore.update({
      where: { id: w.ids.restoreA },
      data: {
        status: 'awaiting_approval',
        approvalReasons: ['production', 'in_place'],
        target: { type: 'paths', include: ['/srv/a'], mode: 'in_place' },
      },
    });
    const refused = await post(`/api/v1/restores/${w.ids.restoreA}/execute`, w.p.owner, {
      confirmImpact: true,
    });
    const g = await approvalGate(`/api/v1/restores/${w.ids.restoreA}/approve`, {
      planHash: H('6'),
    });
    const ok = await post(
      `/api/v1/restores/${w.ids.restoreA}/approve`,
      admin,
      { planHash: H('6') },
      adminSU,
    );
    expect(ok.status, JSON.stringify(ok.body)).toBe(200);
    const accepted = await post(`/api/v1/restores/${w.ids.restoreA}/execute`, w.p.owner, {
      confirmImpact: true,
    });
    const after = await get(`/api/v1/restores/${w.ids.restoreA}`);
    return { refused, accepted, state: (after.restore ?? after).status, extra: g.extra };
  },

  'firewall.rollout.start': async () => {
    const db = w.t.prisma;
    const srv = await prodServer('hr-fw', '10.61.0.2', '203.0.113.61');
    await db.firewallBackend.create({
      data: {
        id: uuidv7(),
        kind: 'nftables',
        serverId: srv,
        name: 'nftables',
        capabilities: {
          ingress: true,
          egress: true,
          deny: true,
          ranges: true,
          ipv6: true,
          interfaces: true,
          defaults: true,
          atomicApply: true,
          timedRollback: true,
          centerTimedRollback: false,
          implicitDeny: false,
        },
        status: 'ok',
      },
    });
    const policyId = uuidv7();
    const versionId = uuidv7();
    await db.firewallPolicy.create({
      data: { id: policyId, name: 'hr-fw-policy', targetKind: 'host', createdBy: ownerId },
    });
    await db.firewallPolicyVersion.create({
      data: {
        id: versionId,
        policyId,
        version: 1,
        rules: [
          {
            id: 'https-in',
            direction: 'in',
            action: 'allow',
            protocol: 'tcp',
            ports: '443',
            sources: [{ kind: 'any' }],
          },
        ],
        defaults: { inbound: 'accept', outbound: 'accept' },
        sha256: H('9'),
        createdBy: ownerId,
      },
    });
    await db.firewallAssignment.create({
      data: { id: uuidv7(), policyId, scopeType: 'server', scopeId: srv, createdBy: ownerId },
    });
    const cr = await post('/api/v1/firewall/rollouts', w.p.owner, { policyId, versionId }, ownerSU);
    expect(cr.status, JSON.stringify(cr.body)).toBe(201);
    const ro = cr.body.data.rollout ?? cr.body.data;
    const parked = ro.status === 'awaiting_approval' && ro.approvalRequired === true;
    const id = ro.id as string;
    const noSUStart = await post(`/api/v1/firewall/rollouts/${id}/start`, w.p.owner, {});
    const refused = await post(`/api/v1/firewall/rollouts/${id}/start`, w.p.owner, {}, ownerSU);
    const g = await approvalGate(`/api/v1/firewall/rollouts/${id}/approve`, {});
    const ok = await post(`/api/v1/firewall/rollouts/${id}/approve`, admin, {}, adminSU);
    expect(ok.status, JSON.stringify(ok.body)).toBeLessThan(300);
    const accepted = await post(`/api/v1/firewall/rollouts/${id}/start`, w.p.owner, {}, ownerSU);
    const after = await get(`/api/v1/firewall/rollouts/${id}`);
    return {
      refused,
      accepted,
      state: (after.rollout ?? after).status,
      extra: {
        ...g.extra,
        'production rollout awaits approval': parked,
        'start needs step-up': code(noSUStart) === 'STEP_UP_REQUIRED',
      },
    };
  },

  'firewall.cloud.write_enable': async () => {
    const path = `/api/v1/provider-integrations/${w.ids.provider}/firewall-write`;
    const refused = await post(path, w.p.owner, { enabled: true });
    const accepted = await post(path, w.p.owner, { enabled: true }, ownerSU);
    const list = (await get('/api/v1/provider-integrations')) as unknown;
    const rows = (Array.isArray(list) ? list : []) as Array<{ id: string; firewallWrite: boolean }>;
    const row = rows.find((x) => x.id === w.ids.provider);
    return { refused, accepted, state: `firewallWrite=${row?.firewallWrite}` };
  },

  'plugin.plan.execute': async () => {
    const id = w.ids.pluginPlanA;
    const noSU = await post(`/api/v1/plugin-plans/${id}/execute`, w.p.owner, {});
    const refused = await post(`/api/v1/plugin-plans/${id}/execute`, w.p.owner, {}, ownerSU);
    const g = await approvalGate(`/api/v1/plugin-plans/${id}/approve`, {});
    let ok = await post(`/api/v1/plugin-plans/${id}/approve`, admin, {}, adminSU);
    if (code(ok) === 'PLAN_STALE') {
      // the seeded plan was pinned to a fake manifest hash; pin it to the served one
      await w.t.prisma.pluginPlan.update({
        where: { id },
        data: {
          manifestSha256: ok.body.error.details.manifestSha256,
          status: 'awaiting_approval',
        },
      });
      ok = await post(`/api/v1/plugin-plans/${id}/approve`, admin, {}, adminSU);
    }
    expect(ok.status, JSON.stringify(ok.body)).toBeLessThan(300);
    const accepted = await post(`/api/v1/plugin-plans/${id}/execute`, w.p.owner, {}, ownerSU);
    const after = await get(`/api/v1/plugin-plans/${id}`);
    return {
      refused,
      accepted,
      state: (after.plan ?? after).status,
      extra: {
        ...g.extra,
        'execute needs step-up in production': code(noSU) === 'STEP_UP_REQUIRED',
      },
    };
  },

  'database.create': async () => {
    const path = `/api/v1/database-instances/${w.ids.dbInstanceA}/databases`;
    const refused = await post(path, w.p.owner, { name: 'hr_create' });
    const jobs0 = await jobsFor(w.ids.serverA);
    const cr = await post(path, w.p.owner, { name: 'hr_create' }, ownerSU);
    expect(cr.status, JSON.stringify(cr.body)).toBe(202);
    const op = cr.body.data.operation;
    const parked = op.status === 'awaiting_approval' && (await jobsFor(w.ids.serverA)) === jobs0;
    const g = await approvalGate(`/api/v1/database-operations/${op.id}/approve`, {});
    const ok = await post(`/api/v1/database-operations/${op.id}/approve`, admin, {}, adminSU);
    const after = await get(`/api/v1/database-operations/${op.id}`);
    return {
      refused,
      accepted: cr,
      state: (after.operation ?? after).status,
      extra: { ...g.extra, 'parked awaiting_approval, no job': parked, approved: ok.status < 300 },
    };
  },

  'database.rotate': async () => {
    // the seeded pending rotation is resolved first (one open operation per database)
    await w.t.prisma.databaseOperation.update({
      where: { id: w.ids.dbOperationA },
      data: { status: 'failed' },
    });
    const path = `/api/v1/managed-databases/${w.ids.managedDbA}/rotate`;
    const refused = await post(path, w.p.owner, {});
    const jobs0 = await jobsFor(w.ids.serverA);
    const cr = await post(path, w.p.owner, {}, ownerSU);
    expect(cr.status, JSON.stringify(cr.body)).toBe(202);
    const op = cr.body.data.operation;
    const parked = op.status === 'awaiting_approval' && (await jobsFor(w.ids.serverA)) === jobs0;
    const g = await approvalGate(`/api/v1/database-operations/${op.id}/approve`, {});
    const ok = await post(`/api/v1/database-operations/${op.id}/approve`, admin, {}, adminSU);
    const after = await get(`/api/v1/database-operations/${op.id}`);
    return {
      refused,
      accepted: cr,
      state: (after.operation ?? after).status,
      extra: { ...g.extra, 'parked awaiting_approval, no job': parked, approved: ok.status < 300 },
    };
  },

  'database.drop': async () => {
    const dbId = uuidv7();
    const ref = uuidv7();
    await w.t.prisma.databaseCredentialRef.create({
      data: { id: ref, role: 'hr_drop', secretEnc: 'x' },
    });
    await w.t.prisma.managedDatabase.create({
      data: {
        id: dbId,
        instanceId: w.ids.dbInstanceA,
        name: 'hr_drop',
        ownerRole: 'hr_drop',
        credentialRefId: ref,
        status: 'ready',
        createdBy: ownerId,
      },
    });
    const path = `/api/v1/managed-databases/${dbId}/drop`;
    const refused = await post(path, w.p.owner, { confirm: 'hr_drop' });
    const jobs0 = await jobsFor(w.ids.serverA);
    const cr = await post(path, w.p.owner, { confirm: 'hr_drop' }, ownerSU);
    expect(cr.status, JSON.stringify(cr.body)).toBe(202);
    const op = cr.body.data.operation;
    const parked = op.status === 'awaiting_approval' && (await jobsFor(w.ids.serverA)) === jobs0;
    const g = await approvalGate(`/api/v1/database-operations/${op.id}/approve`, {});
    const ok = await post(`/api/v1/database-operations/${op.id}/approve`, admin, {}, adminSU);
    const after = await get(`/api/v1/database-operations/${op.id}`);
    const db = await w.t.prisma.managedDatabase.findUniqueOrThrow({ where: { id: dbId } });
    return {
      refused,
      accepted: cr,
      state: (after.operation ?? after).status,
      extra: {
        ...g.extra,
        'parked awaiting_approval, no job': parked,
        approved: ok.status < 300,
        'not reported dropped before the agent': db.status !== 'dropped',
      },
    };
  },

  'ssh.grant.production': async () => {
    // the seeded active grant of the owner is revoked first: the new production grant is the only one
    await w.t.prisma.sshAccessGrant.update({
      where: { id: w.ids.sshGrantA },
      data: { status: 'revoked' },
    });
    const cr = await post('/api/v1/ssh/grants', w.p.owner, {
      serverId: w.ids.serverA,
      sshUser: 'ops',
      endpointPath: 'private',
      durationMinutes: 30,
      reason: 'p14 high-risk sweep',
    });
    expect(cr.status, JSON.stringify(cr.body)).toBe(201);
    const grant = cr.body.data.grant ?? cr.body.data;
    // a session on a production grant that is not approved yet is refused
    const refused = await post('/api/v1/ssh/sessions', w.p.owner, { grantId: grant.id }, ownerSU);
    const g = await approvalGate(`/api/v1/ssh/grants/${grant.id}/approve`, {});
    const accepted = await post(`/api/v1/ssh/grants/${grant.id}/approve`, admin, {}, adminSU);
    const after = await w.t.prisma.sshAccessGrant.findUniqueOrThrow({ where: { id: grant.id } });
    return {
      refused,
      accepted,
      // before approval the grant is parked; after it, active (time-boxed)
      state: grant.status,
      extra: { ...g.extra, 'approved grant is active': after.status === 'active' },
    };
  },

  'ssh.session.production': async () => {
    const grant = await w.t.prisma.sshAccessGrant.findFirstOrThrow({
      where: { serverId: w.ids.serverA, status: 'active' },
    });
    const denied = () => w.t.prisma.auditEvent.count({ where: { action: 'ssh.session.denied' } });
    const deniedBefore = await denied();
    const refused = await post('/api/v1/ssh/sessions', w.p.owner, { grantId: grant.id });
    const deniedAfter = await denied();
    const accepted = await post('/api/v1/ssh/sessions', w.p.owner, { grantId: grant.id }, ownerSU);
    const s = accepted.body?.data;
    const row = s?.sessionId
      ? await w.t.prisma.sshSession.findUnique({ where: { id: s.sessionId } })
      : null;
    return {
      refused,
      accepted,
      state: row?.status ?? 'none',
      extra: { 'refusal audited (ssh.session.denied)': deniedAfter > deniedBefore },
    };
  },

  'gateway.plan.apply': async () => {
    const gwServer = await prodServer('hr-gw', '10.60.0.2', '203.0.113.60');
    const backend = await prodServer('hr-app', '10.60.0.11', '198.51.100.60');
    const gw = await post(
      '/api/v1/gateways',
      w.p.owner,
      { serverId: gwServer, name: 'hr-gw' },
      ownerSU,
    );
    expect(gw.status, JSON.stringify(gw.body)).toBe(201);
    const gwId = gw.body.data.id;
    const route = await post(
      `/api/v1/gateways/${gwId}/routes`,
      w.p.owner,
      { domain: 'hr.example.lab', mode: 'gateway', backends: [{ serverId: backend, port: 8080 }] },
      ownerSU,
    );
    expect(route.status, JSON.stringify(route.body)).toBe(201);
    let settled: Res | undefined;
    const pending = post(`/api/v1/gateways/${gwId}/plans`, w.p.owner, {}, ownerSU).then((r) => {
      settled = r;
      return r;
    });
    await new Promise((r) => setTimeout(r, 200));
    if (settled) expect(settled.status, JSON.stringify(settled.body)).toBe(201);
    expect(await serve(gwServer)).toBe('nginx.read_files');
    const pl = await pending;
    expect(pl.status, JSON.stringify(pl.body)).toBe(201);
    expect(await serve(gwServer)).toBe('nginx.validate');
    const id = pl.body.data.id as string;
    const st = await post(`/api/v1/gateway-plans/${id}/shadow-test`, w.p.owner, {}, ownerSU);
    expect(st.status, JSON.stringify(st.body)).toBeLessThan(300);
    await serve(gwServer);
    await serve(gwServer);
    const cur = await get(`/api/v1/gateway-plans/${id}`);
    expect(cur.status).toBe('awaiting_approval');
    const noSUApply = await post(`/api/v1/gateway-plans/${id}/apply`, w.p.owner, {});
    const refused = await post(`/api/v1/gateway-plans/${id}/apply`, w.p.owner, {}, ownerSU);
    const g = await approvalGate(`/api/v1/gateway-plans/${id}/approve`, {
      planHash: cur.planHash,
    });
    const ok = await post(
      `/api/v1/gateway-plans/${id}/approve`,
      admin,
      { planHash: cur.planHash },
      adminSU,
    );
    expect(ok.status, JSON.stringify(ok.body)).toBe(200);
    const accepted = await post(`/api/v1/gateway-plans/${id}/apply`, w.p.owner, {}, ownerSU);
    const after = await get(`/api/v1/gateway-plans/${id}`);
    return {
      refused,
      accepted,
      state: after.status,
      extra: {
        ...g.extra,
        'apply needs step-up in production': code(noSUApply) === 'STEP_UP_REQUIRED',
      },
    };
  },

  'server.connection_policy.private_only': async () => {
    const path = `/api/v1/servers/${w.ids.serverA}`;
    const body = { connectionPolicy: 'private_only' };
    const refused = await call('patch', path, w.p.owner, body);
    const unverified = await call('patch', path, w.p.owner, body, ownerSU);
    await w.t.prisma.serverConnection.upsert({
      where: { serverId: w.ids.serverA },
      create: { serverId: w.ids.serverA, activePath: 'private', ...PRIVATE_OK() },
      update: PRIVATE_OK(),
    });
    const accepted = await call('patch', path, w.p.owner, body, ownerSU);
    const after = await get(path);
    return {
      refused,
      accepted,
      state: `connectionPolicy=${(after.server ?? after).connectionPolicy}`,
      extra: {
        'private_only refused without a healthy private probe':
          unverified.status === 422 && code(unverified) === 'PRIVATE_PATH_UNVERIFIED',
      },
    };
  },

  'server.revoke': async () => {
    await w.t.prisma.server.update({
      where: { id: w.ids.serverB },
      data: { environment: 'production' },
    });
    const path = `/api/v1/servers/${w.ids.serverB}/revoke`;
    const refused = await post(path, w.p.owner, { reason: 'p14 sweep' });
    const accepted = await post(path, w.p.owner, { reason: 'p14 sweep' }, ownerSU);
    const after = await get(`/api/v1/servers/${w.ids.serverB}`);
    return { refused, accepted, state: (after.server ?? after).status };
  },

  'mcp.client.create': async () => {
    const body = {
      name: 'hr-client',
      kind: 'custom',
      grantTypes: ['client_credentials'],
      scopes: ['fleet:read'],
      environments: ['production'],
    };
    const refused = await post('/api/v1/mcp/clients', w.p.owner, body);
    const accepted = await post('/api/v1/mcp/clients', w.p.owner, body, ownerSU);
    const id = accepted.body?.data?.client?.id;
    const after = id ? await get(`/api/v1/mcp/clients/${id}`) : {};
    return { refused, accepted, state: (after.client ?? after).status };
  },

  'mcp.client.rotate_secret': async () => {
    const path = `/api/v1/mcp/clients/${w.ids.mcpClient}/rotate-secret`;
    const refused = await post(path, w.p.owner, {});
    const accepted = await post(path, w.p.owner, {}, ownerSU);
    const after = await get(`/api/v1/mcp/clients/${w.ids.mcpClient}`);
    return { refused, accepted, state: (after.client ?? after).status };
  },

  'mcp.client.revoke': async () => {
    const path = `/api/v1/mcp/clients/${w.ids.mcpClient}/revoke`;
    const refused = await post(path, w.p.owner, {});
    const accepted = await post(path, w.p.owner, {}, ownerSU);
    const after = await get(`/api/v1/mcp/clients/${w.ids.mcpClient}`);
    return { refused, accepted, state: (after.client ?? after).status };
  },

  // SEC-P14-01 (fixed in P14): user / role administration needs users.manage AND step-up
  'user.create': async () => {
    const body = {
      email: 'hr-new@ppanel.local',
      password: 'long-enough-password',
      displayName: 'hr',
      bindings: [{ roleKey: 'platform_owner', scopeType: 'global' }],
    };
    const forbidden = await post('/api/v1/users', admin, body, adminSU); // ops_admin: no users.manage
    const refused = await post('/api/v1/users', w.p.owner, body);
    const created0 = await w.t.prisma.user.count({ where: { email: body.email } });
    const accepted = await post('/api/v1/users', w.p.owner, body, ownerSU);
    return {
      refused,
      accepted,
      state: accepted.body?.data?.user?.status ?? 'none',
      extra: {
        'ops_admin forbidden': forbidden.status === 403 && code(forbidden) === 'FORBIDDEN',
        'nothing created without step-up': created0 === 0,
      },
    };
  },

  'role_binding.create': async () => {
    const path = `/api/v1/users/${w.ids.targetUser}/role-bindings`;
    const body = { roleKey: 'platform_owner', scopeType: 'global' };
    const forbidden = await post(path, admin, body, adminSU);
    const refused = await post(path, w.p.owner, body);
    const global0 = await w.t.prisma.roleBinding.count({
      where: { userId: w.ids.targetUser, scopeType: 'global' },
    });
    const accepted = await post(path, w.p.owner, body, ownerSU);
    return {
      refused,
      accepted,
      state: accepted.status < 300 ? 'bound' : 'none',
      extra: {
        'ops_admin forbidden': forbidden.status === 403,
        'nothing bound without step-up': global0 === 0,
      },
    };
  },

  'role_binding.delete': async () => {
    const path = `/api/v1/role-bindings/${w.ids.targetBinding}`;
    const forbidden = await call('delete', path, admin, {}, adminSU);
    const refused = await call('delete', path, w.p.owner);
    const kept = !!(await w.t.prisma.roleBinding.findUnique({
      where: { id: w.ids.targetBinding },
    }));
    const accepted = await call('delete', path, w.p.owner, {}, ownerSU);
    const left = await w.t.prisma.roleBinding.findUnique({ where: { id: w.ids.targetBinding } });
    return {
      refused,
      accepted,
      state: left ? 'bound' : 'unbound',
      extra: { 'ops_admin forbidden': forbidden.status === 403, 'kept without step-up': kept },
    };
  },
};

beforeAll(async () => {
  w = await buildWorld(undefined, {
    PPANEL_NGINX_READ_WAIT_MS: '10000',
    // private_only is refused on a Center without a private agent gateway listener (0.9.0-rc.4)
    PPANEL_GATEWAY_LISTENERS: 'public=127.0.0.1:4443,private=127.0.0.1:4444',
  });
  const db = w.t.prisma;
  ownerId = (await db.user.findUniqueOrThrow({ where: { email: 'superadmin@ppanel.local' } })).id;
  // server A (and everything on it) becomes production; deploy preflight prerequisites are met
  await db.server.update({
    where: { id: w.ids.serverA },
    data: { environment: 'production', metrics: { diskPct: 10 }, metricsSampledAt: new Date() },
  });
  await db.managedRouting.update({
    where: { serverId: w.ids.serverA },
    data: { status: 'enabled' },
  });
  ownerSU = await stepUpToken(w.t, w.p.owner);
  admin = await login(w.t, 'admin'); // ops_admin: approvals.decide, a different person
  adminSU = await stepUpToken(w.t, admin);
});
afterAll(async () => w.t.close());

describe('P14-T4 HIGH_RISK_MUTATIONS inventory', () => {
  it('every inventoried route exists with the inventoried coarse permission', () => {
    const routes = new Map(nestRoutes(w.t).map((r) => [key(r), r]));
    const bad: string[] = [];
    for (const m of HIGH_RISK_MUTATIONS) {
      const r = routes.get(m.route);
      if (!r) bad.push(`${m.id}: route ${m.route} not mounted`);
      else if (r.isPublic) bad.push(`${m.id}: route is public`);
      else if (r.permission && r.permission !== m.permission)
        bad.push(`${m.id}: permission ${r.permission} ≠ inventory ${m.permission}`);
      if (m.productionApproval && !routes.has(m.productionApproval))
        bad.push(`${m.id}: approval route ${m.productionApproval} not mounted`);
      if (!routes.has(m.stateRoute)) bad.push(`${m.id}: state route ${m.stateRoute} not mounted`);
    }
    expect(bad).toEqual([]);
  });

  it('every inventory entry has a scenario, ids are unique', () => {
    const ids = HIGH_RISK_MUTATIONS.map((m) => m.id);
    expect(new Set(ids).size).toBe(ids.length);
    expect(ids.filter((id) => !SCENARIOS[id])).toEqual([]);
    expect(Object.keys(SCENARIOS).filter((id) => !ids.includes(id))).toEqual([]);
  });

  it('an entry without any step-up carries a finding id', () => {
    const gaps = HIGH_RISK_MUTATIONS.filter((m) => m.stepUp === 'none' && !m.finding);
    expect(gaps.map((m) => m.id)).toEqual([]);
  });
});

describe('P14-T4 production sweep', () => {
  for (const m of HIGH_RISK_MUTATIONS as HighRiskMutation[]) {
    const gate = m.productionApproval ? 'approval' : m.stepUp === 'none' ? 'permission' : 'step-up';
    it(`${m.id}: refused without ${gate}, audited, reconciled`, async () => {
      const audits = () =>
        w.t.prisma.auditEvent.count({ where: { action: m.auditAction, result: 'success' } });
      const before = await audits();
      const o = await SCENARIOS[m.id]!();
      expect(
        { status: o.refused.status, code: code(o.refused) },
        `refusal: ${JSON.stringify(o.refused.body)}`,
      ).toEqual({ status: m.refusal.status, code: m.refusal.code });
      expect(o.accepted.status, `accepted: ${JSON.stringify(o.accepted.body)}`).toBeLessThan(300);
      if (!m.deferredAudit)
        expect(await audits(), `audit ${m.auditAction}`).toBeGreaterThan(before);
      const allowed = m.pendingStates.length ? m.pendingStates : m.finalStates;
      expect(allowed, 'state after acceptance (no fake success)').toContain(o.state);
      const failed = Object.entries(o.extra ?? {})
        .filter(([, ok]) => !ok)
        .map(([k]) => k);
      expect(failed).toEqual([]);
    });
  }
});
