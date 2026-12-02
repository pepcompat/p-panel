/**
 * 0.9.0-rc.2 gap closure (API_CONTRACTS §16): fleet-wide Nginx revision list, container runtime state,
 * backup lastRun.verifiedAt, audit actor/target labels.
 */
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { hashPassword } from '../../src/auth/password';
import { uuidv7 } from '../../src/common/ids';
import { bearer, bootApp, login, resetDb, type TestApp } from './helpers';
import { createManagedApp } from './p5-fixtures';

let t: TestApp;
let owner: string;
let ownerId: string;

beforeAll(async () => {
  t = await bootApp();
});
afterAll(async () => {
  await t.close();
});
beforeEach(async () => {
  t.limiter.reset();
  await resetDb(t.prisma);
  owner = await login(t, 'superadmin');
  ownerId = (await t.prisma.user.findUniqueOrThrow({ where: { email: 'superadmin@ppanel.local' } }))
    .id;
});

async function server(name: string, environment = 'development'): Promise<string> {
  const id = uuidv7();
  await t.prisma.server.create({
    data: { id, name, hostname: `${name}.example.test`, environment, status: 'online' },
  });
  return id;
}

async function scopedUser(role: string, serverId: string, name: string): Promise<string> {
  const email = `${name}@ppanel.local`;
  const id = uuidv7();
  await t.prisma.user.create({
    data: { id, email, displayName: name, passwordHash: await hashPassword('scoped-pass-123') },
  });
  await t.prisma.roleBinding.create({
    data: { id: uuidv7(), userId: id, roleKey: role, scopeType: 'server', scopeId: serverId },
  });
  const r = await t.http.post('/api/v1/auth/login').send({ email, password: 'scoped-pass-123' });
  expect(r.status, JSON.stringify(r.body)).toBe(200);
  return r.body.data.accessToken as string;
}

async function nginxApp(serverId: string, name: string): Promise<string> {
  const id = uuidv7();
  await t.prisma.application.create({
    data: {
      id,
      serverId,
      name,
      kind: 'nginx_proxy',
      ownershipMode: 'adopted',
      sourceFindingFingerprint: `fp:${id}`,
    },
  });
  return id;
}

async function revision(
  serverId: string,
  applicationId: string,
  status: string,
  createdBy: string,
  createdAt = new Date(),
): Promise<string> {
  const id = uuidv7();
  await t.prisma.nginxConfigRevision.create({
    data: {
      id,
      serverId,
      applicationId,
      status,
      files: [
        {
          path: '/etc/nginx/sites-enabled/a.conf',
          beforeSha256: 'a'.repeat(64),
          afterSha256: 'b'.repeat(64),
          diff: '--- a\n+++ b\n',
          content: 'server { listen 80; }\n',
        },
      ],
      planHash: 'c'.repeat(64),
      approvalRequired: true,
      createdBy,
      createdAt,
    },
  });
  return id;
}

// ================================================================== GET /nginx-revisions

describe('0.9.0-rc.2 GET /nginx-revisions (fleet-wide)', () => {
  it('defaults to awaiting_approval, list envelope, no diffs, labels; filters; sort; route not shadowed', async () => {
    const sA = await server('node-a', 'production');
    const sB = await server('node-b');
    const appA = await nginxApp(sA, 'site-a');
    const appB = await nginxApp(sB, 'site-b');
    const r1 = await revision(sA, appA, 'awaiting_approval', ownerId, new Date(Date.now() - 2000));
    const r2 = await revision(sB, appB, 'awaiting_approval', ownerId, new Date(Date.now() - 1000));
    // one open revision per application (partial unique index)
    const r3 = await revision(sA, await nginxApp(sA, 'site-a2'), 'draft', ownerId);
    const gone = await revision(sB, await nginxApp(sB, 'site-b2'), 'awaiting_approval', uuidv7()); // creator gone

    const res = await t.http.get('/api/v1/nginx-revisions').set(bearer(owner));
    expect(res.status, JSON.stringify(res.body)).toBe(200);
    expect(res.body.success).toBe(true);
    expect(res.body.paginate).toEqual({ page: 1, limit: 20, total: 3 });
    expect(res.body.data.map((x: { id: string }) => x.id)).toEqual([gone, r2, r1]);
    const first = res.body.data.find((x: { id: string }) => x.id === r1);
    expect(first).toMatchObject({
      applicationId: appA,
      serverId: sA,
      status: 'awaiting_approval',
      applicationName: 'site-a',
      serverName: 'node-a',
      serverEnvironment: 'production',
    });
    const owners = await t.prisma.user.findUniqueOrThrow({ where: { id: ownerId } });
    expect(first.createdByLabel).toBe(owners.displayName || owners.email);
    expect(first.files).toEqual([
      {
        path: '/etc/nginx/sites-enabled/a.conf',
        beforeSha256: 'a'.repeat(64),
        afterSha256: 'b'.repeat(64),
      },
    ]);
    expect(JSON.stringify(res.body)).not.toContain('server { listen 80');
    expect(res.body.data.find((x: { id: string }) => x.id === gone).createdByLabel).toBeNull();

    // comma list, filters, sort/order, paging
    const all = await t.http
      .get('/api/v1/nginx-revisions?status=draft,awaiting_approval&sort=created_at&order=asc')
      .set(bearer(owner));
    expect(all.status).toBe(200);
    expect(all.body.data.map((x: { id: string }) => x.id)).toEqual([r1, r2, r3, gone]);
    const byServer = await t.http
      .get(`/api/v1/nginx-revisions?status[in]=draft,awaiting_approval&server_id[eq]=${sA}`)
      .set(bearer(owner));
    expect(byServer.body.data.map((x: { id: string }) => x.id).sort()).toEqual([r1, r3].sort());
    const byApp = await t.http
      .get(`/api/v1/nginx-revisions?application_id[eq]=${appB}&limit=1&page=1&sort=updated_at`)
      .set(bearer(owner));
    expect(byApp.status).toBe(200);
    expect(byApp.body.paginate).toEqual({ page: 1, limit: 1, total: 1 });
    expect(byApp.body.data.map((x: { id: string }) => x.id)).toEqual([r2]);
    const page2 = await t.http.get('/api/v1/nginx-revisions?limit=2&page=2').set(bearer(owner));
    expect(page2.body.paginate).toEqual({ page: 2, limit: 2, total: 3 });
    expect(page2.body.data.map((x: { id: string }) => x.id)).toEqual([r1]);

    // the :id route still resolves (not shadowed) and keeps the diff
    const one = await t.http.get(`/api/v1/nginx-revisions/${r1}`).set(bearer(owner));
    expect(one.status).toBe(200);
    expect(one.body.data.files[0].diff).toBe('--- a\n+++ b\n');
  });

  it('422 VALIDATION_FAILED on an unknown status or sort; 400 on an unknown filter', async () => {
    for (const q of ['status=nope', 'status=draft,bogus', 'status[ne]=draft', 'sort=status']) {
      const res = await t.http.get(`/api/v1/nginx-revisions?${q}`).set(bearer(owner));
      expect(res.status, q).toBe(422);
      expect(res.body.error.code).toBe('VALIDATION_FAILED');
    }
    const bad = await t.http.get('/api/v1/nginx-revisions?plan_hash=x').set(bearer(owner));
    expect(bad.status).toBe(400);
    const lim = await t.http.get('/api/v1/nginx-revisions?limit=101').set(bearer(owner));
    expect(lim.status).toBe(400);
  });

  it('scope: a user bound to server A sees only A (filters cannot widen it); unauthenticated → 401', async () => {
    const sA = await server('node-a');
    const sB = await server('node-b');
    const rA = await revision(sA, await nginxApp(sA, 'site-a'), 'awaiting_approval', ownerId);
    const rB = await revision(sB, await nginxApp(sB, 'site-b'), 'awaiting_approval', ownerId);
    const viewerA = await scopedUser('viewer', sA, 'viewer-a');
    const res = await t.http.get('/api/v1/nginx-revisions').set(bearer(viewerA));
    expect(res.status).toBe(200);
    expect(res.body.data.map((x: { id: string }) => x.id)).toEqual([rA]);
    expect(res.body.paginate.total).toBe(1);
    expect(res.body.data[0].allowedActions).toEqual([]);
    // filtering explicitly on B does not widen the scope
    const other = await t.http
      .get(`/api/v1/nginx-revisions?server_id[eq]=${sB}`)
      .set(bearer(viewerA));
    expect(other.status).toBe(200);
    expect(other.body.data).toEqual([]);
    expect(JSON.stringify(other.body)).not.toContain(rB);

    const unauth = await t.http.get('/api/v1/nginx-revisions');
    expect(unauth.status).toBe(401);
  });
});

// ================================================================== container runtime state

describe('0.9.0-rc.2 ContainerAppConfig.runtimeState', () => {
  async function sample(
    serverId: string,
    appId: string,
    deploymentId: string | null,
    name: string,
    state: string,
    health: string | null,
    ageSec: number,
  ) {
    await t.prisma.containerSample.create({
      data: {
        serverId,
        name,
        appName: 'x',
        applicationId: appId,
        deploymentId,
        state,
        health,
        sampledAt: new Date(Date.now() - ageSec * 1000),
      },
    });
  }
  const containerOf = async (appId: string) => {
    const r = await t.http.get(`/api/v1/applications/${appId}`).set(bearer(owner));
    expect(r.status, JSON.stringify(r.body)).toBe(200);
    return r.body.data.container as {
      runtimeState: string;
      runtimeHealth: string | null;
      runtimeSampledAt: string | null;
    };
  };

  it('maps fresh samples; stale or missing → unknown; list uses the same values', async () => {
    const s = await server('node-a');
    const run = await createManagedApp(t, { serverId: s, name: 'run', createdBy: ownerId });
    const ex = await createManagedApp(t, { serverId: s, name: 'ex', createdBy: ownerId });
    const rs = await createManagedApp(t, { serverId: s, name: 'rs', createdBy: ownerId });
    const stale = await createManagedApp(t, { serverId: s, name: 'stale', createdBy: ownerId });
    const none = await createManagedApp(t, { serverId: s, name: 'none', createdBy: ownerId });
    const old = await createManagedApp(t, { serverId: s, name: 'old', createdBy: ownerId });

    await sample(s, run.appId, run.deploymentId, run.containerName, 'running', 'healthy', 5);
    await sample(s, ex.appId, ex.deploymentId, ex.containerName, 'exited', 'none', 5);
    await sample(s, rs.appId, rs.deploymentId, rs.containerName, 'restarting', 'starting', 5);
    await sample(s, stale.appId, stale.deploymentId, stale.containerName, 'running', 'healthy', 91);
    // a sample of an older deployment's container does not count for the current one
    await sample(s, old.appId, uuidv7(), 'ppanel-old-deadbeef', 'running', 'healthy', 1);

    const c1 = await containerOf(run.appId);
    expect(c1).toMatchObject({ runtimeState: 'running', runtimeHealth: 'healthy' });
    expect(Date.now() - new Date(c1.runtimeSampledAt!).getTime()).toBeLessThan(60_000);
    expect(await containerOf(ex.appId)).toMatchObject({
      runtimeState: 'stopped',
      runtimeHealth: null,
    });
    expect(await containerOf(rs.appId)).toMatchObject({
      runtimeState: 'restarting',
      runtimeHealth: 'starting',
    });
    const cs = await containerOf(stale.appId);
    expect(cs).toMatchObject({ runtimeState: 'unknown', runtimeHealth: null });
    expect(await containerOf(none.appId)).toEqual(
      expect.objectContaining({
        runtimeState: 'unknown',
        runtimeHealth: null,
        runtimeSampledAt: null,
      }),
    );
    expect(await containerOf(old.appId)).toMatchObject({
      runtimeState: 'unknown',
      runtimeSampledAt: null,
    });

    const list = await t.http.get('/api/v1/applications?limit=100').set(bearer(owner));
    expect(list.status).toBe(200);
    const byName = Object.fromEntries(
      list.body.data.map((a: { name: string; container: { runtimeState: string } }) => [
        a.name,
        a.container.runtimeState,
      ]),
    );
    expect(byName).toMatchObject({
      run: 'running',
      ex: 'stopped',
      rs: 'restarting',
      stale: 'unknown',
      none: 'unknown',
      old: 'unknown',
    });
  });

  it('removed current container → unknown even with a fresh sample', async () => {
    const s = await server('node-a');
    const a = await createManagedApp(t, { serverId: s, name: 'gone', createdBy: ownerId });
    await sample(s, a.appId, a.deploymentId, a.containerName, 'running', 'healthy', 1);
    await t.prisma.deployment.update({
      where: { id: a.deploymentId },
      data: { containerRemovedAt: new Date() },
    });
    expect(await containerOf(a.appId)).toMatchObject({
      runtimeState: 'unknown',
      runtimeHealth: null,
      runtimeSampledAt: null,
    });
  });
});

// ================================================================== backup lastRun.verifiedAt

describe('0.9.0-rc.2 BackupPolicyView.lastRun.verifiedAt', () => {
  it('carries the run verifiedAt (null when not verified)', async () => {
    const s = await server('node-a');
    const repoId = uuidv7();
    await t.prisma.backupRepository.create({
      data: {
        id: repoId,
        name: 'repo-1',
        baseUrl: 'https://backup.example.test',
        createdBy: ownerId,
      },
    });
    const policyId = uuidv7();
    await t.prisma.backupPolicy.create({
      data: {
        id: policyId,
        name: 'nightly',
        serverId: s,
        repositoryId: repoId,
        targets: [],
        scheduleCron: '0 3 * * *',
        timezone: 'UTC',
        retention: { keepDaily: 7 },
        verify: { check: 'weekly' },
        createdBy: ownerId,
        updatedBy: ownerId,
      },
    });
    const runId = uuidv7();
    await t.prisma.backupRun.create({
      data: {
        id: runId,
        policyId,
        serverId: s,
        repositoryId: repoId,
        trigger: 'manual',
        status: 'uploaded',
        targets: [],
        finishedAt: new Date(),
      },
    });
    const before = await t.http.get(`/api/v1/backup-policies/${policyId}`).set(bearer(owner));
    expect(before.status, JSON.stringify(before.body)).toBe(200);
    expect(before.body.data.lastRun).toMatchObject({ id: runId, verifiedAt: null });

    const at = new Date('2026-12-01T03:10:00.000Z');
    await t.prisma.backupRun.update({
      where: { id: runId },
      data: { verification: 'repository_checked', verifiedAt: at },
    });
    const after = await t.http.get(`/api/v1/backup-policies/${policyId}`).set(bearer(owner));
    expect(after.body.data.lastRun.verifiedAt).toBe(at.toISOString());
    const list = await t.http.get('/api/v1/backup-policies').set(bearer(owner));
    expect(list.body.data[0].lastRun.verifiedAt).toBe(at.toISOString());
  });
});

// ================================================================== audit labels

describe('0.9.0-rc.2 AuditEvent.actorLabel / targetLabel', () => {
  async function event(
    actorType: string,
    actorId: string | null,
    targetType: string | null,
    targetId: string | null,
  ) {
    const id = uuidv7();
    await t.prisma.auditEvent.create({
      data: {
        id,
        actorType,
        actorId,
        action: `test.${id.slice(-6)}`,
        targetType,
        targetId,
        result: 'success',
      },
    });
    return id;
  }

  it('resolves user / agent / mcp client actors and common targets; null for deleted or unknown', async () => {
    const s = await server('node-labels');
    const owners = await t.prisma.user.findUniqueOrThrow({ where: { id: ownerId } });
    const appId = await nginxApp(s, 'site-labels');
    const clientId = uuidv7();
    await t.prisma.mcpClient.create({
      data: {
        id: clientId,
        name: 'claude-desktop',
        kind: 'public',
        ownerUserId: ownerId,
        grantTypes: ['authorization_code'],
        scopes: [],
        environments: ['development'],
        createdBy: ownerId,
      },
    });
    const fpId = uuidv7();
    await t.prisma.firewallPolicy.create({
      data: { id: fpId, name: 'fw-web', createdBy: ownerId },
    });
    const deletedUser = uuidv7();

    const ids = {
      user: await event('user', ownerId, 'server', s),
      agent: await event('agent', s, 'application', appId),
      mcp: await event('mcp_client', clientId, 'mcp_client', clientId),
      fw: await event('user', ownerId, 'firewall_policy', fpId),
      deleted: await event('user', deletedUser, 'user', deletedUser),
      system: await event('system', null, 'job', uuidv7()),
      junk: await event('user', 'not-a-uuid', 'server', 'not-a-uuid'),
    };

    const res = await t.http
      .get('/api/v1/audit-events?limit=100&action[prefix]=test.')
      .set(bearer(owner));
    expect(res.status, JSON.stringify(res.body)).toBe(200);
    const byId = new Map(
      res.body.data.map((e: { id: string; actorLabel: unknown; targetLabel: unknown }) => [
        e.id,
        { actorLabel: e.actorLabel, targetLabel: e.targetLabel },
      ]),
    );
    const ownerLabel = owners.displayName || owners.email;
    expect(byId.get(ids.user)).toEqual({ actorLabel: ownerLabel, targetLabel: 'node-labels' });
    expect(byId.get(ids.agent)).toEqual({ actorLabel: 'node-labels', targetLabel: 'site-labels' });
    expect(byId.get(ids.mcp)).toEqual({
      actorLabel: 'claude-desktop',
      targetLabel: 'claude-desktop',
    });
    expect(byId.get(ids.fw)).toEqual({ actorLabel: ownerLabel, targetLabel: 'fw-web' });
    expect(byId.get(ids.deleted)).toEqual({ actorLabel: null, targetLabel: null });
    expect(byId.get(ids.system)).toEqual({ actorLabel: null, targetLabel: null });
    expect(byId.get(ids.junk)).toEqual({ actorLabel: null, targetLabel: null });

    // real audit rows written by the API (login) carry the user label too
    const logins = await t.http
      .get('/api/v1/audit-events?action[eq]=auth.login&limit=5')
      .set(bearer(owner));
    expect(logins.status).toBe(200);
    for (const e of logins.body.data as Array<{ actorId: string | null; actorLabel: unknown }>)
      if (e.actorId === ownerId) expect(e.actorLabel).toBe(ownerLabel);
  });
});
