import { beforeEach, describe, expect, it } from 'vitest';
import { pluginManifestSchema } from '@ppanel/shared-contracts';
import { mockFetch, resetMockState } from '@/mocks/adapter';
import { seedManifests } from '@/mocks/p12-routes';
import { createApiClient } from '@/lib/api/client';
import { isApiError } from '@/lib/api/errors';
import type { LoginSuccess } from '@/lib/api/types';
import type {
  CatalogEntry,
  DatabaseOperationAccepted,
  PluginDetailView,
  PluginOperationView,
  PluginPlanView,
  ServerDatabasesView,
  ServerPluginsView,
  ServerRuntimesView,
} from '@/lib/api/p12-types';
import { installDisplay, operationTone, planGate } from '@/lib/p12-gates';

function client() {
  let tok: string | null = null;
  const c = createApiClient({
    baseUrl: 'http://mock/api/v1',
    clientVersion: 't',
    fetch: mockFetch as typeof fetch,
    tokenStore: { get: () => tok, set: (t) => (tok = t) },
  });
  return {
    c,
    async login(email: string) {
      const r = await c.post<LoginSuccess | { mfaRequired: true; mfaToken: string }>(
        '/auth/login',
        { email, password: 'password' },
        { auth: false },
      );
      if ('mfaToken' in r) {
        const v = await c.post<LoginSuccess>(
          '/auth/mfa/verify',
          { mfaToken: r.mfaToken, code: '123456' },
          { auth: false },
        );
        tok = v.accessToken;
      } else tok = r.accessToken;
    },
    async stepUp() {
      return (await c.post<{ stepUpToken: string }>('/auth/step-up', { code: '123456' }))
        .stepUpToken;
    },
  };
}
type C = ReturnType<typeof client>['c'];
const fail = (p: Promise<unknown>) =>
  p.then(
    () => null,
    (e: unknown) => (isApiError(e) ? e : null),
  );
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const su = (token: string) => ({ headers: { 'X-Step-Up': token } });
const serverId = async (c: C, name: string) =>
  (await c.list<{ id: string; name: string }>('/servers', { query: { limit: 100 } })).items.find(
    (x) => x.name === name,
  )!.id;
async function waitPlan(c: C, id: string, until: (p: PluginPlanView) => boolean) {
  for (let i = 0; i < 40; i++) {
    const p = await c.get<PluginPlanView>(`/plugin-plans/${id}`);
    if (until(p)) return p;
    await sleep(250);
  }
  throw new Error('plan did not settle');
}

describe('P12 mock API', () => {
  beforeEach(() => {
    sessionStorage.clear();
    resetMockState();
  });

  it('every fixture manifest is valid under the shared manifest schema (no commands)', () => {
    for (const m of seedManifests()) {
      const r = pluginManifestSchema.safeParse(m);
      expect(r.success, `${m.id}: ${r.success ? '' : JSON.stringify(r.error.issues)}`).toBe(true);
    }
  });

  it('catalog: verified installable, unsupported and untrusted not installable', async () => {
    const { c, login } = client();
    await login('user1');
    const items = (await c.list<CatalogEntry>('/plugins', { query: { limit: 100 } })).items;
    const by = (id: string) => items.find((x) => x.id === id)!;
    expect(by('fail2ban').installable).toBe(true);
    expect(by('nginx')).toMatchObject({ support: 'unsupported', installable: false });
    expect(by('nginx').notInstallableReason).toBe('PLUGIN_UNSUPPORTED');
    expect(by('netdata')).toMatchObject({ trust: 'untrusted', installable: false });
    expect(by('netdata').trustError).toBe('SIGNATURE_INVALID');
    const detail = await c.get<PluginDetailView>('/plugins/netdata');
    expect(detail.manifest).toBeNull();
    const e = await fail(c.post('/plugins/nginx/plans', { serverIds: ['x'] }));
    expect(e?.code).toBe('PLUGIN_UNSUPPORTED');
  });

  it('PORT_IN_USE blocks PostgreSQL on app-uat-01; plan ends blocked and execute refuses', async () => {
    const { c, login } = client();
    await login('superadmin');
    const sid = await serverId(c, 'app-uat-01');
    const p0 = await c.post<PluginPlanView>('/plugins/postgresql/plans', {
      serverIds: [sid],
      options: { bind: 'localhost', port: 5432 },
    });
    expect(p0.status).toBe('preflighting');
    const p = await waitPlan(c, p0.planId, (x) => x.status !== 'preflighting');
    expect(p.status).toBe('blocked');
    expect(p.targets[0]!.preflight.findings.map((f) => f.code)).toContain('PORT_IN_USE');
    expect(planGate(p, []).canProceed).toBe(false);
    const e = await fail(c.post(`/plugin-plans/${p.planId}/execute`, {}));
    expect(e?.code).toBe('PREFLIGHT_FAILED');
  });

  it('rejects options the manifest does not allow (422 INVALID_OPTION)', async () => {
    const { c, login } = client();
    await login('superadmin');
    const sid = await serverId(c, 'dev-01');
    for (const options of [
      { banTime: '$(id)' },
      { banTime: '1h; rm -rf /' },
      { unknownKey: 'x' },
      { sshJail: 'true' },
    ]) {
      const e = await fail(c.post('/plugins/fail2ban/plans', { serverIds: [sid], options }));
      expect(e?.code, JSON.stringify(options)).toBe('INVALID_OPTION');
    }
  });

  it('install on dev-01 (no approval) runs to a verified install; the rolled-back state is replaced', async () => {
    const { c, login } = client();
    await login('superadmin');
    const sid = await serverId(c, 'dev-01');
    const before = await c.get<ServerPluginsView>(`/servers/${sid}/plugins`);
    const rb = before.installations.find((i) => i.pluginId === 'fail2ban')!;
    expect(rb.state).toBe('rolled_back');
    expect(installDisplay(rb).tone).not.toBe('ok');
    expect(rb.recovery.length).toBeGreaterThan(0);
    const p0 = await c.post<PluginPlanView>('/plugins/fail2ban/plans', {
      serverIds: [sid],
      options: { sshJail: true, banTime: '1h', maxRetry: '5' },
    });
    const p = await waitPlan(c, p0.planId, (x) => x.status !== 'preflighting');
    expect(p.status).toBe('ready');
    expect(p.approvalRequired).toBe(false);
    const ex = await c.post<PluginPlanView>(`/plugin-plans/${p.planId}/execute`, {
      planHash: p.planHash,
    });
    expect(ex.status).toBe('executing');
    const done = await waitPlan(c, p.planId, (x) => x.status !== 'executing');
    expect(done.status).toBe('completed');
    const op = await c.get<PluginOperationView>(
      `/plugin-operations/${done.targets[0]!.operationId}`,
    );
    expect(op.result?.verify?.ok).toBe(true);
    expect(operationTone(op)).toBe('ok');
    const after = await c.get<ServerPluginsView>(`/servers/${sid}/plugins`);
    const inst = after.installations.find((i) => i.pluginId === 'fail2ban')!;
    expect(installDisplay(inst).healthy).toBe(true);
  }, 20_000);

  it('production plan needs approval: self-approval 403, step-up required, then executes', async () => {
    const admin = client();
    await admin.login('admin');
    const sid = await serverId(admin.c, 'app-prod-02');
    const p0 = await admin.c.post<PluginPlanView>('/plugins/fail2ban/plans', {
      serverIds: [sid],
      options: {},
    });
    const p = await waitPlan(admin.c, p0.planId, (x) => x.status !== 'preflighting');
    expect(p.status).toBe('awaiting_approval');
    expect(p.approvalReasons).toContain('production');
    expect(p.targets[0]!.preflight.findings.map((f) => f.code)).toContain('SERVICE_EXISTS');
    expect(p.allowedActions).not.toContain('approve');
    const early = await fail(admin.c.post(`/plugin-plans/${p.planId}/execute`, {}));
    expect(early?.code).toMatch(/STEP_UP_REQUIRED|APPROVAL_REQUIRED/);

    const sa = client();
    await sa.login('superadmin');
    const tok = await sa.stepUp();
    // superadmin's own fixture plan → self approval refused
    const own = await sa.c.get<PluginPlanView>(
      '/plugin-plans/0193f12a-0000-7000-8000-000000000f01',
    );
    expect(own.status).toBe('awaiting_approval');
    expect(own.allowedActions).not.toContain('approve');
    const self = await fail(
      sa.c.post(`/plugin-plans/${own.planId}/approve`, { planHash: own.planHash }, su(tok)),
    );
    expect(self?.code).toBe('SELF_APPROVAL_FORBIDDEN');
    const noSu = await fail(sa.c.post(`/plugin-plans/${p.planId}/approve`, {}));
    expect(noSu?.code).toBe('STEP_UP_REQUIRED');
    const stale = await fail(
      sa.c.post(`/plugin-plans/${p.planId}/approve`, { planHash: 'f'.repeat(64) }, su(tok)),
    );
    expect(stale?.code).toBe('PLAN_HASH_MISMATCH');
    const ok = await sa.c.post<PluginPlanView>(
      `/plugin-plans/${p.planId}/approve`,
      { planHash: p.planHash },
      su(tok),
    );
    expect(ok.status).toBe('ready');
    // warnings must be acknowledged by code (server-side, like the API)
    const warnings = [
      ...new Set(
        ok.targets.flatMap((t) =>
          (t.preflight?.findings ?? []).filter((f) => f.severity === 'warning').map((f) => f.code),
        ),
      ),
    ];
    if (warnings.length) {
      const unacked = await fail(sa.c.post(`/plugin-plans/${p.planId}/execute`, {}, su(tok)));
      expect(unacked?.code).toBe('RISK_NOT_ACKNOWLEDGED');
    }
    const ex = await sa.c.post<PluginPlanView>(
      `/plugin-plans/${p.planId}/execute`,
      { acknowledgedWarnings: warnings },
      su(tok),
    );
    expect(ex.status).toBe('executing');
  }, 20_000);

  it('runtimes: app-scoped node beside system node; removing a bound runtime → 409 RUNTIME_IN_USE', async () => {
    const { c, login } = client();
    await login('superadmin');
    const sid = await serverId(c, 'dev-01');
    const rt = await c.get<ServerRuntimesView>(`/servers/${sid}/runtimes`);
    expect(rt.node.map((n) => n.scope).sort()).toEqual(['app', 'system']);
    const app = rt.node.find((n) => n.scope === 'app')!;
    expect(app.path).toMatch(/^\/opt\/ppanel\/runtimes\/node\//);
    expect(app.boundApplications.map((a) => a.name)).toContain('shop-web-dev');
    const e = await fail(
      c.post('/plugins/nodejs-app/plans', {
        serverIds: [sid],
        action: 'uninstall',
        versionId: app.version,
      }),
    );
    expect(e?.status).toBe(409);
    expect(e?.code).toBe('RUNTIME_IN_USE');
    // re-binding the app to the system node frees the runtime (metadata only)
    await c.post('/applications/app-shop-web-dev/runtime-binding', {
      runtime: 'node',
      version: '18.19.1',
      scope: 'system',
    });
    const p = await c.post<PluginPlanView>('/plugins/nodejs-app/plans', {
      serverIds: [sid],
      action: 'uninstall',
      versionId: app.version,
    });
    expect(p.action).toBe('uninstall');
  });

  it('databases: create returns no password anywhere; production create waits for approval', async () => {
    const { c, login } = client();
    await login('superadmin');
    const dev = await serverId(c, 'dev-01');
    const v = await c.get<ServerDatabasesView>(`/servers/${dev}/databases`);
    const inst = v.instances[0]!;
    expect(inst.bind).toBe('localhost');
    const bad = await fail(
      c.post(`/database-instances/${inst.id}/databases`, { name: 'x', password: 'hunter2' }),
    );
    expect(bad?.status).toBe(422);
    const badName = await fail(
      c.post(`/database-instances/${inst.id}/databases`, { name: 'Robert"); DROP' }),
    );
    expect(badName?.status).toBe(422);
    const r = await c.post<DatabaseOperationAccepted>(`/database-instances/${inst.id}/databases`, {
      name: 'reports_dev',
      applicationId: 'app-reports-dev',
      envKey: 'REPORTS_DB_PASSWORD',
    });
    expect(r.database.status).toBe('creating');
    expect(JSON.stringify(r)).not.toMatch(/password"\s*:/i);
    await sleep(1400);
    const after = await c.get<ServerDatabasesView>(`/servers/${dev}/databases`);
    expect(JSON.stringify(after)).not.toMatch(/"password"/i);
    expect(after.instances[0]!.managedDatabases.find((d) => d.name === 'reports_dev')?.status).toBe(
      'ready',
    );

    const prod = await serverId(c, 'app-prod-02');
    const pv = await c.get<ServerDatabasesView>(`/servers/${prod}/databases`);
    const noSu = await fail(
      c.post(`/database-instances/${pv.instances[0]!.id}/databases`, { name: 'billing' }),
    );
    expect(noSu?.code).toBe('STEP_UP_REQUIRED');
    const tok = (await c.post<{ stepUpToken: string }>('/auth/step-up', { code: '123456' }))
      .stepUpToken;
    const pr = await c.post<DatabaseOperationAccepted>(
      `/database-instances/${pv.instances[0]!.id}/databases`,
      { name: 'billing' },
      su(tok),
    );
    expect(pr.operation.status).toBe('awaiting_approval');
    expect(pr.operation.allowedActions).not.toContain('approve');
    const self = await fail(c.post(`/database-operations/${pr.operation.id}/approve`, {}, su(tok)));
    expect(self?.code).toBe('SELF_APPROVAL_FORBIDDEN');
  }, 15_000);
});
