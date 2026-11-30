import { beforeEach, describe, expect, it } from 'vitest';
import { mockFetch, resetMockState } from '@/mocks/adapter';
import { createApiClient } from '@/lib/api/client';
import { isApiError } from '@/lib/api/errors';
import type { LoginSuccess } from '@/lib/api/types';
import type {
  CloudFirewall,
  FirewallPolicy,
  FirewallPolicyDetail,
  FirewallRolloutDetail,
  FirewallServerView,
  ValidateResult,
} from '@/lib/api/p11-types';
import { blockedDetails, rolloutDisplay } from '@/lib/p11-gates';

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
const fail = (p: Promise<unknown>) =>
  p.then(
    () => null,
    (e: unknown) => (isApiError(e) ? e : null),
  );
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const su = (token: string) => ({ headers: { 'X-Step-Up': token } });
const policyByName = async (c: ReturnType<typeof client>['c'], name: string) => {
  const list = await c.list<FirewallPolicy>('/firewall/policies');
  const p = list.items.find((x) => x.name === name)!;
  return c.get<FirewallPolicyDetail>(`/firewall/policies/${p.id}`);
};
const serverId = async (c: ReturnType<typeof client>['c'], name: string) =>
  (await c.list<{ id: string; name: string }>('/servers', { query: { limit: 100 } })).items.find(
    (x) => x.name === name,
  )!.id;

describe('P11 mock API (shared validator verdicts)', () => {
  beforeEach(() => {
    sessionStorage.clear();
    resetMockState();
  });

  it('blocks a lockout plan with 422 MANAGEMENT_LOCKOUT and per-target LOCKOUT_SSH; nothing created', async () => {
    const { c, login } = client();
    await login('superadmin');
    const p = await policyByName(c, 'uat-ssh-lockdown');
    const v2 = p.versions.find((v) => v.version === 2)!;
    const plan = await c.post<ValidateResult>('/firewall/validate', {
      policyId: p.id,
      versionId: v2.id,
    });
    expect(plan.blocking).toBe(true);
    expect(plan.risk).toBe('critical');
    const codes = plan.targets.flatMap((t) => t.preflight.findings.map((f) => f.code));
    expect(codes).toContain('LOCKOUT_SSH');
    const before = (await c.list('/firewall/rollouts')).items.length;
    const e = await fail(c.post('/firewall/rollouts', { policyId: p.id, versionId: v2.id }));
    expect(e?.status).toBe(422);
    expect(e?.code).toBe('MANAGEMENT_LOCKOUT');
    const details = blockedDetails(e);
    expect(details?.some((d) => d.findings.some((f) => f.code === 'LOCKOUT_SSH'))).toBe(true);
    expect((await c.list('/firewall/rollouts')).items.length).toBe(before);
  });

  it('production rollout: awaiting approval, self-approval 403, approve with step-up, high risk ack, canary then completed', async () => {
    const admin = client();
    await admin.login('admin');
    const p = await policyByName(admin.c, 'prod-web');
    const v3 = p.versions.find((v) => v.version === 3)!;
    const plan = await admin.c.post<ValidateResult>('/firewall/validate', {
      policyId: p.id,
      versionId: v3.id,
    });
    expect(plan.blocking).toBe(false);
    expect(plan.requiredAcknowledgements).toContain('DB_PORT_PUBLIC');
    const r = await admin.c.post<FirewallRolloutDetail>('/firewall/rollouts', {
      policyId: p.id,
      versionId: v3.id,
    });
    expect(r.status).toBe('awaiting_approval');
    expect(r.targets[0]!.stage).toBe('canary');
    expect(r.allowedActions).not.toContain('approve');
    // start before approval is refused
    const early = await fail(admin.c.post(`/firewall/rollouts/${r.id}/start`, {}));
    expect(early?.code).toBe('APPROVAL_REQUIRED');

    const sa = client();
    await sa.login('superadmin');
    const tok = await sa.stepUp();
    // superadmin's own awaiting rollout: self-approval refused
    const own = (await sa.c.list<FirewallRolloutDetail>('/firewall/rollouts')).items.find(
      (x) => x.id === 'fwr-web-v2',
    )!;
    const self = await fail(
      sa.c.post(`/firewall/rollouts/${own.id}/approve`, { planHash: own.planHash }, su(tok)),
    );
    expect(self?.code).toBe('SELF_APPROVAL_FORBIDDEN');
    // no step-up → 403 STEP_UP_REQUIRED
    const noSu = await fail(
      sa.c.post(`/firewall/rollouts/${r.id}/approve`, { planHash: r.planHash }),
    );
    expect(noSu?.code).toBe('STEP_UP_REQUIRED');
    const ok = await sa.c.post<FirewallRolloutDetail>(
      `/firewall/rollouts/${r.id}/approve`,
      { planHash: r.planHash },
      su(tok),
    );
    expect(ok.status).toBe('ready');
    const unacked = await fail(sa.c.post(`/firewall/rollouts/${r.id}/start`, {}, su(tok)));
    expect(unacked?.code).toBe('RISK_NOT_ACKNOWLEDGED');
    await sa.c.post(
      `/firewall/rollouts/${r.id}/start`,
      { acknowledgedRisks: ['DB_PORT_PUBLIC'] },
      su(tok),
    );
    let d = await sa.c.get<FirewallRolloutDetail>(`/firewall/rollouts/${r.id}`);
    expect(d.status).toBe('running');
    expect(d.targets[0]!.status).toBe('applying');
    expect(d.targets.slice(1).every((t) => t.status === 'pending')).toBe(true);
    for (let i = 0; i < 40 && d.status === 'running'; i++) {
      await sleep(700);
      d = await sa.c.get<FirewallRolloutDetail>(`/firewall/rollouts/${r.id}`);
    }
    expect(d.status).toBe('completed');
    expect(d.targets.every((t) => t.status === 'committed')).toBe(true);
    expect(
      d.targets.every((t) => t.verification?.probeOk && t.verification.heartbeatAfterApply),
    ).toBe(true);
    expect(rolloutDisplay(d).tone).toBe('ok');
  }, 60_000);

  it('partially applied rollout: retry re-runs the rolled-back target and completes', async () => {
    const { c, login } = client();
    await login('admin');
    let d = await c.get<FirewallRolloutDetail>('/firewall/rollouts/fwr-uat-partial');
    expect(d.status).toBe('partially_applied');
    expect(rolloutDisplay(d)).toMatchObject({ partial: true, tone: 'warn' });
    expect(d.allowedActions).toEqual(expect.arrayContaining(['retry', 'restore']));
    await c.post('/firewall/rollouts/fwr-uat-partial/retry');
    for (let i = 0; i < 40 && d.status !== 'completed'; i++) {
      await sleep(700);
      d = await c.get<FirewallRolloutDetail>('/firewall/rollouts/fwr-uat-partial');
    }
    expect(d.status).toBe('completed');
  }, 60_000);

  it('drift: DRIFT_UNREVIEWED blocks plans until reviewed with step-up', async () => {
    const { c, login, stepUp } = client();
    await login('superadmin');
    const id = await serverId(c, 'db-prod-01');
    const v = await c.get<FirewallServerView>(`/firewall/servers/${id}`);
    expect(v.drift).toMatchObject({ drift: true, reviewed: false });
    expect(v.diff?.removed.map((r) => r.id)).toContain('manual-hotfix');
    const p = await policyByName(c, 'db-private');
    const plan = await c.post<ValidateResult>('/firewall/validate', {
      policyId: p.id,
      versionId: p.latestVersionId,
    });
    expect(plan.targets[0]!.preflight.findings.map((f) => f.code)).toContain('DRIFT_UNREVIEWED');
    expect(
      await fail(c.post(`/firewall/servers/${id}/drift/review`, { note: 'checked' })),
    ).toMatchObject({
      code: 'STEP_UP_REQUIRED',
    });
    const after = await c.post<FirewallServerView>(
      `/firewall/servers/${id}/drift/review`,
      { note: 'hotfix by oncall, superseded' },
      su(await stepUp()),
    );
    expect(after.drift.reviewed).toBe(true);
    const again = await c.post<ValidateResult>('/firewall/validate', {
      policyId: p.id,
      versionId: p.latestVersionId,
    });
    expect(again.targets[0]!.preflight.findings.map((f) => f.code)).not.toContain(
      'DRIFT_UNREVIEWED',
    );
  });

  it('policies: versions are validated by the shared rule schema; DO write toggle needs step-up', async () => {
    const { c, login, stepUp } = client();
    await login('superadmin');
    const p = await policyByName(c, 'dev-baseline');
    const bad = await fail(
      c.post(`/firewall/policies/${p.id}/versions`, {
        rules: [{ id: 'x', direction: 'in', action: 'allow', protocol: 'tcp', ports: '70000' }],
        defaults: { inbound: 'accept', outbound: 'accept' },
      }),
    );
    expect(bad?.status).toBe(422);
    const raw = await fail(
      c.post(`/firewall/policies/${p.id}/versions`, {
        rules: [
          { id: 'x', direction: 'in', action: 'allow', protocol: 'tcp', raw: '-A INPUT -j ACCEPT' },
        ],
        defaults: { inbound: 'accept', outbound: 'accept' },
      }),
    );
    expect(raw?.status).toBe(422);
    const cloud = await c.list<CloudFirewall>('/firewall/cloud');
    expect(cloud.items.every((x) => !x.firewallWrite)).toBe(true);
    const integ = cloud.items[0]!.integrationId;
    expect(
      await fail(c.post(`/provider-integrations/${integ}/firewall-write`, { enabled: true })),
    ).toMatchObject({ code: 'STEP_UP_REQUIRED' });
    await c.post(
      `/provider-integrations/${integ}/firewall-write`,
      { enabled: true },
      su(await stepUp()),
    );
    expect((await c.list<CloudFirewall>('/firewall/cloud')).items[0]!.firewallWrite).toBe(true);
  });
});
