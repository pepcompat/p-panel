import { beforeEach, describe, expect, it } from 'vitest';
import { mockFetch, resetMockState } from '@/mocks/adapter';
import { P13_IDS } from '@/mocks/p13-routes';
import { createApiClient } from '@/lib/api/client';
import { jobOutcome } from '@/lib/p13-gates';
import { isApiError } from '@/lib/api/errors';
import type { LoginSuccess } from '@/lib/api/types';
import type {
  AiPolicyView,
  AiTimelineView,
  ApprovalRequestView,
  ConsentDetails,
  McpClientStatusResult,
  McpClientView,
  McpClientWithSecret,
  McpInvocationView,
  McpToolView,
} from '@/lib/api/p13-types';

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
const su = (token: string) => ({ headers: { 'X-Step-Up': token } });
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

beforeEach(() => resetMockState());

describe('P13 mock: clients', () => {
  it('fixtures include a disabled and a revoked client; no secret or hash in any view', async () => {
    const a = client();
    await a.login('superadmin@ppanel.local');
    const xs = await a.c.list<McpClientView>('/mcp/clients');
    const st = Object.fromEntries(xs.items.map((x) => [x.id, x.status]));
    expect(st[P13_IDS.hermes]).toBe('disabled');
    expect(st[P13_IDS.legacy]).toBe('revoked');
    const raw = JSON.stringify(xs.items);
    expect(raw).not.toMatch(/secretHash|clientSecret|ppmcp_/);
  });

  it('create needs step-up; the secret is returned once and never again', async () => {
    const a = client();
    await a.login('superadmin@ppanel.local');
    const body = {
      name: 'CI bot',
      kind: 'custom',
      grantTypes: ['client_credentials'],
      redirectUris: [],
      scopes: ['fleet:read'],
      environments: ['uat'],
      serverGroupIds: [],
    };
    expect((await fail(a.c.post('/mcp/clients', body)))?.code).toBe('STEP_UP_REQUIRED');
    const r = await a.c.post<McpClientWithSecret>('/mcp/clients', body, su(await a.stepUp()));
    expect(r.clientSecret).toMatch(/^ppmcp_/);
    const again = await a.c.get<McpClientView>(`/mcp/clients/${r.client.id}`);
    expect(JSON.stringify(again)).not.toContain(r.clientSecret!);
    expect(JSON.stringify(window.sessionStorage)).not.toContain(r.clientSecret!);
    const bad = await fail(
      a.c.post(
        '/mcp/clients',
        { ...body, scopes: ['deploy:production:request'] },
        su(await a.stepUp()),
      ),
    );
    expect(bad?.status).toBe(422);
  });

  it('a viewer cannot administer MCP clients', async () => {
    const v = client();
    await v.login('user1@ppanel.local');
    expect((await fail(v.c.list('/mcp/clients')))?.status).toBe(403);
  });

  it('revoke cancels queued deployments, invalidates pending approvals, keeps finished ones honest', async () => {
    const a = client();
    await a.login('superadmin@ppanel.local');
    const r = await a.c.post<McpClientStatusResult>(
      `/mcp/clients/${P13_IDS.claude}/revoke`,
      undefined,
      su(await a.stepUp()),
    );
    expect(r.client.status).toBe('revoked');
    expect(r.cancelledDeployments).toEqual([P13_IDS.depPending]);
    expect(r.invalidatedApprovals).toBe(1);
    const apr = await a.c.get<ApprovalRequestView>(`/approvals/${P13_IDS.aprPending}`);
    expect(apr.status).toBe('invalidated');
    expect(apr.invalidatedReason).toMatch(/revoked/);
    expect(apr.allowedActions).toEqual([]);
    const tl = await a.c.get<AiTimelineView>(`/deployments/${P13_IDS.depPending}/ai-timeline`);
    expect(jobOutcome(tl.entries)).toBe('cancelled_by_revocation');
    const done = await a.c.get<AiTimelineView>(`/deployments/${P13_IDS.depReports}/ai-timeline`);
    expect(jobOutcome(done.entries)).toBe('completed');
    expect((await fail(a.c.post(`/mcp/clients/${P13_IDS.claude}/enable`)))?.code).toBe(
      'CLIENT_REVOKED',
    );
  });
});

describe('P13 mock: tools, policies, invocations', () => {
  it('tool catalog: shared tools, `allowed` per client, nothing shell-like', async () => {
    const a = client();
    await a.login('superadmin@ppanel.local');
    const all = (await a.c.list<McpToolView>('/mcp/tools')).items;
    expect(all.find((t) => t.name === 'w3_deployment_create')?.risk).toBe('HIGH');
    expect(all.every((t) => t.allowed === undefined)).toBe(true);
    const claude = (
      await a.c.list<McpToolView>('/mcp/tools', { query: { clientId: P13_IDS.claude } })
    ).items;
    expect(claude.find((t) => t.name === 'w3_deployment_create')?.allowed).toBe(true);
    const hermes = (
      await a.c.list<McpToolView>('/mcp/tools', { query: { clientId: P13_IDS.hermes } })
    ).items;
    expect(hermes.every((t) => t.allowed === false)).toBe(true);
    expect(all.some((t) => /shell|command|terminal|ssh_session|root/.test(t.name))).toBe(false);
  });

  it('policy changes need ai.admin + step-up and stay within the client scopes', async () => {
    const a = client();
    await a.login('superadmin@ppanel.local');
    expect(
      (await fail(a.c.patch('/mcp/policies/pol-claude-prod', { mode: 'dry_run' })))?.code,
    ).toBe('STEP_UP_REQUIRED');
    const p = await a.c.patch<AiPolicyView>(
      '/mcp/policies/pol-claude-prod',
      { mode: 'dry_run', tools: ['w3_deployment_create'] },
      su(await a.stepUp()),
    );
    expect(p.mode).toBe('dry_run');
    const outside = await fail(
      a.c.patch(
        '/mcp/policies/pol-claude-prod',
        { tools: ['w3_firewall_apply'] },
        su(await a.stepUp()),
      ),
    );
    expect(outside?.status).toBe(422);
  });

  it('denied invocations carry evidence; inputs come redacted', async () => {
    const a = client();
    await a.login('superadmin@ppanel.local');
    const denied = await a.c.list<McpInvocationView>('/mcp/invocations', {
      query: { outcome: 'denied' },
    });
    expect(denied.items.length).toBeGreaterThanOrEqual(3);
    const d = await a.c.get<McpInvocationView>(`/mcp/invocations/${P13_IDS.invDenied}`);
    expect(d.errorCode).toBe('SCOPE_DENIED');
    expect(d.deniedEvidence?.requiredScope).toBe('deploy:production:request');
    const all = await a.c.list<McpInvocationView>('/mcp/invocations', { query: { limit: 100 } });
    expect(JSON.stringify(all.items)).not.toMatch(/hunter|ppmcp_|eyJ/);
  });
});

describe('P13 mock: approvals', () => {
  it('inbox wraps P4 deployments awaiting approval next to AI requests, with all states', async () => {
    const a = client();
    await a.login('superadmin@ppanel.local');
    const all = (await a.c.list<ApprovalRequestView>('/approvals', { query: { limit: 100 } }))
      .items;
    const statuses = new Set(all.map((x) => x.status));
    for (const s of ['pending', 'invalidated', 'consumed', 'expired'])
      expect(statuses.has(s as never)).toBe(true);
    expect(all.find((x) => x.id === P13_IDS.aprPending)?.requestedBy.label).toBe(
      'AI: Claude Code — release',
    );
    expect(
      all.some((x) => x.id.startsWith('dep-') && x.target.applicationName === 'billing-api'),
    ).toBe(true);
  });

  it('owner of the AI client and the requester are refused; invalidated → 409; approver runs it', async () => {
    const owner = client();
    await owner.login('admin@ppanel.local');
    const own = await fail(
      owner.c.post(`/approvals/${P13_IDS.aprPending}/approve`, { planHash: 'x' }),
    );
    expect(own?.code).toBe('SELF_APPROVAL_FORBIDDEN');

    const sa = client();
    await sa.login('superadmin@ppanel.local');
    const self = await fail(
      sa.c.post(`/approvals/${P13_IDS.aprUser}/approve`, { planHash: 'x' }, su(await sa.stepUp())),
    );
    expect(self?.code).toBe('SELF_APPROVAL_FORBIDDEN');
    const inv = await sa.c.get<ApprovalRequestView>(`/approvals/${P13_IDS.aprInvalid}`);
    const r409 = await fail(
      sa.c.post(`/approvals/${inv.id}/approve`, { planHash: inv.planHash }, su(await sa.stepUp())),
    );
    expect(r409?.code).toBe('APPROVAL_INVALIDATED');
    const p = await sa.c.get<ApprovalRequestView>(`/approvals/${P13_IDS.aprPending}`);
    expect(
      (await fail(sa.c.post(`/approvals/${p.id}/approve`, { planHash: p.planHash })))?.code,
    ).toBe('STEP_UP_REQUIRED');
    const mismatch = await fail(
      sa.c.post(`/approvals/${p.id}/approve`, { planHash: 'f'.repeat(64) }, su(await sa.stepUp())),
    );
    expect(mismatch?.code).toBe('PLAN_HASH_MISMATCH');
    const ok = await sa.c.post<ApprovalRequestView>(
      `/approvals/${p.id}/approve`,
      { planHash: p.planHash },
      su(await sa.stepUp()),
    );
    expect(ok.status).toBe('approved');
    await sleep(1700);
    const used = await sa.c.get<ApprovalRequestView>(`/approvals/${p.id}`);
    expect(used.status).toBe('consumed');
    const tl = await sa.c.get<AiTimelineView>(`/deployments/${P13_IDS.depPending}/ai-timeline`);
    expect(tl.entries.find((e) => e.phase === 'queued')).toMatchObject({ actor: 'human' });
    expect(tl.entries.find((e) => e.phase === 'running')?.actor).toBe('center');
    const again = await fail(
      sa.c.post(`/approvals/${p.id}/approve`, { planHash: p.planHash }, su(await sa.stepUp())),
    );
    expect(again?.status).toBe(409);
  }, 15_000);

  it('approving a wrapped P4 deployment goes through the existing deployment route', async () => {
    const sa = client();
    await sa.login('superadmin@ppanel.local');
    const dep = (
      await sa.c.list<ApprovalRequestView>('/approvals', { query: { status: 'pending' } })
    ).items.find((x) => x.id.startsWith('dep-'))!;
    const r = await sa.c.post<ApprovalRequestView>(
      `/approvals/${dep.id}/approve`,
      { planHash: dep.planHash },
      su(await sa.stepUp()),
    );
    expect(r.status).toBe('approved');
    const d = await sa.c.get<{ status: string }>(`/deployments/${dep.subjectId}`);
    expect(d.status).not.toBe('awaiting_approval');
  });
});

describe('P13 mock: OAuth consent', () => {
  it('owner sees the request; state must match; deploy write scopes need step-up; single use', async () => {
    const sa = client();
    await sa.login('superadmin@ppanel.local');
    const d = await sa.c.get<ConsentDetails>(`/oauth/authorize/requests/${P13_IDS.consent}`);
    expect(d.client.name).toBe('Codex — dev & UAT');
    expect(d.stepUpRequired).toBe(true);
    const body = { requestId: P13_IDS.consent, state: P13_IDS.consentState, approve: true };
    expect(
      (await fail(sa.c.post('/oauth/authorize/decision', { ...body, state: 'x' })))?.status,
    ).toBe(400);
    expect((await fail(sa.c.post('/oauth/authorize/decision', body)))?.code).toBe(
      'STEP_UP_REQUIRED',
    );
    const ok = await sa.c.post<{ redirectTo: string }>(
      '/oauth/authorize/decision',
      body,
      su(await sa.stepUp()),
    );
    const u = new URL(ok.redirectTo);
    expect(u.origin + u.pathname).toBe(d.redirectUri);
    expect(u.searchParams.get('state')).toBe(P13_IDS.consentState);
    expect(u.searchParams.get('code')).toBeTruthy();
    expect((await fail(sa.c.get(`/oauth/authorize/requests/${P13_IDS.consent}`)))?.status).toBe(
      404,
    );
  });
  it('deny needs no step-up and returns access_denied', async () => {
    const sa = client();
    await sa.login('superadmin@ppanel.local');
    const r = await sa.c.post<{ redirectTo: string }>('/oauth/authorize/decision', {
      requestId: P13_IDS.consent,
      state: P13_IDS.consentState,
      approve: false,
    });
    expect(new URL(r.redirectTo).searchParams.get('error')).toBe('access_denied');
  });
  it('someone other than the owner gets 404', async () => {
    const a = client();
    await a.login('admin@ppanel.local');
    expect((await fail(a.c.get(`/oauth/authorize/requests/${P13_IDS.consent}`)))?.status).toBe(404);
  });
});
