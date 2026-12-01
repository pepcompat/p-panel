/**
 * P13 Center side: OAuth 2.1 AS (metadata, authorize + consent + PKCE, client_credentials, rotating
 * refresh + reuse detection, revocation, token exchange for the MCP service only), MCP principal
 * route binding, AI deploy flow (UAT, production approval, idempotency, ALREADY_DEPLOYED, policies),
 * approval engine (AI_CANNOT_APPROVE, owner cannot approve, invalidation), client revocation.
 */
import { createHash, randomBytes } from 'node:crypto';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  agentCall,
  bearer,
  bootApp,
  enrollAgent,
  type EnrolledAgent,
  heartbeatBody,
  login,
  resetDb,
  stepUpToken,
  type TestApp,
} from './helpers';

const SERVICE_SECRET = 'svc-secret-for-tests-0123456789abcdef';
const RESOURCE = 'http://localhost:4200/mcp';
const img = (c: string) => `lab-registry:5000/ppanel-test/web@sha256:${c.repeat(64)}`;
const COMMIT = '1234567890abcdef1234567890abcdef12345678';
const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const AT = 'urn:ietf:params:oauth:token-type:access_token';

let t: TestApp;
let port: number;
let owner: string; // superadmin (platform_owner): owns the AI clients
let admin: string; // ops_admin: second human approver
let ownerSu: string;
let seq = 1;

beforeAll(async () => {
  t = await bootApp({
    PPANEL_MCP_SERVICE_SECRET: SERVICE_SECRET,
    PPANEL_MCP_RESOURCE_URL: RESOURCE,
  });
  port = await t.gateway.start(0, '127.0.0.1');
});
afterAll(async () => {
  await t.gateway.stop();
  await t.close();
});
beforeEach(async () => {
  t.limiter.reset();
  await resetDb(t.prisma);
  owner = await login(t, 'superadmin');
  admin = await login(t, 'admin');
  ownerSu = await stepUpToken(t, owner);
});

// ------------------------------------------------------------------ helpers

const basic = (id: string, secret: string) =>
  `Basic ${Buffer.from(`${encodeURIComponent(id)}:${encodeURIComponent(secret)}`).toString('base64')}`;

function form(path: string, body: Record<string, string>, auth?: string) {
  let r = t.http.post(`/api/v1/oauth/${path}`).type('form');
  if (auth) r = r.set('Authorization', auth);
  return r.send(body);
}

async function api(
  method: 'get' | 'post' | 'patch' | 'delete',
  url: string,
  token: string,
  body?: unknown,
  headers: Record<string, string> = {},
) {
  let req = t.http[method](`/api/v1${url}`).set(bearer(token));
  for (const [k, v] of Object.entries(headers)) req = req.set(k, v);
  return body === undefined ? req : req.send(body as object);
}

async function server(env: 'uat' | 'production' | 'development'): Promise<EnrolledAgent> {
  const a = await enrollAgent(t, owner, { environment: env });
  const r = await agentCall(port, a.creds, 'POST', '/agent/v1/heartbeat', {
    ...heartbeatBody(seq++),
    metrics: { cpuPct: 10, memPct: 30, diskPct: 50, load1: 0.2, uptimeSec: 100 },
  });
  expect(r.status).toBe(200);
  const ownerId = (
    await t.prisma.user.findFirstOrThrow({ where: { email: 'superadmin@ppanel.local' } })
  ).id;
  await t.prisma.managedRouting.create({
    data: {
      serverId: a.serverId,
      status: 'enabled',
      revisionId: '01900000-0000-7000-8000-000000000001',
      planHash: 'a'.repeat(64),
      approvalRequired: env === 'production',
      createdBy: ownerId,
    },
  });
  return a;
}

async function app(a: EnrolledAgent, name: string) {
  const r = await api('post', '/applications', owner, {
    serverId: a.serverId,
    name,
    domains: [`${name}.example.lab`],
    containerPort: 8080,
    healthcheck: { path: '/healthz' },
  });
  expect(r.status, JSON.stringify(r.body)).toBe(201);
  return r.body.data.id as string;
}

async function client(body: Record<string, unknown>) {
  const r = await api(
    'post',
    '/mcp/clients',
    owner,
    {
      name: 'agent',
      kind: 'claude_code',
      grantTypes: ['client_credentials'],
      environments: ['development', 'uat', 'production'],
      ...body,
    },
    { 'X-Step-Up': ownerSu },
  );
  expect(r.status, JSON.stringify(r.body)).toBe(201);
  return { id: r.body.data.client.id as string, secret: r.body.data.clientSecret as string };
}

async function policy(clientId: string, environment: string, mode = 'active') {
  const r = await api(
    'post',
    '/mcp/policies',
    owner,
    { clientId, environment, mode },
    { 'X-Step-Up': ownerSu },
  );
  expect(r.status, JSON.stringify(r.body)).toBe(201);
  return r.body.data.id as string;
}

async function cc(c: { id: string; secret: string }, scope?: string) {
  const r = await form(
    'token',
    { grant_type: 'client_credentials', resource: RESOURCE, ...(scope ? { scope } : {}) },
    basic(c.id, c.secret),
  );
  expect(r.status, JSON.stringify(r.body)).toBe(200);
  return r.body.access_token as string;
}

function exchangeRaw(subject: string, tool: string, extra: Record<string, string> = {}) {
  return form(
    'token',
    {
      grant_type: EXCHANGE,
      subject_token: subject,
      subject_token_type: AT,
      audience: 'center-api',
      tool,
      ...extra,
    },
    basic('ppanel-mcp-server', SERVICE_SECRET),
  );
}

async function exchange(subject: string, tool: string, extra: Record<string, string> = {}) {
  const r = await exchangeRaw(subject, tool, extra);
  expect(r.status, JSON.stringify(r.body)).toBe(200);
  return r.body.access_token as string;
}

const pkce = () => {
  const verifier = randomBytes(32).toString('base64url');
  return { verifier, challenge: createHash('sha256').update(verifier).digest('base64url') };
};

// ------------------------------------------------------------------ OAuth AS

describe('OAuth 2.1 authorization server', () => {
  it('metadata at the RFC 8414 location + alias, JWKS with the current key', async () => {
    const a = await t.http.get('/.well-known/oauth-authorization-server/api/v1/oauth');
    const b = await t.http.get('/api/v1/oauth/.well-known/oauth-authorization-server');
    expect(a.status).toBe(200);
    expect(a.body).toEqual(b.body);
    expect(a.body).toMatchObject({
      issuer: 'http://localhost:4000/api/v1/oauth',
      token_endpoint: 'http://localhost:4000/api/v1/oauth/token',
      code_challenge_methods_supported: ['S256'],
    });
    expect(a.body.grant_types_supported).toContain(EXCHANGE);
    const j = await t.http.get('/api/v1/oauth/jwks');
    expect(j.body.keys.length).toBeGreaterThanOrEqual(1);
    expect(j.body.keys[0]).toMatchObject({ kty: 'OKP', crv: 'Ed25519', alg: 'EdDSA' });
    expect(JSON.stringify(j.body)).not.toContain('"d"');
  });

  it('client_credentials: secret, resource and scope checks; token response never contains a refresh token', async () => {
    const c = await client({ scopes: ['fleet:read', 'deploy:read'] });
    expect(c.secret).toMatch(/^ppmcs_/);
    const bad = await form(
      'token',
      { grant_type: 'client_credentials', resource: RESOURCE },
      basic(c.id, 'nope'),
    );
    expect(bad.status).toBe(401);
    expect(bad.body.error).toBe('invalid_client');
    const res = await form(
      'token',
      { grant_type: 'client_credentials', resource: 'http://evil.test/mcp' },
      basic(c.id, c.secret),
    );
    expect(res.body.error).toBe('invalid_target');
    const sc = await form(
      'token',
      { grant_type: 'client_credentials', resource: RESOURCE, scope: 'deploy:uat' },
      basic(c.id, c.secret),
    );
    expect(sc.body.error).toBe('invalid_scope');
    const ok = await form(
      'token',
      { grant_type: 'client_credentials', resource: RESOURCE, scope: 'fleet:read' },
      basic(c.id, c.secret),
    );
    expect(ok.status).toBe(200);
    expect(ok.headers['cache-control']).toBe('no-store');
    expect(ok.body).toMatchObject({ token_type: 'Bearer', expires_in: 600, scope: 'fleet:read' });
    expect(ok.body.refresh_token).toBeUndefined();
    // the MCP access token (aud = MCP resource) is NOT a Center token
    const direct = await t.http.get('/api/v1/servers').set(bearer(ok.body.access_token));
    expect(direct.status).toBe(401);
  });

  it('authorization_code + PKCE via consent (step-up for deploy:*), rotating refresh with reuse detection, revocation', async () => {
    const redirect = 'http://127.0.0.1:33418/callback';
    const c = await client({
      grantTypes: ['authorization_code'],
      redirectUris: [redirect],
      scopes: ['fleet:read', 'deploy:uat'],
    });
    expect(c.secret).toBeNull();
    const p = pkce();
    const q = new URLSearchParams({
      response_type: 'code',
      client_id: c.id,
      redirect_uri: redirect,
      scope: 'fleet:read deploy:uat',
      state: 'st-123',
      code_challenge: p.challenge,
      code_challenge_method: 'S256',
      resource: RESOURCE,
    });
    // unregistered redirect → never redirected
    const evil = await t.http.get(
      `/api/v1/oauth/authorize?${q.toString().replace(encodeURIComponent(redirect), encodeURIComponent('https://evil.test/cb'))}`,
    );
    expect(evil.status).toBe(400);
    const az = await t.http.get(`/api/v1/oauth/authorize?${q}`);
    expect(az.status).toBe(302);
    const consentUrl = new URL(az.headers.location as string);
    expect(consentUrl.pathname).toBe('/oauth/consent');
    const reqId = consentUrl.searchParams.get('request')!;
    // only the owner sees / decides the request
    expect((await api('get', `/oauth/authorize/requests/${reqId}`, admin)).status).toBe(404);
    const view = await api('get', `/oauth/authorize/requests/${reqId}`, owner);
    expect(view.body.data).toMatchObject({
      stepUpRequired: true,
      scopes: ['fleet:read', 'deploy:uat'],
    });
    const noSu = await api('post', '/oauth/authorize/decision', owner, {
      requestId: reqId,
      state: 'st-123',
      approve: true,
    });
    expect(noSu.body.error.code).toBe('STEP_UP_REQUIRED');
    const badState = await api(
      'post',
      '/oauth/authorize/decision',
      owner,
      { requestId: reqId, state: 'other', approve: true },
      { 'X-Step-Up': ownerSu },
    );
    expect(badState.status).toBe(400);
    const cross = await api(
      'post',
      '/oauth/authorize/decision',
      owner,
      { requestId: reqId, state: 'st-123', approve: true },
      { 'X-Step-Up': ownerSu, Origin: 'https://evil.test' },
    );
    expect(cross.status).toBe(403);
    // the consent page doesn't know the client's state: the Center echoes the stored one
    const dec = await api(
      'post',
      '/oauth/authorize/decision',
      owner,
      { requestId: reqId, approve: true },
      { 'X-Step-Up': ownerSu, Origin: 'http://localhost:3100' },
    );
    expect(dec.status, JSON.stringify(dec.body)).toBe(200);
    const back = new URL(dec.body.data.redirectTo);
    expect(back.origin + back.pathname).toBe(redirect);
    expect(back.searchParams.get('state')).toBe('st-123');
    const code = back.searchParams.get('code')!;

    const base = {
      grant_type: 'authorization_code',
      client_id: c.id,
      code,
      redirect_uri: redirect,
      resource: RESOURCE,
    };
    const wrongV = await form('token', { ...base, code_verifier: pkce().verifier });
    expect(wrongV.body.error).toBe('invalid_grant');
    const wrongR = await form('token', {
      ...base,
      redirect_uri: `${redirect}x`,
      code_verifier: p.verifier,
    });
    expect(wrongR.body.error).toBe('invalid_grant');
    const tok = await form('token', { ...base, code_verifier: p.verifier });
    expect(tok.status, JSON.stringify(tok.body)).toBe(200);
    expect(tok.body.refresh_token).toMatch(/^ppmrt_/);
    // rotating refresh
    const r1 = await form('token', {
      grant_type: 'refresh_token',
      client_id: c.id,
      refresh_token: tok.body.refresh_token,
    });
    expect(r1.status, JSON.stringify(r1.body)).toBe(200);
    expect(r1.body.refresh_token).not.toBe(tok.body.refresh_token);
    expect((await exchangeRaw(r1.body.access_token, '_discovery')).status).toBe(200);
    // reuse of the rotated token → family revoked, including the newest access token
    const reuse = await form('token', {
      grant_type: 'refresh_token',
      client_id: c.id,
      refresh_token: tok.body.refresh_token,
    });
    expect(reuse.body.error).toBe('invalid_grant');
    const after = await form('token', {
      grant_type: 'refresh_token',
      client_id: c.id,
      refresh_token: r1.body.refresh_token,
    });
    expect(after.body.error).toBe('invalid_grant');
    expect((await exchangeRaw(r1.body.access_token, '_discovery')).body.error).toBe(
      'invalid_grant',
    );
    const replay = await form('token', { ...base, code_verifier: p.verifier });
    expect(replay.body.error).toBe('invalid_grant');
    expect(
      await t.prisma.auditEvent.count({ where: { action: 'mcp.token.revoke', result: 'denied' } }),
    ).toBeGreaterThan(0);
  });

  it('RFC 7009 revocation of an access token → exchange refused', async () => {
    const c = await client({ scopes: ['fleet:read'] });
    const at = await cc(c);
    expect((await exchangeRaw(at, 'w3_servers_list')).status).toBe(200);
    const rv = await form('revoke', { token: at }, basic(c.id, c.secret));
    expect(rv.status).toBe(200);
    expect((await exchangeRaw(at, 'w3_servers_list')).body.error).toBe('invalid_grant');
  });
});

// ------------------------------------------------------------------ token exchange + route binding

describe('token exchange and the MCP principal', () => {
  it('only the MCP service credential can exchange; FORBIDDEN_TOOL is recorded; tokens are tool-bound', async () => {
    const c = await client({ scopes: ['fleet:read'] });
    const at = await cc(c);
    // an MCP client cannot exchange for itself
    const self = await form(
      'token',
      {
        grant_type: EXCHANGE,
        subject_token: at,
        subject_token_type: AT,
        audience: 'center-api',
        tool: 'w3_servers_list',
      },
      basic(c.id, c.secret),
    );
    expect(self.status).toBe(401);
    const wrongSvc = await form(
      'token',
      {
        grant_type: EXCHANGE,
        subject_token: at,
        subject_token_type: AT,
        audience: 'center-api',
        tool: 'w3_servers_list',
      },
      basic('ppanel-mcp-server', 'wrong-secret-wrong-secret-wrong-secret'),
    );
    expect(wrongSvc.status).toBe(401);
    // tool outside the effective set → 403 FORBIDDEN_TOOL + denied invocation row
    const ft = await exchangeRaw(at, 'w3_deployment_create', { correlation_id: 'corr-0000-0001' });
    expect(ft.status).toBe(403);
    expect(ft.body).toMatchObject({ error: 'access_denied', code: 'FORBIDDEN_TOOL' });
    const denied = await t.prisma.mcpToolInvocation.findFirstOrThrow({
      where: { correlationId: 'corr-0000-0001' },
    });
    expect(denied).toMatchObject({ outcome: 'denied', errorCode: 'FORBIDDEN_TOOL' });

    const ct = await exchange(at, 'w3_servers_list', {
      input: JSON.stringify({ limit: 5, password: 'p4ss' }),
    });
    const list = await api('get', '/servers', ct);
    expect(list.status).toBe(200);
    // bound to its tool: other mapped routes, unmapped routes and approval routes are refused
    expect((await api('get', '/applications', ct)).body.error.code).toBe('SCOPE_DENIED');
    expect((await api('get', '/users', ct)).body.error.code).toBe('SCOPE_DENIED');
    expect((await api('get', '/mcp/policies', ct)).body.error.code).toBe('SCOPE_DENIED');
    expect((await api('post', '/mcp/clients', ct, {})).body.error.code).toBe('SCOPE_DENIED');
    expect(
      (
        await api('post', `/approvals/${'0'.repeat(8)}-0000-7000-8000-000000000000/approve`, ct, {
          planHash: 'x'.repeat(64),
        })
      ).body.error.code,
    ).toBe('AI_CANNOT_APPROVE');
    const inv = await t.prisma.mcpToolInvocation.findFirstOrThrow({
      where: { tool: 'w3_servers_list' },
    });
    await new Promise((r) => setTimeout(r, 200));
    const inv2 = await t.prisma.mcpToolInvocation.findUniqueOrThrow({ where: { id: inv.id } });
    expect(inv2.centerCalls).toBe(6);
    expect(inv2.outcome).toBe('denied');
    expect(JSON.stringify(inv2.inputRedacted)).not.toContain('p4ss');

    // discovery token: effective rights only
    const disc = await exchange(at, '_discovery');
    const me = await api('get', '/mcp/self', disc);
    expect(me.status).toBe(200);
    expect(me.body.data).toMatchObject({ scopes: ['fleet:read'], policies: [] });
    expect(me.body.data.allowedTools).toEqual([
      'w3_servers_list',
      'w3_server_get',
      'w3_server_health',
    ]);
    expect((await api('get', '/servers', disc)).body.error.code).toBe('SCOPE_DENIED');
    // the MCP server can only worsen the recorded outcome
    const disc2 = await exchange(at, '_discovery');
    const rep = await api('post', '/mcp/invocations/current/result', disc2, {
      outcome: 'error',
      errorCode: 'TOOL_FAILED',
    });
    expect(rep.body.data).toMatchObject({ outcome: 'error', errorCode: 'TOOL_FAILED' });
    const rep2 = await api('post', '/mcp/invocations/current/result', disc2, { outcome: 'ok' });
    expect(rep2.body.data.outcome).toBe('error');
  });

  it('rights shrink with the owner: a demoted owner loses the tools', async () => {
    const devUser = await t.prisma.user.findFirstOrThrow({
      where: { email: 'user1@ppanel.local' },
    });
    const c = await client({ scopes: ['fleet:read', 'deploy:uat'], ownerUserId: devUser.id }); // viewer owner
    const at = await cc(c);
    const disc = await exchange(at, '_discovery');
    const me = await api('get', '/mcp/self', disc);
    expect(me.body.data.allowedTools).not.toContain('w3_deployment_create');
    expect((await exchangeRaw(at, 'w3_deployment_create')).body.code).toBe('FORBIDDEN_TOOL');
  });
});

// ------------------------------------------------------------------ AI deploy flow + approvals

describe('AI deploy flow (§5) and approval engine (§4)', () => {
  it('UAT: policy required, deploy, idempotent replay, conflict, ALREADY_DEPLOYED, dry_run', async () => {
    const uat = await server('uat');
    const appId = await app(uat, 'uatweb');
    const c = await client({ scopes: ['deploy:read', 'deploy:uat'] });
    const at = await cc(c);
    const call = async (body: Record<string, unknown>, key?: string) => {
      const tok = await exchange(at, 'w3_deployment_create');
      return api(
        'post',
        `/applications/${appId}/deployments`,
        tok,
        body,
        key ? { 'Idempotency-Key': key } : {},
      );
    };
    expect((await call({ image: img('a') })).body.error.code).toBe('IDEMPOTENCY_KEY_REQUIRED');
    expect((await call({ image: img('a') }, 'key-00000001')).body.error.code).toBe('POLICY_DENIED');
    const pid = await policy(c.id, 'uat', 'dry_run');
    const dry = await call({ image: img('a'), sourceRef: { commitSha: COMMIT } }, 'key-dry-0001');
    expect(dry.status, JSON.stringify(dry.body)).toBe(200);
    expect(dry.body.data).toMatchObject({
      dryRun: true,
      plan: { environment: 'uat', approvalRequired: false },
    });
    expect(await t.prisma.deployment.count()).toBe(0);
    await api('patch', `/mcp/policies/${pid}`, owner, { mode: 'active' }, { 'X-Step-Up': ownerSu });

    const r1 = await call({ image: img('a'), sourceRef: { commitSha: COMMIT } }, 'key-00000002');
    expect(r1.status, JSON.stringify(r1.body)).toBe(202);
    const dep = r1.body.data.deployment;
    expect(dep).toMatchObject({ status: 'pulling', createdByLabel: 'AI: agent' });
    expect(r1.body.data.requiredApproval).toBeNull();
    const again = await call({ image: img('a'), sourceRef: { commitSha: COMMIT } }, 'key-00000002');
    expect(again.status).toBe(202);
    expect(again.body.data).toMatchObject({ replayed: true, deployment: { id: dep.id } });
    expect(await t.prisma.deployment.count()).toBe(1);
    const conflict = await call({ image: img('b') }, 'key-00000002');
    expect(conflict.body.error.code).toBe('IDEMPOTENCY_CONFLICT');
    const dup = await call({ image: img('c'), sourceRef: { commitSha: COMMIT } }, 'key-00000003');
    expect(dup.status).toBe(409);
    expect(dup.body.error).toMatchObject({
      code: 'ALREADY_DEPLOYED',
      details: { deploymentId: dep.id },
    });
    expect(await t.prisma.deployment.count()).toBe(1);
    // the invocation points at the deployment; audit attributes the mcp client + owner
    const inv = await t.prisma.mcpToolInvocation.findFirstOrThrow({
      where: { resourceId: dep.id },
    });
    expect(inv.tool).toBe('w3_deployment_create');
    const audit = await t.prisma.auditEvent.findFirstOrThrow({
      where: { action: 'deployments.create', targetId: dep.id },
    });
    expect(audit.actorType).toBe('mcp_client');
    expect((audit.metadata as any).mcp.clientId).toBe(c.id);
    const tl = await api('get', `/deployments/${dep.id}/ai-timeline`, owner);
    expect(tl.status).toBe(200);
    expect(tl.body.data.entries[0]).toMatchObject({ phase: 'requested', actor: 'ai' });
  });

  it('production: deploy:uat only → 403, no row; request → awaiting_approval; AI/owner cannot approve; superseded → APPROVAL_INVALIDATED; human approves', async () => {
    const prod = await server('production');
    const appId = await app(prod, 'prodweb');
    const uatOnly = await client({ name: 'uat-only', scopes: ['deploy:read', 'deploy:uat'] });
    await policy(uatOnly.id, 'production');
    const t1 = await exchange(await cc(uatOnly), 'w3_deployment_create');
    const forb = await api(
      'post',
      `/applications/${appId}/deployments`,
      t1,
      { image: img('a') },
      { 'Idempotency-Key': 'key-prod-0001' },
    );
    expect(forb.status).toBe(403);
    expect(forb.body.error.code).toBe('FORBIDDEN');
    expect(await t.prisma.deployment.count()).toBe(0);

    const c = await client({
      scopes: ['deploy:read', 'deploy:production:request', 'approvals:request'],
    });
    await policy(c.id, 'production');
    const at = await cc(c);
    const tok = await exchange(at, 'w3_deployment_create');
    const r = await api(
      'post',
      `/applications/${appId}/deployments`,
      tok,
      { image: img('a') },
      { 'Idempotency-Key': 'key-prod-0002' },
    );
    expect(r.status, JSON.stringify(r.body)).toBe(202);
    const dep = r.body.data.deployment;
    expect(dep.status).toBe('awaiting_approval');
    const reqId = r.body.data.requiredApproval.approvalId as string;
    expect(reqId).toBeTruthy();

    // AI: approval status yes, approve never
    const st = await exchange(at, 'w3_approval_status');
    const own = await api('get', `/approvals/${reqId}`, st);
    expect(own.body.data).toMatchObject({
      status: 'pending',
      requestedBy: { kind: 'mcp_client', label: 'AI: agent' },
    });
    expect(
      (await api('post', `/approvals/${reqId}/approve`, st, { planHash: dep.planHash })).body.error
        .code,
    ).toBe('AI_CANNOT_APPROVE');
    expect(
      (await api('post', `/deployments/${dep.id}/approve`, st, { planHash: dep.planHash })).body
        .error.code,
    ).toBe('AI_CANNOT_APPROVE');
    // the client's owner cannot approve
    const ownerTry = await api(
      'post',
      `/approvals/${reqId}/approve`,
      owner,
      { planHash: dep.planHash },
      { 'X-Step-Up': ownerSu },
    );
    expect(ownerTry.body.error.code).toBe('SELF_APPROVAL_FORBIDDEN');

    // superseding request with another digest invalidates the old one
    const tok2 = await exchange(at, 'w3_deployment_create');
    const r2 = await api(
      'post',
      `/applications/${appId}/deployments`,
      tok2,
      { image: img('b') },
      { 'Idempotency-Key': 'key-prod-0003' },
    );
    expect(r2.status, JSON.stringify(r2.body)).toBe(202);
    const dep2 = r2.body.data.deployment;
    const req2 = r2.body.data.requiredApproval.approvalId as string;
    const old = await t.prisma.approvalRequest.findUniqueOrThrow({ where: { id: reqId } });
    expect(old).toMatchObject({ status: 'invalidated', invalidatedReason: 'superseded' });
    expect((await t.prisma.deployment.findUniqueOrThrow({ where: { id: dep.id } })).status).toBe(
      'cancelled',
    );
    const adminSu = await stepUpToken(t, admin);
    const stale = await api(
      'post',
      `/approvals/${reqId}/approve`,
      admin,
      { planHash: dep.planHash },
      { 'X-Step-Up': adminSu },
    );
    expect(stale.status).toBe(409);
    expect(stale.body.error.code).toBe('APPROVAL_INVALIDATED');

    // inbox shows the AI request with the exact target + digest
    const inbox = await api('get', '/approvals?status=pending', admin);
    expect(inbox.body.data).toHaveLength(1);
    expect(inbox.body.data[0]).toMatchObject({
      id: req2,
      artifact: { image: img('b') },
      planHash: dep2.planHash,
      allowedActions: ['approve', 'reject'],
    });
    const okA = await api(
      'post',
      `/approvals/${req2}/approve`,
      admin,
      { planHash: dep2.planHash },
      { 'X-Step-Up': adminSu },
    );
    expect(okA.status, JSON.stringify(okA.body)).toBe(200);
    expect(okA.body.data.status).toBe('consumed');
    const d2 = await t.prisma.deployment.findUniqueOrThrow({ where: { id: dep2.id } });
    expect(d2.status).toBe('pulling');
    expect(d2.image).toBe(img('b'));
  });

  it('plan change invalidates the pending request (detail recompute) → APPROVAL_INVALIDATED', async () => {
    const prod = await server('production');
    const appId = await app(prod, 'prodplan');
    const c = await client({ scopes: ['deploy:read', 'deploy:production:request'] });
    await policy(c.id, 'production');
    const tok = await exchange(await cc(c), 'w3_deployment_create');
    const r = await api(
      'post',
      `/applications/${appId}/deployments`,
      tok,
      { image: img('a') },
      { 'Idempotency-Key': 'key-plan-0001' },
    );
    const reqId = r.body.data.requiredApproval.approvalId as string;
    const patch = await api('patch', `/applications/${appId}/container`, owner, {
      env: { FEATURE: 'on' },
    });
    expect(patch.status, JSON.stringify(patch.body)).toBe(200);
    const view = await api('get', `/approvals/${reqId}`, admin);
    expect(view.body.data).toMatchObject({
      status: 'invalidated',
      invalidatedReason: 'plan_changed',
    });
    const adminSu = await stepUpToken(t, admin);
    const a = await api(
      'post',
      `/approvals/${reqId}/approve`,
      admin,
      { planHash: r.body.data.deployment.planHash },
      { 'X-Step-Up': adminSu },
    );
    expect(a.body.error.code).toBe('APPROVAL_INVALIDATED');
  });

  it('disabling a client: tokens revoked, pending request invalidated, awaiting deployment cancelled by revocation', async () => {
    const prod = await server('production');
    const appId = await app(prod, 'prodrev');
    const c = await client({ scopes: ['deploy:read', 'deploy:production:request'] });
    await policy(c.id, 'production');
    const at = await cc(c);
    const tok = await exchange(at, 'w3_deployment_create');
    const r = await api(
      'post',
      `/applications/${appId}/deployments`,
      tok,
      { image: img('a') },
      { 'Idempotency-Key': 'key-rev-00001' },
    );
    expect(r.status).toBe(202);
    const live = await exchange(at, 'w3_deployment_status');
    const dis = await api('post', `/mcp/clients/${c.id}/disable`, owner, undefined, {
      'X-Step-Up': ownerSu,
    });
    expect(dis.status, JSON.stringify(dis.body)).toBe(200);
    expect(dis.body.data.cancelledDeployments).toEqual([r.body.data.deployment.id]);
    const d = await t.prisma.deployment.findUniqueOrThrow({
      where: { id: r.body.data.deployment.id },
    });
    expect(d.status).toBe('cancelled');
    expect((d.error as any).code).toBe('CANCELLED_BY_REVOCATION');
    const ar = await t.prisma.approvalRequest.findFirstOrThrow({ where: { subjectId: d.id } });
    expect(ar).toMatchObject({ status: 'invalidated', invalidatedReason: 'client_disabled' });
    const after = await api('get', `/deployments/${d.id}`, live);
    expect(after.status).toBe(401);
    expect(after.body.error.code).toBe('CLIENT_DISABLED');
    expect((await exchangeRaw(at, 'w3_deployment_status')).body.error).toBe('invalid_grant');
    // re-enabling does not resurrect old tokens
    await api('post', `/mcp/clients/${c.id}/enable`, owner, undefined, { 'X-Step-Up': ownerSu });
    expect((await exchangeRaw(at, 'w3_deployment_status')).body.error).toBe('invalid_grant');
    expect((await exchangeRaw(await cc(c), 'w3_deployment_status')).status).toBe(200);
  });

  it('MCP admin API needs ai.admin + step-up; tokens never appear in audit metadata', async () => {
    expect(
      (
        await api('post', '/mcp/clients', owner, {
          name: 'x',
          kind: 'custom',
          grantTypes: ['client_credentials'],
          scopes: ['fleet:read'],
          environments: ['uat'],
        })
      ).body.error.code,
    ).toBe('STEP_UP_REQUIRED');
    const dev = await login(t, 'dev');
    expect((await api('get', '/mcp/clients', dev)).status).toBe(403);
    const c = await client({ scopes: ['fleet:read'] });
    const at = await cc(c);
    await exchange(at, 'w3_servers_list');
    const rot = await api('post', `/mcp/clients/${c.id}/rotate-secret`, owner, undefined, {
      'X-Step-Up': ownerSu,
    });
    expect(rot.body.data.clientSecret).toMatch(/^ppmcs_/);
    expect((await exchangeRaw(at, 'w3_servers_list')).body.error).toBe('invalid_grant');
    const all = JSON.stringify(await t.prisma.auditEvent.findMany());
    for (const s of [c.secret, rot.body.data.clientSecret, at, SERVICE_SECRET])
      expect(all).not.toContain(s);
    const invs = JSON.stringify(await t.prisma.mcpToolInvocation.findMany());
    expect(invs).not.toContain(at);
  });
});
