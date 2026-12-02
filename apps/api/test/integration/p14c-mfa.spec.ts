/**
 * 0.9.0-rc.4: PPANEL_REQUIRE_MFA. A user session without a confirmed TOTP factor is enrollment-only
 * (403 MFA_ENROLLMENT_REQUIRED outside GET /auth/me, TOTP setup/confirm, logout, refresh and public
 * routes); after confirmation the same token works and a refresh drops the `mfe` claim. Agent mTLS
 * and MCP principals are not affected. With the flag off nothing changes.
 */
import { decodeJwt } from 'jose';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { ERROR_CODES } from '@ppanel/shared-contracts';
import {
  agentCall,
  bearer,
  bootApp,
  enrollAgent,
  heartbeatBody,
  resetDb,
  stepUpToken,
  type TestApp,
  testConfig,
  totpNow,
} from './helpers';

const SERVICE_SECRET = 'svc-secret-for-tests-0123456789abcdef';
const RESOURCE = 'http://localhost:4200/mcp';
const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';

function refreshCookie(res: { headers: Record<string, unknown> }): string {
  const set = (res.headers['set-cookie'] as string[] | undefined) ?? [];
  const c = set.find((s) => s.startsWith('ppanel_rt='));
  if (!c) throw new Error('no refresh cookie');
  return c.split(';')[0]!;
}

async function loginRaw(t: TestApp, name: string) {
  const res = await t.http
    .post('/api/v1/auth/login')
    .send({ email: `${name}@ppanel.local`, password: 'password' });
  expect(res.status, JSON.stringify(res.body)).toBe(200);
  return { token: res.body.data.accessToken as string, cookie: refreshCookie(res) };
}

const basic = (id: string, secret: string) =>
  `Basic ${Buffer.from(`${encodeURIComponent(id)}:${encodeURIComponent(secret)}`).toString('base64')}`;

describe('PPANEL_REQUIRE_MFA=true', () => {
  let t: TestApp;
  let port: number;
  beforeAll(async () => {
    t = await bootApp({
      PPANEL_REQUIRE_MFA: 'true',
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
  });

  it('config resolves the flag (and defaults by NODE_ENV)', () => {
    expect(t.config.requireMfa).toBe(true);
    expect(testConfig().requireMfa).toBe(false); // NODE_ENV=test
    expect(testConfig({ NODE_ENV: 'development' }).requireMfa).toBe(false);
    expect(testConfig({ PPANEL_REQUIRE_MFA: '' }).requireMfa).toBe(false);
    expect(testConfig({ PPANEL_REQUIRE_MFA: '1' }).requireMfa).toBe(true);
    expect(testConfig({ NODE_ENV: 'production' }).requireMfa).toBe(true);
    expect(testConfig({ NODE_ENV: 'production', PPANEL_REQUIRE_MFA: '' }).requireMfa).toBe(true);
    expect(testConfig({ NODE_ENV: 'production', PPANEL_REQUIRE_MFA: 'false' }).requireMfa).toBe(
      false,
    );
  });

  it('a user without TOTP is enrollment-only until confirmation; the same token then works and refresh drops the claim', async () => {
    const { token, cookie } = await loginRaw(t, 'user1');
    expect(decodeJwt(token).mfe).toBe(true);

    const me = await t.http.get('/api/v1/auth/me').set(bearer(token));
    expect(me.status).toBe(200);
    expect(me.body.data).toMatchObject({ mfaEnabled: false, mfaEnrollmentRequired: true });

    for (const [method, url] of [
      ['get', '/api/v1/servers'],
      ['get', '/api/v1/users'],
      ['get', '/api/v1/audit-events'],
      ['post', '/api/v1/enrollments'],
      ['post', '/api/v1/auth/step-up'],
    ] as const) {
      const r = await t.http[method](url).set(bearer(token)).send({});
      expect(r.status, `${method} ${url}`).toBe(403);
      expect(r.body.error.code, `${method} ${url}`).toBe(ERROR_CODES.MFA_ENROLLMENT_REQUIRED);
    }
    // public routes are untouched
    expect((await t.http.get('/api/v1/health')).status).toBe(200);
    expect((await t.http.get('/api/v1/setup/status')).status).toBe(200);

    // refresh before enrolment keeps the claim
    const r0 = await t.http.post('/api/v1/auth/refresh').set('Cookie', cookie).set('X-CSRF', '1');
    expect(r0.status).toBe(200);
    expect(decodeJwt(r0.body.data.accessToken).mfe).toBe(true);
    const cookie1 = refreshCookie(r0);
    const tok1 = r0.body.data.accessToken as string;
    expect((await t.http.get('/api/v1/servers').set(bearer(tok1))).status).toBe(403);

    const setup = await t.http.post('/api/v1/auth/mfa/totp/setup').set(bearer(tok1));
    expect(setup.status).toBe(200);
    const conf = await t.http
      .post('/api/v1/auth/mfa/totp/confirm')
      .set(bearer(tok1))
      .send({ code: totpNow(setup.body.data.otpauthUrl) });
    expect(conf.status).toBe(200);
    expect(conf.body.data.recoveryCodes).toHaveLength(10);

    // the token issued before enrolment works right away (no re-login, no forced refresh)
    expect((await t.http.get('/api/v1/servers').set(bearer(tok1))).status).toBe(200);
    const me2 = await t.http.get('/api/v1/auth/me').set(bearer(tok1));
    expect(me2.body.data).toMatchObject({ mfaEnabled: true, mfaEnrollmentRequired: false });

    // refresh issues a token without the claim
    const r1 = await t.http.post('/api/v1/auth/refresh').set('Cookie', cookie1).set('X-CSRF', '1');
    expect(r1.status).toBe(200);
    const tok2 = r1.body.data.accessToken as string;
    expect(decodeJwt(tok2).mfe).toBeUndefined();
    expect((await t.http.get('/api/v1/servers').set(bearer(tok2))).status).toBe(200);

    // a fresh login now goes through the MFA challenge; its session carries no claim
    const l = await t.http
      .post('/api/v1/auth/login')
      .send({ email: 'user1@ppanel.local', password: 'password' });
    expect(l.body.data.mfaRequired).toBe(true);
  });

  it('logout works for an enrollment-only session', async () => {
    const { token, cookie } = await loginRaw(t, 'user1');
    const out = await t.http.post('/api/v1/auth/logout').set(bearer(token)).set('Cookie', cookie);
    expect(out.status).toBe(204);
    expect((await t.http.get('/api/v1/auth/me').set(bearer(token))).status).toBe(401);
  });

  it('agent mTLS and MCP principals are not affected', async () => {
    const owner = (await loginRaw(t, 'superadmin')).token;
    const su = await stepUpToken(t, owner); // enrols TOTP with the enrollment-only token
    const agent = await enrollAgent(t, owner, { environment: 'development' });
    const c = await t.http
      .post('/api/v1/mcp/clients')
      .set(bearer(owner))
      .set('X-Step-Up', su)
      .send({
        name: 'agent',
        kind: 'claude_code',
        grantTypes: ['client_credentials'],
        environments: ['development'],
        scopes: ['fleet:read'],
      });
    expect(c.status, JSON.stringify(c.body)).toBe(201);
    const cc = await t.http
      .post('/api/v1/oauth/token')
      .type('form')
      .set('Authorization', basic(c.body.data.client.id, c.body.data.clientSecret))
      .send({ grant_type: 'client_credentials', resource: RESOURCE, scope: 'fleet:read' });
    expect(cc.status, JSON.stringify(cc.body)).toBe(200);
    const ex = await t.http
      .post('/api/v1/oauth/token')
      .type('form')
      .set('Authorization', basic('ppanel-mcp-server', SERVICE_SECRET))
      .send({
        grant_type: EXCHANGE,
        subject_token: cc.body.access_token,
        subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
        audience: 'center-api',
        tool: 'w3_servers_list',
      });
    expect(ex.status, JSON.stringify(ex.body)).toBe(200);

    // The owner loses the factor (simulated): their pre-enrolment user session is enrollment-only
    // again, while the agent (mTLS) and the exchanged MCP token keep working.
    await t.prisma.mfaFactor.deleteMany({});
    const own = await t.http.get('/api/v1/servers').set(bearer(owner));
    expect(own.status).toBe(403);
    expect(own.body.error.code).toBe(ERROR_CODES.MFA_ENROLLMENT_REQUIRED);

    const mcp = await t.http.get('/api/v1/servers').set(bearer(ex.body.access_token));
    expect(mcp.status, JSON.stringify(mcp.body)).toBe(200);
    const hb = await agentCall(port, agent.creds, 'POST', '/agent/v1/heartbeat', heartbeatBody(1));
    expect(hb.status).toBe(200);
  });
});

describe('PPANEL_REQUIRE_MFA=false', () => {
  let t: TestApp;
  beforeAll(async () => {
    t = await bootApp({ PPANEL_REQUIRE_MFA: 'false' });
  });
  afterAll(() => t.close());
  beforeEach(async () => {
    t.limiter.reset();
    await resetDb(t.prisma);
  });

  it('a user without TOTP gets a full session; me reports mfaEnrollmentRequired=false', async () => {
    expect(t.config.requireMfa).toBe(false);
    const { token } = await loginRaw(t, 'user1');
    expect(decodeJwt(token).mfe).toBeUndefined();
    expect((await t.http.get('/api/v1/servers').set(bearer(token))).status).toBe(200);
    const me = await t.http.get('/api/v1/auth/me').set(bearer(token));
    expect(me.body.data).toMatchObject({ mfaEnabled: false, mfaEnrollmentRequired: false });
  });
});
