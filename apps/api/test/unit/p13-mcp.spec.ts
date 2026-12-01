/**
 * P13 unit tests: token validation/claims (EdDSA only, alg confusion, aud/iss/typ), PKCE S256, scope
 * parsing/narrowing, scope → permission grants ∩ owner, route binding, policy decisions, approval
 * state machine, invocation outcome merge, idempotency key derivation, client auth parsing.
 */
import { createHash, createHmac, randomBytes } from 'node:crypto';
import {
  MCP_ROUTE_SCOPES,
  MCP_TOOL_ROUTES,
  MCP_TOOLS,
  type Permission,
} from '@ppanel/shared-contracts';
import { describe, expect, it } from 'vitest';
import { APPROVAL_TRANSITIONS, approvalBlocker } from '../../src/approvals/approval-requests.store';
import { mcpAllows } from '../../src/auth/authz.service';
import { testConfig } from '../integration/helpers';
import type { AuthUser } from '../../src/common/principal';
import { worseOutcome, outcomeOfStatus, redactInput } from '../../src/mcp/mcp-invocations.service';
import { deploymentIdemKey, requireIdemKey } from '../../src/mcp/mcp-idempotency.service';
import { McpKeysService } from '../../src/mcp/mcp-keys.service';
import { decidePolicy } from '../../src/mcp/mcp-policies.service';
import {
  allowedTools,
  computeGrants,
  issuedMs,
  narrowScopes,
  parseScopeParam,
  routeDecision,
  verifyPkceS256,
} from '../../src/mcp/mcp-rights';
import { ownerHasIn } from '../../src/mcp/mcp-rights.service';
import { deployScopeFor } from '../../src/mcp/mcp-deploy.service';
import { parseClientAuth } from '../../src/mcp/oauth.service';

// ------------------------------------------------------------------ fake prisma for signing keys

function fakePrisma() {
  const rows: any[] = [];
  const api = {
    findMany: async ({ where }: any) =>
      rows
        .filter((r) => !where?.status?.in || where.status.in.includes(r.status))
        .sort((a, b) => b.createdAt - a.createdAt),
    findFirst: async ({ where }: any) => rows.find((r) => r.status === where.status) ?? null,
    create: async ({ data }: any) => {
      rows.push({ ...data, createdAt: new Date(Date.now() + rows.length) });
      return data;
    },
    updateMany: async ({ where, data }: any) => {
      for (const r of rows) if (r.status === where.status) Object.assign(r, data);
      return { count: 1 };
    },
  };
  const prisma: any = {
    mcpSigningKey: api,
    $executeRaw: async () => 0,
    $transaction: async (fn: any) => fn(prisma),
  };
  return { prisma, rows };
}

const b64u = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');

describe('signing keys + token validation', () => {
  const config = testConfig();
  const mk = () => new McpKeysService(fakePrisma().prisma, config);

  it('signs EdDSA at+jwt with kid; verify checks aud / iss / typ / expiry', async () => {
    const k = mk();
    const tok = await k.sign({ sub: 'c1', jti: 'j1' }, 'center-api', 60);
    const [h] = tok.split('.');
    expect(JSON.parse(Buffer.from(h!, 'base64url').toString())).toMatchObject({
      alg: 'EdDSA',
      typ: 'at+jwt',
      kid: expect.stringMatching(/^mcp-/),
    });
    expect(await k.verify(tok, 'center-api')).toMatchObject({ sub: 'c1', jti: 'j1' });
    expect(await k.verify(tok, 'http://localhost:4200/mcp')).toBeNull(); // wrong aud
    const expired = await k.sign({ sub: 'c1', jti: 'j2' }, 'center-api', -10);
    expect(await k.verify(expired, 'center-api')).toBeNull();
    const other = new McpKeysService(
      fakePrisma().prisma,
      testConfig({ PPANEL_PUBLIC_API_URL: 'http://evil.test' }),
    );
    expect(await other.verify(tok, 'center-api')).toBeNull(); // unknown kid / other issuer
    const p = tok.split('.');
    expect(
      await k.verify(
        `${p[0]}.${b64u({ sub: 'x', jti: 'j', aud: 'center-api' })}.${p[2]}`,
        'center-api',
      ),
    ).toBeNull();
  });

  it('alg confusion: none and HS256-with-the-public-key are rejected', async () => {
    const k = mk();
    const tok = await k.sign({ sub: 'c1', jti: 'j1' }, 'center-api', 60);
    const kid = JSON.parse(Buffer.from(tok.split('.')[0]!, 'base64url').toString()).kid;
    const payload = tok.split('.')[1]!;
    const none = `${b64u({ alg: 'none', typ: 'at+jwt', kid })}.${payload}.`;
    expect(await k.verify(none, 'center-api')).toBeNull();
    const pub = JSON.stringify((await k.jwks()).keys[0]);
    const hsHead = b64u({ alg: 'HS256', typ: 'at+jwt', kid });
    const sig = createHmac('sha256', pub).update(`${hsHead}.${payload}`).digest('base64url');
    expect(await k.verify(`${hsHead}.${payload}.${sig}`, 'center-api')).toBeNull();
  });

  it('rotation keeps previous verifiable; JWKS publishes current + previous only, never private parts', async () => {
    const { prisma, rows } = fakePrisma();
    const k = new McpKeysService(prisma, config);
    const t1 = await k.sign({ sub: 'c', jti: '1' }, 'center-api', 60);
    await k.rotate();
    const t2 = await k.sign({ sub: 'c', jti: '2' }, 'center-api', 60);
    expect(await k.verify(t1, 'center-api')).not.toBeNull();
    expect(await k.verify(t2, 'center-api')).not.toBeNull();
    await k.rotate();
    expect(await k.verify(t1, 'center-api')).toBeNull(); // retired
    const jwks = await k.jwks();
    expect(jwks.keys).toHaveLength(2);
    expect(JSON.stringify(jwks)).not.toContain('"d"');
    for (const r of rows) expect(r.privateJwkEnc).toMatch(/^v1\./); // encrypted at rest
  });

  it('iat_ms watermark precision', () => {
    expect(issuedMs({ iat: 10, iat_ms: 10_500 })).toBe(10_500);
    expect(issuedMs({ iat: 10 })).toBe(10_000);
  });
});

describe('PKCE, scopes, client auth', () => {
  it('S256 only, verifier length enforced', () => {
    const v = randomBytes(32).toString('base64url');
    const c = createHash('sha256').update(v).digest('base64url');
    expect(verifyPkceS256(v, c)).toBe(true);
    expect(verifyPkceS256(`${v}x`, c)).toBe(false);
    expect(verifyPkceS256(c, c)).toBe(false); // plain is not accepted
    expect(verifyPkceS256('short', c)).toBe(false);
    expect(verifyPkceS256(undefined, c)).toBe(false);
  });

  it('scope parsing / narrowing', () => {
    expect(parseScopeParam('fleet:read  deploy:uat bogus fleet:read')).toEqual({
      scopes: ['fleet:read', 'deploy:uat'],
      unknown: ['bogus'],
    });
    expect(narrowScopes([], ['fleet:read', 'deploy:read'])).toEqual(['fleet:read', 'deploy:read']);
    expect(narrowScopes(['fleet:read'], ['fleet:read', 'deploy:read'])).toEqual(['fleet:read']);
    expect(narrowScopes(['deploy:uat'], ['fleet:read'])).toBeNull();
  });

  it('client_secret_basic (url-encoded) and client_secret_post', () => {
    const h = `Basic ${Buffer.from('ppanel-mcp-server:a%3Ab%25c').toString('base64')}`;
    expect(parseClientAuth(h, {})).toEqual({ clientId: 'ppanel-mcp-server', secret: 'a:b%c' });
    expect(parseClientAuth(undefined, { client_id: 'x', client_secret: 'y' })).toEqual({
      clientId: 'x',
      secret: 'y',
    });
    expect(parseClientAuth('Basic Zm9v', {}).clientId).toBeUndefined();
  });
});

describe('effective rights: scopes ∩ environments ∩ owner', () => {
  it('scope grants respect environments (deploy:uat never grants production deploy)', () => {
    const g = computeGrants(['deploy:uat', 'fleet:read'], ['uat', 'production']);
    expect(g['apps.deploy']).toEqual(['uat']);
    expect(g['apps.read']).toEqual(['production', 'uat']);
    expect(g['fleet.read']).toEqual(['production', 'uat']);
    expect(computeGrants(['deploy:production:request'], ['uat'])['apps.deploy']).toBeUndefined();
    expect(computeGrants(['bogus'], ['uat'])).toEqual({});
  });

  const principal = (
    scopes: string[],
    envs: string[],
    bindings: AuthUser['bindings'],
    servers: string[] | null = null,
  ): AuthUser => ({
    id: 'client',
    email: 'ai:x',
    sessionId: 'j',
    amr: [],
    bindings,
    mcp: {
      clientId: 'client',
      clientName: 'x',
      ownerId: 'owner',
      scopes,
      environments: envs,
      serverGroupIds: [],
      allowedServerIds: servers,
      grants: computeGrants(scopes, envs),
      tool: 'w3_deployment_create',
      invocationId: 'i',
      sessionId: null,
      jti: 'j',
      subjectJti: 's',
      expiresAt: new Date(),
    },
  });

  it('mcpAllows: environment + server group restriction', () => {
    const u = principal(['deploy:uat'], ['uat', 'production'], [], ['s1']);
    expect(mcpAllows(u, 'apps.deploy', { environment: 'uat', serverId: 's1' })).toBe(true);
    expect(mcpAllows(u, 'apps.deploy', { environment: 'production', serverId: 's1' })).toBe(false);
    expect(mcpAllows(u, 'apps.deploy', { environment: 'uat', serverId: 's2' })).toBe(false);
    expect(mcpAllows(u, 'users.manage', { environment: 'uat', serverId: 's1' })).toBe(false);
    expect(mcpAllows(u, 'approvals.decide', { environment: 'uat', serverId: 's1' })).toBe(false);
  });

  it('allowed tools = scopes ∩ owner permissions', () => {
    const owner = (role: string, scopeType = 'global', scopeId: string | null = null) => [
      { id: 'b', userId: 'o', roleKey: role, scopeType, scopeId },
    ];
    const has = (b: ReturnType<typeof owner>) => (p: Permission, e: readonly string[]) =>
      ownerHasIn(b, p, e);
    const all = ['deploy:uat', 'fleet:read', 'approvals:request'];
    expect(allowedTools(all, has(owner('platform_owner')), ['uat'])).toContain(
      'w3_deployment_create',
    );
    const viewer = allowedTools(all, has(owner('viewer')), ['uat']);
    expect(viewer).not.toContain('w3_deployment_create');
    expect(viewer).toContain('w3_servers_list');
    const envBound = allowedTools(all, has(owner('deployer', 'environment', 'production')), [
      'uat',
    ]);
    expect(envBound).not.toContain('w3_deployment_create');
  });

  it('deploy scope per environment', () => {
    expect(deployScopeFor('production')).toBe('deploy:production:request');
    expect(deployScopeFor('uat')).toBe('deploy:uat');
    expect(deployScopeFor('development')).toBe('deploy:uat');
  });
});

describe('route binding of exchanged tokens', () => {
  it('tool routes are all mapped, scoped by one of the tool scopes', () => {
    for (const t of MCP_TOOLS)
      for (const r of MCP_TOOL_ROUTES[t.name]) {
        expect(MCP_ROUTE_SCOPES[r], `${t.name} → ${r}`).toBeDefined();
        const s = MCP_ROUTE_SCOPES[r]!;
        if (s !== '*' && !t.scopes.some((x) => s.includes(x)))
          // a route may need another scope (e.g. logs inside incident diagnose) — it is then optional
          expect([
            'w3_incident_diagnose',
            'w3_deployment_create',
            'w3_deployment_rollback',
            'w3_approval_request',
            'w3_server_network',
          ]).toContain(t.name);
      }
  });

  it('decisions', () => {
    expect(routeDecision('GET /api/v1/servers', 'w3_servers_list', ['fleet:read'])).toEqual({
      ok: true,
    });
    expect(routeDecision('GET /api/v1/servers', 'w3_servers_list', ['deploy:read'])).toMatchObject({
      ok: false,
      reason: 'scope_missing',
    });
    expect(
      routeDecision('GET /api/v1/applications', 'w3_servers_list', ['fleet:read', 'deploy:read']),
    ).toMatchObject({ code: 'SCOPE_DENIED', reason: 'route_not_bound_to_tool' });
    expect(routeDecision('GET /api/v1/users', 'w3_servers_list', ['fleet:read'])).toMatchObject({
      code: 'SCOPE_DENIED',
      reason: 'route_not_mapped',
    });
    expect(routeDecision('GET /api/v1/servers', '_discovery', ['fleet:read'])).toMatchObject({
      reason: 'discovery_token',
    });
    expect(routeDecision('GET /api/v1/mcp/self', '_discovery', [])).toEqual({ ok: true });
    expect(
      routeDecision(
        'POST /api/v1/approvals/:id/approve',
        'w3_approval_request',
        ['approvals:request'],
        'approvals.decide',
      ),
    ).toMatchObject({ code: 'AI_CANNOT_APPROVE' });
    expect(
      routeDecision('POST /api/v1/deployments/:id/approve', 'w3_deployment_create', ['deploy:uat']),
    ).toMatchObject({ code: 'AI_CANNOT_APPROVE' });
  });

  it('no mapped route needs a privileged coarse permission', () => {
    const keys = Object.keys(MCP_ROUTE_SCOPES);
    for (const k of keys)
      expect(k).not.toMatch(
        /\/(approve|reject|secrets|users|ssh\/sessions|ssh\/grants|mcp\/(clients|policies))/,
      );
  });
});

describe('policies, approval state machine, invocations, idempotency', () => {
  const pol = (
    environment: string,
    applicationId: string | null,
    mode: string,
    tools: string[] = [],
  ) => ({
    id: `${environment}-${applicationId ?? 'all'}`,
    environment,
    applicationId,
    mode,
    tools,
  });

  it('policy decisions: none → denied; app-specific wins; disabled; tool list', () => {
    expect(decidePolicy([], 'uat', 'a1', 'w3_deployment_create')).toMatchObject({
      allowed: false,
      reason: 'no_policy',
    });
    const ps = [
      pol('uat', null, 'active'),
      pol('uat', 'a1', 'dry_run'),
      pol('production', null, 'disabled'),
    ];
    expect(decidePolicy(ps, 'uat', 'a1', 'w3_deployment_create')).toMatchObject({
      allowed: true,
      mode: 'dry_run',
    });
    expect(decidePolicy(ps, 'uat', 'a2', 'w3_deployment_create')).toMatchObject({
      allowed: true,
      mode: 'active',
    });
    expect(decidePolicy(ps, 'production', 'a1', 'w3_deployment_create')).toMatchObject({
      allowed: false,
      reason: 'policy_disabled',
    });
    expect(
      decidePolicy(
        [pol('uat', null, 'active', ['w3_deployment_rollback'])],
        'uat',
        'a',
        'w3_deployment_create',
      ),
    ).toMatchObject({ allowed: false, reason: 'tool_not_in_policy' });
  });

  const req = (
    o: Partial<{
      status: string;
      expiresAt: Date;
      requestedByKind: string;
      requestedById: string | null;
    }> = {},
  ) => ({
    status: 'pending',
    expiresAt: new Date(Date.now() + 60_000),
    requestedByKind: 'mcp_client',
    requestedById: 'client',
    ...o,
  });

  it('approval blockers', () => {
    const human = { id: 'h', isAi: false };
    expect(approvalBlocker(req(), { id: 'client', isAi: true }, 'o')?.code).toBe(
      'AI_CANNOT_APPROVE',
    );
    expect(approvalBlocker(req({ status: 'invalidated' }), human, 'o')?.code).toBe(
      'APPROVAL_INVALIDATED',
    );
    expect(approvalBlocker(req({ expiresAt: new Date(Date.now() - 1) }), human, 'o')?.code).toBe(
      'APPROVAL_EXPIRED',
    );
    expect(approvalBlocker(req({ status: 'consumed' }), human, 'o')?.status).toBe(409);
    expect(approvalBlocker(req(), human, 'h')?.code).toBe('SELF_APPROVAL_FORBIDDEN'); // owner
    expect(
      approvalBlocker(req({ requestedByKind: 'user', requestedById: 'h' }), human, null)?.code,
    ).toBe('SELF_APPROVAL_FORBIDDEN');
    expect(approvalBlocker(req(), human, 'o')).toBeNull();
    // terminal states have no transitions
    for (const s of ['rejected', 'expired', 'invalidated', 'consumed'] as const)
      expect(APPROVAL_TRANSITIONS[s]).toEqual([]);
  });

  it('invocation outcomes only get worse; inputs redacted', () => {
    expect(worseOutcome('ok', 'error')).toBe('error');
    expect(worseOutcome('denied', 'ok')).toBe('denied');
    expect(worseOutcome('pending', 'ok')).toBe('ok');
    expect(outcomeOfStatus(202)).toBe('ok');
    expect(outcomeOfStatus(403)).toBe('denied');
    expect(outcomeOfStatus(409)).toBe('error');
    expect(
      JSON.stringify(redactInput({ password: 'hunter2', note: 'Bearer abc.def' })),
    ).not.toMatch(/hunter2|abc\.def/);
    expect(redactInput({ big: 'x'.repeat(20_000) })).toMatchObject({ truncated: true });
  });

  it('idempotency keys', () => {
    expect(() => requireIdemKey(undefined)).toThrow(/required/);
    expect(() => requireIdemKey('short')).toThrow();
    expect(requireIdemKey('key-00000001')).toBe('key-00000001');
    const a = deploymentIdemKey('c1', 'w3_deployment_create', 'k-00000001');
    expect(a).toMatch(/^mcp-[a-f0-9]{48}$/);
    expect(deploymentIdemKey('c2', 'w3_deployment_create', 'k-00000001')).not.toBe(a);
  });
});
