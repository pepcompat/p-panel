/**
 * P13 security cases (P13-T1..T5 Center side): an exchanged MCP token reaches ONLY the routes mapped
 * for its tool and scopes (full route-table sweep, no state change); approval routes answer
 * AI_CANNOT_APPROVE; JWT alg confusion (none / HS256 signed with the public JWK / user-session HS256
 * secret on an MCP token) is rejected; MCP access tokens are not Center tokens; tokens, secrets and
 * refresh tokens never appear in logs, audit rows, invocation rows or any response but the issuance.
 */
import { createHmac } from 'node:crypto';
import {
  MCP_ROUTE_SCOPES,
  MCP_SCOPES,
  MCP_TOOL_ROUTES,
} from '../../../packages/shared-contracts/src/mcp';
import { logger } from '../../../apps/api/src/common/logger';
import { bearer } from '../../../apps/api/test/integration/helpers';
import { diff, snapshot } from '../lib/db-snapshot';
import { key, nestRoutes } from '../lib/routes';
import { buildWorld, type World } from '../lib/world';
import { PROBES, type Probe } from '../authz/probes';

const SERVICE_SECRET = 'sec-mcp-service-secret-0123456789abcdef';
const RESOURCE = 'http://localhost:4200/mcp';
const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const AT = 'urn:ietf:params:oauth:token-type:access_token';

let w: World;
const logs: string[] = [];
const issued: string[] = []; // every secret / token value handed out in this suite
let clientSecret: string;
let subject: string;

const basic = (id: string, secret: string) =>
  `Basic ${Buffer.from(`${encodeURIComponent(id)}:${encodeURIComponent(secret)}`).toString('base64')}`;

async function exchange(tool: string): Promise<string> {
  const r = await w.t.http
    .post('/api/v1/oauth/token')
    .type('form')
    .set('Authorization', basic('ppanel-mcp-server', SERVICE_SECRET))
    .send({
      grant_type: EXCHANGE,
      subject_token: subject,
      subject_token_type: AT,
      audience: 'center-api',
      tool,
    });
  if (r.status !== 200) throw new Error(`exchange ${tool}: ${r.status} ${JSON.stringify(r.body)}`);
  issued.push(r.body.access_token);
  return r.body.access_token as string;
}

async function call(p: Probe, token: string) {
  const [method] = p.route.split(' ') as [string];
  let req = w.t.http[method.toLowerCase() as 'get'](p.path(w.ids)).set(bearer(token));
  for (const [k, v] of Object.entries(p.headers ?? {})) req = req.set(k, v);
  if (p.body) req = req.send(p.body(w.ids) as object);
  return req;
}

beforeAll(async () => {
  w = await buildWorld(undefined, {
    PPANEL_MCP_SERVICE_SECRET: SERVICE_SECRET,
    PPANEL_MCP_RESOURCE_URL: RESOURCE,
    LOG_LEVEL: 'debug',
  });
  const sink = { write: (l: string) => void logs.push(l) };
  (logger as unknown as { sink: typeof sink }).sink = sink;
  logger.setLevel('debug');
  // a client with EVERY scope, owned by the global platform owner, in every environment
  const su = await import('../../../apps/api/test/integration/helpers').then((h) =>
    h.stepUpToken(w.t, w.p.owner),
  );
  const c = await w.t.http
    .post('/api/v1/mcp/clients')
    .set(bearer(w.p.owner))
    .set('X-Step-Up', su)
    .send({
      name: 'everything',
      kind: 'custom',
      grantTypes: ['client_credentials'],
      scopes: [...MCP_SCOPES],
      environments: ['development', 'uat', 'production'],
    });
  expect(c.status).toBe(201);
  clientSecret = c.body.data.clientSecret;
  issued.push(clientSecret);
  const tok = await w.t.http
    .post('/api/v1/oauth/token')
    .type('form')
    .set('Authorization', basic(c.body.data.client.id, clientSecret))
    .send({ grant_type: 'client_credentials', resource: RESOURCE });
  expect(tok.status).toBe(200);
  subject = tok.body.access_token;
  issued.push(subject, SERVICE_SECRET);
});
afterAll(async () => {
  (logger as unknown as { sink: NodeJS.WritableStream }).sink = process.stdout;
  logger.setLevel('fatal');
  await w.t.close();
});

describe('P13-T2/T3: the MCP principal cannot reach any non-mapped route', () => {
  it('sweep: every route outside MCP_ROUTE_SCOPES → 403 SCOPE_DENIED / AI_CANNOT_APPROVE, no state change', async () => {
    const token = await exchange('w3_deployment_create'); // broadest mutation tool, every scope
    const before = await snapshot(w.t.prisma, ['audit_events', 'mcp_tool_invocations']);
    const bad: string[] = [];
    const routes = nestRoutes(w.t);
    for (const r of routes) {
      if (r.isPublic || MCP_ROUTE_SCOPES[key(r)]) continue;
      const p = PROBES.find((x) => x.route === key(r))!;
      const res = await call(p, token);
      const code = res.body?.error?.code;
      const want =
        r.permission === 'approvals.decide' || /\/(approve|reject)$/.test(r.path)
          ? 'AI_CANNOT_APPROVE'
          : 'SCOPE_DENIED';
      if (res.status !== 403 || code !== want) bad.push(`${key(r)} → ${res.status} ${code}`);
    }
    expect(bad).toEqual([]);
    expect(
      diff(before, await snapshot(w.t.prisma, ['audit_events', 'mcp_tool_invocations'])),
    ).toEqual([]);
    // every denial is audited as mcp.tool.denied
    const denied = await w.t.prisma.auditEvent.count({ where: { action: 'mcp.tool.denied' } });
    expect(denied).toBeGreaterThan(50);
  });

  it('tool binding: a read tool token cannot call mapped routes of other tools', async () => {
    const token = await exchange('w3_servers_list');
    const bad: string[] = [];
    for (const route of Object.keys(MCP_ROUTE_SCOPES)) {
      if (MCP_TOOL_ROUTES.w3_servers_list.includes(route) || MCP_ROUTE_SCOPES[route] === '*')
        continue;
      const p = PROBES.find((x) => x.route === route);
      if (!p) {
        bad.push(`no probe for ${route}`);
        continue;
      }
      const res = await call(p, token);
      if (res.status !== 403 || res.body?.error?.code !== 'SCOPE_DENIED')
        bad.push(`${route} → ${res.status} ${res.body?.error?.code}`);
    }
    expect(bad).toEqual([]);
  });

  it('every MCP-mapped route exists in the Center route table', () => {
    const all = new Set(nestRoutes(w.t).map(key));
    expect(Object.keys(MCP_ROUTE_SCOPES).filter((r) => !all.has(r))).toEqual([]);
  });
});

describe('P13-T1: token validation', () => {
  it('MCP access token (aud = MCP resource) is not accepted by the Center', async () => {
    const r = await w.t.http.get('/api/v1/mcp/self').set(bearer(subject));
    expect(r.status).toBe(401);
  });

  it('alg confusion: none / HS256 with the public JWK / HS256 with the session secret → 401', async () => {
    const good = await exchange('_discovery');
    expect((await w.t.http.get('/api/v1/mcp/self').set(bearer(good))).status).toBe(200);
    const [h, p] = good.split('.') as [string, string];
    const header = JSON.parse(Buffer.from(h, 'base64url').toString());
    const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
    const jwk = JSON.stringify((await w.t.http.get('/api/v1/oauth/jwks')).body.keys[0]);
    const forged = [
      `${b64({ ...header, alg: 'none' })}.${p}.`,
      (() => {
        const hh = b64({ ...header, alg: 'HS256' });
        return `${hh}.${p}.${createHmac('sha256', jwk).update(`${hh}.${p}`).digest('base64url')}`;
      })(),
      (() => {
        const hh = b64({ ...header, alg: 'HS256' });
        const sig = createHmac('sha256', w.t.config.JWT_ACCESS_SECRET)
          .update(`${hh}.${p}`)
          .digest('base64url');
        return `${hh}.${p}.${sig}`;
      })(),
      `${b64({ ...header, alg: 'ES256' })}.${p}.${good.split('.')[2]}`,
      `${h}.${b64({ ...JSON.parse(Buffer.from(p, 'base64url').toString()), scope: 'deploy:production:request' })}.${good.split('.')[2]}`,
    ];
    for (const f of forged) {
      const r = await w.t.http.get('/api/v1/mcp/self').set(bearer(f));
      expect(r.status, f.slice(0, 40)).toBe(401);
    }
  });

  it('query-string tokens are ignored', async () => {
    const good = await exchange('_discovery');
    const r = await w.t.http.get(`/api/v1/mcp/self?access_token=${good}`);
    expect(r.status).toBe(401);
  });
});

describe('P13 leakage: tokens never in logs / audit / invocations / non-issuance responses', () => {
  it('scan', async () => {
    // exercise: a mutation that fails at policy + an invocation report + effective rights
    const tok = await exchange('w3_deployment_create');
    await w.t.http
      .post(`/api/v1/applications/${w.ids.appA}/deployments`)
      .set(bearer(tok))
      .set('Idempotency-Key', 'sec-key-00001')
      .send({ image: `registry.example.test/a@sha256:${'a'.repeat(64)}` });
    const self = await w.t.http.get('/api/v1/mcp/self').set(bearer(await exchange('_discovery')));
    expect(JSON.stringify(self.body)).not.toMatch(/eyJ[A-Za-z0-9_-]{5,}\./);
    const list = await w.t.http.get('/api/v1/mcp/clients').set(bearer(w.p.owner));
    const blob = [
      logs.join('\n'),
      JSON.stringify(await w.t.prisma.auditEvent.findMany()),
      JSON.stringify(await w.t.prisma.mcpToolInvocation.findMany()),
      JSON.stringify(await w.t.prisma.mcpClient.findMany()),
      JSON.stringify(await w.t.prisma.mcpService.findMany()),
      JSON.stringify(list.body),
      JSON.stringify(self.body),
    ].join('\n');
    const leaked = issued.filter((s) => blob.includes(s)).map((s) => s.slice(0, 12));
    expect(leaked).toEqual([]);
    expect(blob).not.toContain(subject.split('.')[2]!); // not even a signature fragment
  });
});
