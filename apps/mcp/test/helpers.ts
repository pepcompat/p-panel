import { randomUUID } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { toolsForScopes } from '@ppanel/shared-contracts';
import express from 'express';
import { exportJWK, generateKeyPair, SignJWT, type CryptoKey, type JWK } from 'jose';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import type { McpConfig } from '../src/config';
import { buildMcpServer } from '../src/main';

export const SERVICE_SECRET = 'ppmss_test-service-secret-0123456789';

export interface ExchangeRecord {
  tool: string;
  sessionId?: string;
  correlationId?: string;
  idempotencyKey?: string;
  input?: string;
  subjectJti: string;
  basicOk: boolean;
}

export interface FakeCenter {
  url: string;
  issuer: string;
  privateKey: CryptoKey;
  kid: string;
  exchanges: ExchangeRecord[];
  restCalls: {
    method: string;
    path: string;
    auth: string;
    headers: Record<string, string>;
    body: unknown;
  }[];
  results: { inv: string; body: unknown }[];
  revokedJtis: Set<string>;
  /** tools the Center allows per client (default: everything the scopes allow) */
  allowedTools: Map<string, string[] | undefined>;
  routes: express.Router;
  close(): Promise<void>;
}

/**
 * A fake Center: RFC 8414 metadata, JWKS, the token-exchange endpoint, /mcp/self, invocation results and
 * whatever REST routes a test adds on `routes`. REST routes require an exchanged token (never the client's).
 */
export async function startFakeCenter(): Promise<FakeCenter> {
  const { privateKey, publicKey } = await generateKeyPair('EdDSA', { crv: 'Ed25519' });
  const kid = 'k1';
  const jwk: JWK = { ...(await exportJWK(publicKey)), kid, alg: 'EdDSA', use: 'sig' };
  const app = express();
  const routes = express.Router();
  const exchanged = new Map<
    string,
    { clientId: string; tool: string; scopes: string[]; inv: string }
  >();
  const state = {
    exchanges: [] as ExchangeRecord[],
    restCalls: [] as FakeCenter['restCalls'],
    results: [] as FakeCenter['results'],
    revokedJtis: new Set<string>(),
    allowedTools: new Map<string, string[] | undefined>(),
  };
  let url = '';
  app.get('/.well-known/oauth-authorization-server/api/v1/oauth', (_req, res) => {
    res.json({
      issuer: `${url}/api/v1/oauth`,
      token_endpoint: `${url}/api/v1/oauth/token`,
      jwks_uri: `${url}/api/v1/oauth/jwks`,
      authorization_endpoint: `${url}/api/v1/oauth/authorize`,
    });
  });
  app.get('/api/v1/oauth/jwks', (_req, res) => res.json({ keys: [jwk] }));
  app.post('/api/v1/oauth/token', express.urlencoded({ extended: false }), async (req, res) => {
    const b = req.body as Record<string, string>;
    const basic = Buffer.from(`ppanel-mcp-server:${encodeURIComponent(SERVICE_SECRET)}`).toString(
      'base64',
    );
    const basicOk = req.header('authorization') === `Basic ${basic}`;
    if (!basicOk) return res.status(401).json({ error: 'invalid_client' });
    if (
      b.grant_type !== 'urn:ietf:params:oauth:grant-type:token-exchange' ||
      b.audience !== 'center-api'
    ) {
      return res.status(400).json({ error: 'invalid_request' });
    }
    const [, payloadB64] = (b.subject_token ?? '').split('.');
    let claims: Record<string, unknown> = {};
    try {
      claims = JSON.parse(Buffer.from(payloadB64 ?? '', 'base64url').toString()) as Record<
        string,
        unknown
      >;
    } catch {
      return res.status(400).json({ error: 'invalid_grant' });
    }
    const jti = String(claims.jti);
    state.exchanges.push({
      tool: b.tool ?? '',
      sessionId: b.session_id,
      correlationId: b.correlation_id,
      idempotencyKey: b.idempotency_key,
      input: b.input,
      subjectJti: jti,
      basicOk,
    });
    if (state.revokedJtis.has(jti))
      return res.status(400).json({ error: 'invalid_grant', error_description: 'token revoked' });
    const clientId = String(claims.client_id);
    const scopes = String(claims.scope ?? '')
      .split(' ')
      .filter(Boolean);
    const allowed = state.allowedTools.get(clientId);
    if (b.tool !== '_discovery' && allowed && !allowed.includes(b.tool ?? '')) {
      return res.status(403).json({
        error: 'access_denied',
        code: 'FORBIDDEN_TOOL',
        error_description: 'tool not allowed',
      });
    }
    const token = `ex_${randomUUID()}`;
    exchanged.set(token, { clientId, tool: b.tool ?? '', scopes, inv: randomUUID() });
    res.json({
      access_token: token,
      token_type: 'Bearer',
      expires_in: 60,
      issued_token_type: 'urn:ietf:params:oauth:token-type:access_token',
    });
  });
  const requireExchanged = (
    req: express.Request,
    res: express.Response,
    next: express.NextFunction,
  ) => {
    const auth = req.header('authorization') ?? '';
    const t = auth.replace(/^Bearer /, '');
    const e = exchanged.get(t);
    state.restCalls.push({
      method: req.method,
      path: req.path,
      auth,
      headers: req.headers as Record<string, string>,
      body: req.body,
    });
    if (!e)
      return res
        .status(401)
        .json({ error: { code: 'UNAUTHORIZED', message: 'not an exchanged token' } });
    (req as unknown as { ex: typeof e }).ex = e;
    next();
  };
  app.use(express.json());
  app.get('/api/v1/mcp/self', requireExchanged, (req, res) => {
    const e = (req as unknown as { ex: { clientId: string; scopes: string[] } }).ex;
    const allowed = state.allowedTools.get(e.clientId);
    res.json({
      success: true,
      statusCode: 0,
      message: 'ok',
      data: {
        client: { id: e.clientId, name: 'test', kind: 'custom', status: 'active' },
        owner: { id: 'owner', label: null },
        scopes: e.scopes,
        environments: ['uat'],
        serverGroupIds: [],
        allowedTools: allowed ?? ALL_TOOLS_FOR(e.scopes),
        policies: [],
        token: { tool: '_discovery', invocationId: 'x', expiresAt: new Date().toISOString() },
      },
      meta: { requestId: req.header('x-request-id') },
    });
  });
  app.post('/api/v1/mcp/invocations/current/result', requireExchanged, (req, res) => {
    const e = (req as unknown as { ex: { inv: string } }).ex;
    state.results.push({ inv: e.inv, body: req.body });
    res.json({ success: true, statusCode: 0, message: 'ok', data: { ok: true }, meta: {} });
  });
  app.use('/api/v1', requireExchanged, routes);
  const server: Server = await new Promise((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return {
    url,
    issuer: `${url}/api/v1/oauth`,
    privateKey,
    kid,
    ...state,
    routes,
    close: () => new Promise((r) => server.close(() => r())),
  };
}

function ALL_TOOLS_FOR(scopes: string[]): string[] {
  return toolsForScopes(scopes);
}

export interface TokenOpts {
  clientId?: string;
  scope?: string;
  aud?: string;
  iss?: string;
  expSec?: number;
  nbfSec?: number;
  jti?: string;
  key?: CryptoKey;
  kid?: string;
  lifetime?: number;
}

export async function mintToken(
  center: FakeCenter,
  resource: string,
  o: TokenOpts = {},
): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const clientId = o.clientId ?? 'client-a';
  const jwt = new SignJWT({ client_id: clientId, owner: 'owner-1', scope: o.scope ?? 'fleet:read' })
    .setProtectedHeader({ alg: 'EdDSA', kid: o.kid ?? center.kid, typ: 'at+jwt' })
    .setIssuer(o.iss ?? center.issuer)
    .setAudience(o.aud ?? resource)
    .setSubject(clientId)
    .setJti(o.jti ?? randomUUID())
    .setIssuedAt(now)
    .setExpirationTime(now + (o.expSec ?? 300));
  if (o.nbfSec !== undefined) jwt.setNotBefore(now + o.nbfSec);
  return jwt.sign(o.key ?? center.privateKey);
}

export interface RunningMcp {
  url: string;
  resource: string;
  logs: string[];
  close(): Promise<void>;
  sessions: Map<string, unknown>;
}

export async function startMcp(
  center: FakeCenter,
  overrides: Partial<McpConfig> = {},
): Promise<RunningMcp> {
  const logs: string[] = [];
  // Resource URL needs the port: listen first on a fixed config, then patch via closure.
  const config: McpConfig = {
    host: '127.0.0.1',
    port: 0,
    resourceUrl: 'http://127.0.0.1:0/mcp',
    centerUrl: center.url,
    serviceClientId: 'ppanel-mcp-server',
    serviceSecret: SERVICE_SECRET,
    allowedOrigins: ['http://allowed.example'],
    rateLimitPerMin: 1000,
    mutationRateLimitPerMin: 1000,
    exchangeCacheSec: 30,
    sessionIdleSec: 1800,
    maxSessionsPerClient: 20,
    centerTimeoutMs: 5000,
    logLevel: 'debug',
    version: 'test',
    ...overrides,
  };
  const http = await import('node:http');
  const holder: {
    handler?: (
      req: import('node:http').IncomingMessage,
      res: import('node:http').ServerResponse,
    ) => void;
  } = {};
  const server = http.createServer((req, res) => holder.handler?.(req, res));
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  const port = (server.address() as AddressInfo).port;
  config.resourceUrl = `http://127.0.0.1:${port}/mcp`;
  const built = buildMcpServer(config, { logSink: { write: (l) => logs.push(l) } });
  holder.handler = built.app;
  return {
    url: config.resourceUrl,
    resource: config.resourceUrl,
    logs,
    sessions: built.sessions,
    close: async () => {
      await built.closeAll();
      server.closeAllConnections();
      await new Promise<void>((r) => server.close(() => r()));
    },
  };
}

export async function connectClient(mcpUrl: string, token: string) {
  const transport = new StreamableHTTPClientTransport(new URL(mcpUrl), {
    requestInit: { headers: { Authorization: `Bearer ${token}` } },
  });
  const client = new Client({ name: 'test-client', version: '1.0.0' });
  await client.connect(transport);
  return { client, transport };
}

/** Raw JSON-RPC POST (no SDK) for HTTP-layer assertions. */
export async function rawPost(
  url: string,
  body: unknown,
  headers: Record<string, string> = {},
): Promise<{ status: number; headers: Headers; json: unknown; text: string }> {
  const res = await fetch(url, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
      ...headers,
    },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });
  const text = await res.text();
  let json: unknown = undefined;
  try {
    json = JSON.parse(text);
  } catch {
    json = undefined;
  }
  return { status: res.status, headers: res.headers, json, text };
}

export const INIT = {
  jsonrpc: '2.0',
  id: 1,
  method: 'initialize',
  params: {
    protocolVersion: '2025-11-25',
    capabilities: {},
    clientInfo: { name: 'raw', version: '1' },
  },
};
