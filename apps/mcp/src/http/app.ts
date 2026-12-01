import { randomUUID } from 'node:crypto';
import type { IncomingMessage } from 'node:http';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import type { Server } from '@modelcontextprotocol/sdk/server/index.js';
import type { AuthInfo } from '@modelcontextprotocol/sdk/server/auth/types.js';
import { isMcpScope, MCP_DISCOVERY_TOOL, MCP_SCOPES, mcpTool } from '@ppanel/shared-contracts';
import express, { type NextFunction, type Request, type Response } from 'express';
import type { AuthServerMetadataResolver } from '../auth/as-metadata';
import type { TokenExchanger } from '../auth/token-exchange';
import { AuthError, type McpPrincipal, type TokenVerifier } from '../auth/verifier';
import type { McpConfig } from '../config';
import type { Logger } from '../logger';
import type { PreparedCall, RequestAuth, ToolDispatcher } from '../mcp/dispatcher';
import { createSessionServer } from '../mcp/session';
import { SlidingWindowLimiter } from './rate-limit';

/** Protocol versions this server accepts (contract §3): 2025-11-25 (+ 2025-06-18, 2025-03-26). */
export const SUPPORTED_PROTOCOL_VERSIONS = ['2025-11-25', '2025-06-18', '2025-03-26'] as const;
export const BODY_LIMIT_BYTES = 256 * 1024;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

interface Session {
  id: string;
  clientId: string;
  transport: StreamableHTTPServerTransport;
  server: Server;
  lastSeen: number;
}

export interface AppDeps {
  config: McpConfig;
  logger: Logger;
  metadata: AuthServerMetadataResolver;
  verifier: TokenVerifier;
  exchanger: TokenExchanger;
  dispatcher: ToolDispatcher;
}

type AuthedRequest = Request & {
  auth?: AuthInfo;
  ppanel?: { requestId: string; principal?: McpPrincipal };
};

export function protectedResourceMetadataUrl(resourceUrl: string): string {
  const u = new URL(resourceUrl);
  const path = u.pathname && u.pathname !== '/' ? u.pathname : '';
  return new URL(`/.well-known/oauth-protected-resource${path}`, u).href;
}

export function createApp(deps: AppDeps) {
  const { config, logger, metadata, verifier, exchanger, dispatcher } = deps;
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', false);
  const sessions = new Map<string, Session>();
  const limiter = new SlidingWindowLimiter(config.rateLimitPerMin);
  const mutationLimiter = new SlidingWindowLimiter(config.mutationRateLimitPerMin);
  const prmUrl = protectedResourceMetadataUrl(config.resourceUrl);
  const allowedOrigins = new Set(config.allowedOrigins);
  const mcpPath = new URL(config.resourceUrl).pathname || '/mcp';

  // ---- request id + access log (never headers, never bodies)
  app.use((req: AuthedRequest, res, next) => {
    const incoming = req.header('x-request-id');
    const requestId = incoming && UUID_RE.test(incoming) ? incoming : randomUUID();
    req.ppanel = { requestId };
    res.setHeader('X-Request-ID', requestId);
    const started = Date.now();
    res.on('finish', () => {
      logger.info('http request', {
        requestId,
        method: req.method,
        path: req.path,
        status: res.statusCode,
        durationMs: Date.now() - started,
        clientId: req.ppanel?.principal?.clientId,
        sessionId: req.header('mcp-session-id') ? 'present' : undefined,
      });
    });
    next();
  });

  // ---- health
  app.get('/healthz', (_req, res) => {
    res.json({ status: 'ok', version: config.version, sessions: sessions.size });
  });
  app.get('/readyz', async (_req, res) => {
    try {
      await metadata.get();
      res.json({ status: 'ready' });
    } catch {
      res
        .status(503)
        .json({ status: 'not_ready', reason: 'authorization server metadata unavailable' });
    }
  });

  // ---- RFC 9728 protected resource metadata (public)
  const prm = async (_req: Request, res: Response) => {
    try {
      const m = await metadata.get();
      res.setHeader('Access-Control-Allow-Origin', '*');
      res.setHeader('Cache-Control', 'max-age=300');
      res.json({
        resource: config.resourceUrl,
        authorization_servers: [m.issuer],
        scopes_supported: [...MCP_SCOPES],
        bearer_methods_supported: ['header'],
        resource_name: 'pPanel MCP',
      });
    } catch {
      res.status(503).json({ error: 'temporarily_unavailable' });
    }
  };
  app.get('/.well-known/oauth-protected-resource', prm);
  app.get(`/.well-known/oauth-protected-resource${mcpPath}`, prm);

  // ---- /mcp: Origin → body → auth → rate limit → session → transport
  const originCheck = (req: AuthedRequest, res: Response, next: NextFunction) => {
    const origin = req.header('origin');
    if (origin !== undefined && !allowedOrigins.has(origin.replace(/\/$/, ''))) {
      logger.warn('origin refused', {
        requestId: req.ppanel?.requestId,
        origin: origin.slice(0, 200),
      });
      res.status(403).json(
        rpcError(null, -32000, 'ORIGIN_FORBIDDEN: origin not allowed', {
          code: 'ORIGIN_FORBIDDEN',
        }),
      );
      return;
    }
    if (origin !== undefined) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Vary', 'Origin');
    }
    next();
  };

  const jsonBody = express.json({ limit: BODY_LIMIT_BYTES, type: ['application/json'] });
  const bodyParser = (req: Request, res: Response, next: NextFunction) => {
    if (req.method !== 'POST') return next();
    jsonBody(req, res, (err?: unknown) => {
      if (err) {
        const e = err as { status?: number; type?: string };
        if (e.status === 413 || e.type === 'entity.too.large') {
          res
            .status(413)
            .json(
              rpcError(null, -32000, 'request body exceeds 256 KiB', { code: 'PAYLOAD_TOO_LARGE' }),
            );
        } else {
          res.status(400).json(rpcError(null, -32700, 'Parse error'));
        }
        return;
      }
      next();
    });
  };

  const challenge = (
    res: Response,
    status: 401 | 403,
    error?: string,
    description?: string,
    scope?: string,
  ) => {
    const parts = ['Bearer'];
    const attrs: string[] = [];
    if (error) attrs.push(`error="${error}"`);
    if (description) attrs.push(`error_description="${description.replace(/["\\]/g, '')}"`);
    if (scope) attrs.push(`scope="${scope}"`);
    attrs.push(`resource_metadata="${prmUrl}"`);
    res.setHeader('WWW-Authenticate', `${parts[0]} ${attrs.join(', ')}`);
    res.status(status).json({
      error: error ?? 'invalid_token',
      error_description: description ?? 'authentication required',
    });
  };

  const authenticate = async (req: AuthedRequest, res: Response, next: NextFunction) => {
    const requestId = req.ppanel?.requestId ?? randomUUID();
    if (typeof req.query.access_token === 'string' || typeof req.query.token === 'string') {
      // Tokens in URLs are never accepted (RFC 6750 §2.3 disallowed here); the value is not logged.
      logger.warn('token in query string ignored', { requestId });
    }
    const header = req.header('authorization');
    if (!header) return challenge(res, 401);
    const m = /^Bearer ([A-Za-z0-9\-._~+/]+=*)$/i.exec(header.trim());
    if (!m) return challenge(res, 401, 'invalid_request', 'malformed Authorization header');
    const token = m[1] as string;
    let principal: McpPrincipal;
    let prepared: PreparedCall | undefined;
    try {
      principal = await verifier.verify(token);
      if (!principal.scopes.some(isMcpScope)) {
        return challenge(
          res,
          403,
          'insufficient_scope',
          'token has no pPanel MCP scope',
          'fleet:read',
        );
      }
      if (rateLimited(req, res, principal.clientId)) return;
      // Gate exchange: the Center re-checks revocation, client status and the owner here. A single tools/call
      // is exchanged for its tool right away (never cached); anything else uses the `_discovery` exchange
      // (cached ≤ PPANEL_MCP_EXCHANGE_CACHE_SEC).
      const call = singleToolCall(req.body);
      if (call && TOOL_NAME_RE.test(call.name)) {
        prepared = await dispatcher.prepareCall(
          { principal, token, requestId },
          call.name,
          call.args,
          sessionHeader(req),
        );
      } else {
        await exchanger.exchange(principal, token, {
          tool: MCP_DISCOVERY_TOOL,
          sessionId: sessionHeader(req),
          correlationId: requestId,
        });
      }
    } catch (err) {
      if (err instanceof AuthError) {
        if (err.oauthError === 'temporarily_unavailable') {
          res.setHeader('Retry-After', '5');
          res
            .status(503)
            .json({ error: 'temporarily_unavailable', error_description: err.message });
          return;
        }
        logger.info('token rejected', { requestId, reason: err.message });
        return challenge(res, 401, 'invalid_token', err.message);
      }
      logger.error('authentication failed', { requestId, error: err as Error });
      res.status(500).json({ error: 'server_error' });
      return;
    }
    req.ppanel = { requestId, principal };
    const ctx: RequestAuth = {
      principal,
      token,
      requestId,
      ...(prepared ? { call: prepared } : {}),
    };
    req.auth = {
      token,
      clientId: principal.clientId,
      scopes: principal.scopes,
      expiresAt: principal.exp,
      resource: new URL(config.resourceUrl),
      extra: { ppanel: ctx },
    };
    next();
  };

  /** Per-client limits, checked after the signature and before any Center call. true = answered 429. */
  const rateLimited = (req: Request, res: Response, clientId: string): boolean => {
    const retry = limiter.take(clientId);
    if (retry > 0) {
      tooMany(res, retry, req.body);
      return true;
    }
    const mutations = mutationCalls(req.body);
    for (let i = 0; i < mutations; i++) {
      const r = mutationLimiter.take(clientId);
      if (r > 0) {
        tooMany(res, r, req.body);
        return true;
      }
    }
    return false;
  };

  const protocolCheck = (req: Request, res: Response, next: NextFunction) => {
    const v = req.header('mcp-protocol-version');
    if (v !== undefined && !(SUPPORTED_PROTOCOL_VERSIONS as readonly string[]).includes(v)) {
      res
        .status(400)
        .json(
          rpcError(
            null,
            -32000,
            `Bad Request: Unsupported protocol version: ${v.slice(0, 32)} (supported versions: ${SUPPORTED_PROTOCOL_VERSIONS.join(', ')})`,
          ),
        );
      return;
    }
    if (req.method === 'POST' && isInitialize(req.body)) {
      const requested = initializeVersion(req.body);
      if (requested && !(SUPPORTED_PROTOCOL_VERSIONS as readonly string[]).includes(requested)) {
        // The SDK would answer with its latest version; we only negotiate the versions in the contract.
        (req.body as { params: { protocolVersion: string } }).params.protocolVersion =
          SUPPORTED_PROTOCOL_VERSIONS[0];
      }
    }
    next();
  };

  const handle = async (req: AuthedRequest, res: Response) => {
    const principal = req.ppanel?.principal as McpPrincipal;
    const sid = sessionHeader(req);
    try {
      if (sid) {
        const s = sessions.get(sid);
        if (!s || s.clientId !== principal.clientId) {
          if (s)
            logger.warn('session used with another client token', {
              requestId: req.ppanel?.requestId,
              clientId: principal.clientId,
            });
          res.status(404).json(rpcError(null, -32001, 'Session not found'));
          return;
        }
        s.lastSeen = Date.now();
        await s.transport.handleRequest(
          req as unknown as IncomingMessage & { auth?: AuthInfo },
          res,
          req.body,
        );
        return;
      }
      if (req.method !== 'POST' || !isInitialize(req.body)) {
        res
          .status(400)
          .json(rpcError(null, -32000, 'Bad Request: Mcp-Session-Id header is required'));
        return;
      }
      const owned = [...sessions.values()].filter((s) => s.clientId === principal.clientId);
      if (owned.length >= config.maxSessionsPerClient) {
        const oldest = owned.sort((a, b) => a.lastSeen - b.lastSeen)[0] as Session;
        await closeSession(oldest.id);
      }
      let sessionId: string | undefined;
      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: () => randomUUID(),
        enableJsonResponse: true,
        onsessioninitialized: (id) => {
          sessionId = id;
          sessions.set(id, {
            id,
            clientId: principal.clientId,
            transport,
            server,
            lastSeen: Date.now(),
          });
          logger.info('session opened', {
            requestId: req.ppanel?.requestId,
            clientId: principal.clientId,
          });
        },
        onsessionclosed: (id) => {
          sessions.delete(id);
        },
      });
      const server = createSessionServer(dispatcher, config.version, () => sessionId);
      transport.onclose = () => {
        if (sessionId) sessions.delete(sessionId);
      };
      await server.connect(transport);
      await transport.handleRequest(
        req as unknown as IncomingMessage & { auth?: AuthInfo },
        res,
        req.body,
      );
    } catch (err) {
      logger.error('mcp request failed', { requestId: req.ppanel?.requestId, error: err as Error });
      if (!res.headersSent) res.status(500).json(rpcError(null, -32603, 'Internal error'));
    }
  };

  app.all(mcpPath, originCheck, bodyParser, authenticate, protocolCheck, handle);

  app.use((_req, res) => {
    res.status(404).json({ error: { code: 'NOT_FOUND', message: 'not found' } });
  });

  async function closeSession(id: string): Promise<void> {
    const s = sessions.get(id);
    sessions.delete(id);
    if (!s) return;
    try {
      await s.transport.close();
      await s.server.close();
    } catch {
      /* closing */
    }
  }

  const sweeper = setInterval(() => {
    const cutoff = Date.now() - config.sessionIdleSec * 1000;
    for (const s of sessions.values()) if (s.lastSeen < cutoff) void closeSession(s.id);
  }, 60_000);
  sweeper.unref();

  return {
    app,
    sessions,
    async closeAll(): Promise<void> {
      clearInterval(sweeper);
      await Promise.all([...sessions.keys()].map((id) => closeSession(id)));
    },
  };
}

function sessionHeader(req: Request): string | undefined {
  const v = req.header('mcp-session-id');
  return v && v.length <= 128 ? v : undefined;
}

function messages(body: unknown): Record<string, unknown>[] {
  if (Array.isArray(body))
    return body.filter((m) => m && typeof m === 'object') as Record<string, unknown>[];
  return body && typeof body === 'object' ? [body as Record<string, unknown>] : [];
}

const TOOL_NAME_RE = /^[a-z][a-z0-9_]{1,63}$/;

function singleToolCall(body: unknown): { name: string; args: unknown } | undefined {
  if (Array.isArray(body) || !body || typeof body !== 'object') return undefined;
  const m = body as Record<string, unknown>;
  if (m.method !== 'tools/call') return undefined;
  const p = (m.params as Record<string, unknown> | undefined) ?? {};
  return typeof p.name === 'string' ? { name: p.name, args: p.arguments ?? {} } : undefined;
}

function isInitialize(body: unknown): boolean {
  return messages(body).some((m) => m.method === 'initialize');
}

function initializeVersion(body: unknown): string | undefined {
  const m = messages(body).find((x) => x.method === 'initialize');
  const v = (m?.params as Record<string, unknown> | undefined)?.protocolVersion;
  return typeof v === 'string' ? v : undefined;
}

function mutationCalls(body: unknown): number {
  return messages(body).filter((m) => {
    if (m.method !== 'tools/call') return false;
    const name = (m.params as Record<string, unknown> | undefined)?.name;
    return typeof name === 'string' && mcpTool(name)?.kind === 'mutation';
  }).length;
}

function rpcId(body: unknown): string | number | null {
  const m = messages(body)[0];
  return typeof m?.id === 'string' || typeof m?.id === 'number' ? m.id : null;
}

function rpcError(id: string | number | null, code: number, message: string, data?: unknown) {
  return { jsonrpc: '2.0', error: { code, message, ...(data !== undefined ? { data } : {}) }, id };
}

function tooMany(res: Response, retryAfter: number, body: unknown) {
  res.setHeader('Retry-After', String(retryAfter));
  res.status(429).json(
    rpcError(rpcId(body), -32000, 'RATE_LIMITED: too many requests', {
      code: 'RATE_LIMITED',
      category: 'rate_limit',
      retryAfter,
    }),
  );
}
