import { randomUUID } from 'node:crypto';
import { MCP_DISCOVERY_TOOL, type McpSelfResponse } from '@ppanel/shared-contracts';
import { McpError } from '@modelcontextprotocol/sdk/types.js';
import { toJsonSchemaCompat } from '@modelcontextprotocol/sdk/server/zod-json-schema-compat.js';
import type { z } from 'zod';
import { AuthError, type McpPrincipal } from '../auth/verifier';
import { ExchangeDenied, type TokenExchanger } from '../auth/token-exchange';
import { CenterClient, CenterError } from '../center/client';
import type { Logger } from '../logger';
import { TOOLS, TOOLS_BY_NAME } from '../tools/catalog';
import { redactDeep } from '../tools/sanitize';
import {
  resultSchema,
  ToolError,
  type ToolContext,
  type ToolDefinition,
  type ToolOutcome,
  type ToolResult,
} from '../tools/types';

/** JSON-RPC error code used for FORBIDDEN_TOOL (implementation-defined server error range). */
export const JSONRPC_FORBIDDEN = -32003;
export const JSONRPC_UNAUTHORIZED = -32001;
export const JSONRPC_UNAVAILABLE = -32004;

/** Per-request authentication context (set by the HTTP layer; never logged). */
export interface RequestAuth {
  principal: McpPrincipal;
  token: string;
  requestId: string;
  /** Exchange already made by the HTTP gate for a single `tools/call` request (so a revoked token is a 401). */
  call?: PreparedCall;
}

export interface PreparedCall {
  name: string;
  correlationId: string;
  outcome: { token: string } | { denied: ExchangeDenied };
}

export interface ListedTool {
  name: string;
  title: string;
  description: string;
  inputSchema: Record<string, unknown>;
  outputSchema: Record<string, unknown>;
  annotations: Record<string, unknown>;
  _meta: Record<string, unknown>;
}

const TOOL_NAME_RE = /^[a-z][a-z0-9_]{1,63}$/;

function jsonSchema(schema: z.ZodTypeAny): Record<string, unknown> {
  const s = toJsonSchemaCompat(schema as never, {
    strictUnions: true,
    pipeStrategy: 'input',
  }) as Record<string, unknown>;
  delete s.$schema;
  return s;
}

/** JSON schema descriptors are computed once. */
const LISTED: ReadonlyMap<string, ListedTool> = new Map(
  TOOLS.map((t) => [
    t.name,
    {
      name: t.name,
      title: t.title,
      description: `${t.description} [risk: ${t.risk}]`,
      inputSchema: jsonSchema(t.input),
      outputSchema: jsonSchema(resultSchema(t.output)),
      annotations: {
        title: t.title,
        readOnlyHint: t.readOnlyHint,
        destructiveHint: t.destructiveHint,
        idempotentHint: !t.mutation,
        openWorldHint: false,
      },
      _meta: {
        'ppanel/risk': t.risk,
        'ppanel/scopes': [...t.scopes],
        'ppanel/kind': t.mutation ? 'mutation' : 'read',
      },
    },
  ]),
);

export class ToolDispatcher {
  private readonly selfCache = new Map<string, { at: number; self: McpSelfResponse }>();

  constructor(
    private readonly exchanger: TokenExchanger,
    private readonly center: CenterClient,
    private readonly logger: Logger,
    private readonly selfCacheMs = 15_000,
  ) {}

  /** Effective rights: token scopes ∩ the Center's allowedTools (scopes ∩ the owner's live permissions). */
  async allowedTools(auth: RequestAuth, sessionId?: string): Promise<string[]> {
    const self = await this.self(auth, sessionId);
    const centerAllowed = new Set<string>(self.allowedTools ?? []);
    return TOOLS.filter(
      (t) => centerAllowed.has(t.name) && t.scopes.some((s) => auth.principal.scopes.includes(s)),
    ).map((t) => t.name);
  }

  async listTools(auth: RequestAuth, sessionId?: string): Promise<ListedTool[]> {
    const allowed = await this.allowedTools(auth, sessionId);
    return allowed.map((n) => LISTED.get(n) as ListedTool);
  }

  private async self(auth: RequestAuth, sessionId?: string): Promise<McpSelfResponse> {
    const key = auth.principal.jti;
    const hit = this.selfCache.get(key);
    if (hit && Date.now() - hit.at < this.selfCacheMs) return hit.self;
    try {
      const t = await this.exchanger.exchange(auth.principal, auth.token, {
        tool: MCP_DISCOVERY_TOOL,
        sessionId,
        correlationId: auth.requestId,
      });
      const res = await this.center.get<McpSelfResponse>('/mcp/self', {
        token: t.accessToken,
        correlationId: auth.requestId,
      });
      const self = res.data;
      this.selfCache.set(key, { at: Date.now(), self });
      if (this.selfCache.size > 1000) {
        for (const [k, v] of this.selfCache)
          if (Date.now() - v.at > this.selfCacheMs) this.selfCache.delete(k);
      }
      return self;
    } catch (err) {
      if (err instanceof AuthError && err.oauthError === 'invalid_token') {
        throw new McpError(JSONRPC_UNAUTHORIZED, `invalid_token: ${err.message}`);
      }
      if (err instanceof CenterError && err.status === 401) {
        this.exchanger.invalidate(auth.principal.jti);
        throw new McpError(JSONRPC_UNAUTHORIZED, 'invalid_token: the Center rejected the token');
      }
      this.logger.warn('effective rights unavailable', {
        requestId: auth.requestId,
        error: (err as Error).message,
      });
      throw new McpError(
        JSONRPC_UNAVAILABLE,
        'UNAVAILABLE: effective rights could not be resolved',
      );
    }
  }

  /**
   * tools/call. Order: the Center exchange first (it decides whether the tool is in the effective set and
   * records the invocation, denials included), then the local scope check (never more permissive than the
   * Center), strict input validation, the handler, and the outcome report.
   */
  async callTool(
    name: string,
    args: unknown,
    auth: RequestAuth,
    sessionId?: string,
  ): Promise<{ result: ToolResult; isError: boolean }> {
    let correlationId: string = randomUUID();
    const started = Date.now();
    const log = this.logger.child({
      requestId: auth.requestId,
      correlationId,
      tool: name,
      clientId: auth.principal.clientId,
    });
    const def = TOOLS_BY_NAME.get(name);
    if (!TOOL_NAME_RE.test(name)) {
      throw forbidden(name, correlationId);
    }
    const rawArgs =
      args && typeof args === 'object' && !Array.isArray(args)
        ? (args as Record<string, unknown>)
        : {};

    let centerToken: string;
    const prepared = auth.call && auth.call.name === name ? auth.call : undefined;
    if (prepared) {
      correlationId = prepared.correlationId;
      if ('denied' in prepared.outcome) {
        log.info('tool denied by the Center', {
          outcome: 'denied',
          errorCode: prepared.outcome.denied.code,
        });
        throw forbidden(name, correlationId);
      }
      centerToken = prepared.outcome.token;
    } else {
      try {
        centerToken = (await this.exchangeForTool(auth, name, rawArgs, correlationId, sessionId))
          .accessToken;
      } catch (err) {
        if (err instanceof ExchangeDenied) {
          log.info('tool denied by the Center', { outcome: 'denied', errorCode: err.code });
          throw forbidden(name, correlationId);
        }
        if (err instanceof AuthError && err.oauthError === 'invalid_token') {
          throw new McpError(JSONRPC_UNAUTHORIZED, `invalid_token: ${err.message}`, {
            correlationId,
          });
        }
        throw new McpError(JSONRPC_UNAVAILABLE, 'UNAVAILABLE: token exchange unavailable', {
          correlationId,
        });
      }
    }

    const report = async (outcome: 'ok' | 'denied' | 'error', errorCode?: string) => {
      try {
        await this.center.post('/mcp/invocations/current/result', {
          token: centerToken,
          correlationId,
          body: {
            outcome,
            ...(errorCode && /^[A-Z][A-Z0-9_]{1,63}$/.test(errorCode) ? { errorCode } : {}),
          },
        });
      } catch (e) {
        log.warn('invocation outcome report failed', { error: (e as Error).message });
      }
    };

    // Unknown tool, or a tool the token's scopes don't cover: refuse even if the Center would have allowed it.
    if (!def || !def.scopes.some((s) => auth.principal.scopes.includes(s))) {
      await report('denied', 'FORBIDDEN_TOOL');
      log.info('tool denied locally', { outcome: 'denied', errorCode: 'FORBIDDEN_TOOL' });
      throw forbidden(name, correlationId);
    }

    const finish = async (
      result: ToolResult,
    ): Promise<{ result: ToolResult; isError: boolean }> => {
      const outcome = result.ok
        ? 'ok'
        : result.error?.category === 'forbidden'
          ? 'denied'
          : 'error';
      await report(outcome, result.error?.code);
      log.info('tool call', {
        outcome,
        errorCode: result.error?.code,
        durationMs: Date.now() - started,
      });
      return { result, isError: !result.ok };
    };

    if (def.mutation && (rawArgs.idempotencyKey === undefined || rawArgs.idempotencyKey === '')) {
      return finish(
        failure(
          correlationId,
          'IDEMPOTENCY_KEY_REQUIRED',
          'validation',
          'idempotencyKey is required for this tool',
        ),
      );
    }
    const parsed = def.input.safeParse(rawArgs);
    if (!parsed.success) {
      return finish(
        failure(correlationId, 'VALIDATION_FAILED', 'validation', 'invalid arguments', {
          issues: parsed.error.issues
            .slice(0, 20)
            .map((i) => ({ path: i.path.join('.'), message: i.message })),
        }),
      );
    }

    const ctx = this.context(def, auth, centerToken, correlationId, sessionId, log);
    try {
      const out: ToolOutcome = await def.handler(parsed.data, ctx);
      return finish({ ok: true, correlationId, ...out });
    } catch (err) {
      if (err instanceof CenterError) {
        if (err.status === 401) this.exchanger.invalidate(auth.principal.jti);
        const details =
          err.details && typeof err.details === 'object'
            ? (err.details as Record<string, unknown>)
            : undefined;
        const res = failure(
          correlationId,
          err.code,
          err.category,
          err.message,
          redactDeep(err.details),
        );
        if (typeof details?.deploymentId === 'string') res.resourceId = details.deploymentId;
        return finish(res);
      }
      if (err instanceof ToolError) {
        return finish(failure(correlationId, err.code, err.category, err.message, err.details));
      }
      log.error('tool handler failed', { error: err as Error });
      return finish(failure(correlationId, 'INTERNAL', 'internal', 'internal error'));
    }
  }

  /** Token exchange bound to one tool call (the Center records the invocation, denials included). */
  exchangeForTool(
    auth: RequestAuth,
    name: string,
    args: unknown,
    correlationId: string,
    sessionId?: string,
  ) {
    const def = TOOLS_BY_NAME.get(name);
    const rawArgs =
      args && typeof args === 'object' && !Array.isArray(args)
        ? (args as Record<string, unknown>)
        : {};
    const idempotencyKey =
      def?.mutation && typeof rawArgs.idempotencyKey === 'string'
        ? rawArgs.idempotencyKey.slice(0, 128)
        : undefined;
    return this.exchanger.exchange(auth.principal, auth.token, {
      tool: name,
      sessionId,
      correlationId,
      idempotencyKey,
      input: redactDeep(rawArgs),
    });
  }

  /**
   * Called by the HTTP gate for a single `tools/call` message: exchanges for that tool up front so that a
   * revoked token or disabled client is answered with HTTP 401 (AuthError propagates); a tool outside the
   * effective set is kept for the dispatcher to answer FORBIDDEN_TOOL.
   */
  async prepareCall(
    auth: RequestAuth,
    name: string,
    args: unknown,
    sessionId?: string,
  ): Promise<PreparedCall> {
    const correlationId = randomUUID();
    try {
      const t = await this.exchangeForTool(auth, name, args, correlationId, sessionId);
      return { name, correlationId, outcome: { token: t.accessToken } };
    } catch (err) {
      if (err instanceof ExchangeDenied) return { name, correlationId, outcome: { denied: err } };
      throw err;
    }
  }

  private context(
    def: ToolDefinition,
    auth: RequestAuth,
    token: string,
    correlationId: string,
    sessionId: string | undefined,
    logger: Logger,
  ): ToolContext {
    return {
      principal: auth.principal,
      correlationId,
      sessionId,
      logger,
      get: (path, query) => this.center.get(path, { token, correlationId, query }),
      post: (path, body, headers) =>
        this.center.post(path, { token, correlationId, body, headers }),
      hasScope: (s) => auth.principal.scopes.includes(s),
    };
  }
}

function failure(
  correlationId: string,
  code: string,
  category: ToolResult['error'] extends infer E
    ? E extends { category: infer C }
      ? C
      : never
    : never,
  message: string,
  details?: unknown,
): ToolResult {
  return {
    ok: false,
    error: { code, category, message, ...(details !== undefined ? { details } : {}) },
    correlationId,
  };
}

function forbidden(name: string, correlationId: string): McpError {
  return new McpError(
    JSONRPC_FORBIDDEN,
    `FORBIDDEN_TOOL: tool ${name.slice(0, 64)} is not available to this client`,
    {
      code: 'FORBIDDEN_TOOL',
      category: 'forbidden',
      correlationId,
    },
  );
}
