import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
  McpError,
} from '@modelcontextprotocol/sdk/types.js';
import { UNTRUSTED_NOTE } from '../tools/types';
import { JSONRPC_UNAUTHORIZED, type RequestAuth, type ToolDispatcher } from './dispatcher';

export const SERVER_INSTRUCTIONS = [
  "pPanel MCP server: an adapter over the pPanel Center API. Every call runs with your client's effective rights",
  "(scopes ∩ environments/groups ∩ the owner's permissions) through the same permissions, approvals and audit as the UI.",
  'Production changes are requests that wait for a human approval; AI clients can never approve.',
  'Mutation tools require an idempotencyKey.',
  UNTRUSTED_NOTE,
].join(' ');

/** Extracts the request's auth context put on AuthInfo.extra by the HTTP layer. */
function authOf(extra: { authInfo?: { extra?: Record<string, unknown> } }): RequestAuth {
  const a = extra.authInfo?.extra?.ppanel as RequestAuth | undefined;
  if (!a) throw new McpError(JSONRPC_UNAUTHORIZED, 'invalid_token: missing authentication');
  return a;
}

/**
 * One low-level SDK `Server` per MCP session. The low-level server (not `McpServer`) is used because tool
 * discovery is per request (token scopes ∩ the Center's effective rights) and a refused tool must answer
 * FORBIDDEN_TOOL rather than "not found"/"disabled".
 */
export function createSessionServer(
  dispatcher: ToolDispatcher,
  version: string,
  sessionIdOf: () => string | undefined,
) {
  const server = new Server(
    { name: 'ppanel', title: 'pPanel', version },
    { capabilities: { tools: { listChanged: false } }, instructions: SERVER_INSTRUCTIONS },
  );
  server.setRequestHandler(ListToolsRequestSchema, async (_req, extra) => {
    const tools = await dispatcher.listTools(authOf(extra), sessionIdOf());
    return { tools };
  });
  server.setRequestHandler(CallToolRequestSchema, async (req, extra) => {
    const { result, isError } = await dispatcher.callTool(
      req.params.name,
      req.params.arguments ?? {},
      authOf(extra),
      sessionIdOf(),
    );
    return {
      content: [{ type: 'text' as const, text: JSON.stringify(result) }],
      structuredContent: result as unknown as Record<string, unknown>,
      isError,
    };
  });
  return server;
}
