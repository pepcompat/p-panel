import { AsyncLocalStorage } from 'node:async_hooks';

export interface RequestContext {
  requestId: string;
  ip?: string;
  /** P13: set by the AuthGuard for exchanged MCP tokens (audit tagging) */
  mcp?: { clientId: string; ownerId: string; invocationId: string; tool: string };
}

export const requestContext = new AsyncLocalStorage<RequestContext>();

export function currentRequestId(): string | undefined {
  return requestContext.getStore()?.requestId;
}
