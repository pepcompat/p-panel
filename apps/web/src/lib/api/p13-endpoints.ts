/**
 * P13 endpoints (docs/P13_MCP_CONTRACT.md §1, §2, §4, §6). Admin writes are behind `ai.admin` +
 * step-up (X-Step-Up); approvals are `approvals.decide` + step-up. A client secret is only ever
 * part of the create / rotate response and the callers must not cache it.
 */
import { api } from './index';
import type { Query } from './client';
import type {
  AiPolicyInput,
  AiPolicyView,
  ApprovalRequestView,
  AiTimelineView,
  ConsentDecisionInput,
  ConsentDetails,
  McpClientInput,
  McpClientStatusResult,
  McpClientView,
  McpClientWithSecret,
  McpInvocationView,
  McpServerInfo,
  McpToolView,
} from './p13-types';

const enc = encodeURIComponent;
const stepUp = (token?: string) => (token ? { 'X-Step-Up': token } : undefined);

export const mcpApi = {
  serverInfo: () => api.get<McpServerInfo>('/mcp/server-info'),
  clients: () =>
    api.list<McpClientView>('/mcp/clients', { query: { limit: 100 } }).then((r) => r.items),
  client: (id: string) => api.get<McpClientView>(`/mcp/clients/${enc(id)}`),
  /** 201; `clientSecret` present once for client_credentials clients */
  createClient: (body: McpClientInput, stepUpToken: string) =>
    api.post<McpClientWithSecret>('/mcp/clients', body, { headers: stepUp(stepUpToken) }),
  updateClient: (id: string, body: Partial<McpClientInput>, stepUpToken?: string) =>
    api.patch<McpClientView>(`/mcp/clients/${enc(id)}`, body, { headers: stepUp(stepUpToken) }),
  rotateSecret: (id: string, stepUpToken: string) =>
    api.post<McpClientWithSecret>(`/mcp/clients/${enc(id)}/rotate-secret`, undefined, {
      headers: stepUp(stepUpToken),
    }),
  setStatus: (id: string, action: 'disable' | 'enable' | 'revoke', stepUpToken?: string) =>
    api.post<McpClientStatusResult>(`/mcp/clients/${enc(id)}/${action}`, undefined, {
      headers: stepUp(stepUpToken),
    }),
  /** with `clientId`: each tool carries `allowed` for that client (scopes ∩ owner permissions) */
  tools: (clientId?: string) =>
    api
      .list<McpToolView>('/mcp/tools', { query: clientId ? { clientId } : {} })
      .then((r) => r.items),
  policies: (q: Query = {}) =>
    api.list<AiPolicyView>('/mcp/policies', { query: { limit: 100, ...q } }).then((r) => r.items),
  createPolicy: (body: AiPolicyInput, stepUpToken: string) =>
    api.post<AiPolicyView>('/mcp/policies', body, { headers: stepUp(stepUpToken) }),
  updatePolicy: (
    id: string,
    body: Pick<AiPolicyInput, 'tools' | 'mode'> & { applicationId?: string | null },
    stepUpToken: string,
  ) => api.patch<AiPolicyView>(`/mcp/policies/${enc(id)}`, body, { headers: stepUp(stepUpToken) }),
  deletePolicy: (id: string, stepUpToken: string) =>
    api.del(`/mcp/policies/${enc(id)}`, { headers: stepUp(stepUpToken) }),
  /** Query Builder: client_id, outcome, tool[in], resource_id, created_at[gte] */
  invocations: (q: Query = {}) => api.list<McpInvocationView>('/mcp/invocations', { query: q }),
  invocation: (id: string) => api.get<McpInvocationView>(`/mcp/invocations/${enc(id)}`),
  /** AI job timeline of a deployment (Requested → … → Completed/Failed/Rollback) */
  timeline: (deploymentId: string) =>
    api.get<AiTimelineView>(`/deployments/${enc(deploymentId)}/ai-timeline`),
};

export const approvalsApi = {
  list: (q: Query = {}) =>
    api.list<ApprovalRequestView>('/approvals', { query: { limit: 100, ...q } }),
  get: (id: string) => api.get<ApprovalRequestView>(`/approvals/${enc(id)}`),
  /** approvals.decide + step-up; 409 APPROVAL_INVALIDATED / PLAN_HASH_MISMATCH, 403 SELF_APPROVAL_FORBIDDEN */
  approve: (id: string, planHash: string, stepUpToken: string) =>
    api.post<ApprovalRequestView>(
      `/approvals/${enc(id)}/approve`,
      { planHash },
      { headers: stepUp(stepUpToken) },
    ),
  reject: (id: string, reason: string) =>
    api.post<ApprovalRequestView>(`/approvals/${enc(id)}/reject`, { reason }),
};

export const oauthConsentApi = {
  /** the consent request the Center created in GET /oauth/authorize (owner only, else 404) */
  request: (id: string) => api.get<ConsentDetails>(`/oauth/authorize/requests/${enc(id)}`),
  /** same-origin POST (`state` optional: the Center echoes the stored one); step-up for deploy:* scopes */
  decide: (body: ConsentDecisionInput, stepUpToken?: string) =>
    api.post<{ redirectTo: string }>('/oauth/authorize/decision', body, {
      headers: stepUp(stepUpToken),
    }),
};
