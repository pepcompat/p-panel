/**
 * P11 endpoints (docs/P11_FIREWALL_CONTRACT.md §4–§7). Every write that the contract puts behind
 * step-up takes the token explicitly and sends it as X-Step-Up.
 */
import { api } from './index';
import type { Query } from './client';
import type {
  AssignmentScope,
  CloudFirewall,
  CreateRolloutInput,
  FirewallAssignment,
  FirewallPolicy,
  FirewallPolicyDetail,
  FirewallPolicyVersion,
  FirewallRollout,
  FirewallRolloutDetail,
  FirewallRule,
  FirewallServerSummary,
  FirewallServerView,
  PolicyDefaults,
  PolicyTargetKind,
  PolicyVersionDiff,
  ValidateResult,
} from './p11-types';

const enc = encodeURIComponent;
const stepUp = (token?: string) => (token ? { 'X-Step-Up': token } : undefined);

export const firewallServersApi = {
  /** GET /firewall/servers: one summary per visible server (fleet list) */
  list: (query?: Query) =>
    api
      .list<FirewallServerSummary>('/firewall/servers', { query: { limit: 100, ...query } })
      .then((r) => r.items),
  get: (serverId: string) => api.get<FirewallServerView>(`/firewall/servers/${enc(serverId)}`),
  /** 202 { jobId } */
  inspect: (serverId: string) =>
    api.post<{ jobId: string }>(`/firewall/servers/${enc(serverId)}/inspect`),
  /** policies.manage + step-up */
  reviewDrift: (serverId: string, note: string, stepUpToken: string) =>
    api.post<FirewallServerView>(
      `/firewall/servers/${enc(serverId)}/drift/review`,
      { note },
      { headers: stepUp(stepUpToken) },
    ),
};

export const firewallPoliciesApi = {
  list: (query?: Query) =>
    api
      .list<FirewallPolicy>('/firewall/policies', { query: { limit: 100, ...query } })
      .then((r) => r.items),
  get: (id: string) => api.get<FirewallPolicyDetail>(`/firewall/policies/${enc(id)}`),
  create: (body: { name: string; description?: string; targetKind: PolicyTargetKind }) =>
    api.post<FirewallPolicy>('/firewall/policies', body),
  /** 201, new immutable version */
  createVersion: (
    id: string,
    body: { rules: FirewallRule[]; defaults: PolicyDefaults; note?: string },
  ) => api.post<FirewallPolicyVersion>(`/firewall/policies/${enc(id)}/versions`, body),
  version: (id: string, version: number) =>
    api.get<FirewallPolicyVersion>(`/firewall/policies/${enc(id)}/versions/${version}`),
  diff: (id: string, from: number, to: number) =>
    api.get<PolicyVersionDiff>(`/firewall/policies/${enc(id)}/diff`, { query: { from, to } }),
  archive: (id: string) => api.post<FirewallPolicy>(`/firewall/policies/${enc(id)}/archive`),
  assign: (id: string, body: { scopeType: AssignmentScope; scopeId: string; priority?: number }) =>
    api.post<FirewallAssignment>(`/firewall/policies/${enc(id)}/assignments`, body),
  unassign: (assignmentId: string) =>
    api.del<unknown>(`/firewall/assignments/${enc(assignmentId)}`),
};

export const firewallPlanApi = {
  /** dry-run: no rows, no jobs */
  validate: (body: { policyId: string; versionId: string; serverIds?: string[] }) =>
    api.post<ValidateResult>('/firewall/validate', body),
};

export const firewallRolloutsApi = {
  list: (query?: Query) =>
    api
      .list<FirewallRollout>('/firewall/rollouts', { query: { limit: 100, ...query } })
      .then((r) => r.items),
  get: (id: string) => api.get<FirewallRolloutDetail>(`/firewall/rollouts/${enc(id)}`),
  /** 201; 422 MANAGEMENT_LOCKOUT (or the finding's code) with per-target details */
  create: (body: CreateRolloutInput) => api.post<FirewallRolloutDetail>('/firewall/rollouts', body),
  /** approvals.decide + step-up; 403 SELF_APPROVAL_FORBIDDEN; 409 PLAN_STALE */
  approve: (r: Pick<FirewallRollout, 'id' | 'planHash'>, stepUpToken: string) =>
    api.post<FirewallRolloutDetail>(
      `/firewall/rollouts/${enc(r.id)}/approve`,
      { planHash: r.planHash },
      { headers: stepUp(stepUpToken) },
    ),
  /** 422 RISK_NOT_ACKNOWLEDGED; step-up when production */
  start: (id: string, acknowledgedRisks: string[], stepUpToken?: string) =>
    api.post<FirewallRolloutDetail>(
      `/firewall/rollouts/${enc(id)}/start`,
      acknowledgedRisks.length ? { acknowledgedRisks } : {},
      { headers: stepUp(stepUpToken) },
    ),
  action: (id: string, action: 'resume' | 'retry' | 'restore' | 'cancel', stepUpToken?: string) =>
    api.post<FirewallRolloutDetail>(`/firewall/rollouts/${enc(id)}/${action}`, undefined, {
      headers: stepUp(stepUpToken),
    }),
};

export const firewallCloudApi = {
  list: () =>
    api.list<CloudFirewall>('/firewall/cloud', { query: { limit: 100 } }).then((r) => r.items),
  /** policies.manage + step-up, audited (firewall.cloud.write_enabled) */
  setWrite: (integrationId: string, enabled: boolean, stepUpToken: string) =>
    api.post<{ id: string; firewallWrite: boolean }>(
      `/provider-integrations/${enc(integrationId)}/firewall-write`,
      { enabled },
      { headers: stepUp(stepUpToken) },
    ),
};
