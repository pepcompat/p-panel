/**
 * P14-T4: the single inventory of high-risk mutations (brief §3, threat model §4 "privileged" /
 * "destructive"). For every entry the security suite (`tests/security/high-risk/high-risk.spec.ts`)
 * proves, on a production target:
 *   - without the required approval / step-up the change is refused with `refusal`;
 *   - through the proper flow the change is accepted and an audit row `auditAction` is written;
 *   - the resource then exposes a reconciliation state from `pendingStates` (the Center never reports
 *     success before the agent / provider has), or — for Center-only changes — a `finalStates` value.
 * Adding a high-risk route means adding it here AND a scenario in the security test (the test fails on
 * an inventory entry without a scenario).
 */

export const HIGH_RISK_LEVELS = ['privileged', 'destructive'] as const;
export type HighRiskLevel = (typeof HIGH_RISK_LEVELS)[number];

/**
 * - `always`: every call needs a valid `X-Step-Up` token
 * - `production`: only when the target is a production server / environment
 * - `approver`: the step-up is required from the approver (on the approval route), not the requester
 * - `none`: no step-up (see `finding` when that is a gap)
 */
export type HighRiskStepUp = 'always' | 'production' | 'approver' | 'none';

export interface HighRiskMutation {
  /** stable id (`<module>.<action>`) */
  id: string;
  /** `METHOD /api/v1/...` with Nest params */
  route: string;
  /** coarse permission of the route */
  permission: string;
  risk: HighRiskLevel;
  /**
   * The approval route a second human (approvals.decide, step-up, never the requester, never an MCP
   * principal) must call before the change runs in production; null when production needs no approval.
   */
  productionApproval: string | null;
  stepUp: HighRiskStepUp;
  /**
   * What the gate answers on production without the approval (or the step-up). For `parked` entries
   * the route itself accepts the request only as a plan in `parkedState` (no job is dispatched) and
   * the refusal is the approval route's answer without step-up.
   */
  refusal: { status: number; code: string };
  /** production request accepted only as a parked plan in this state until approved */
  parkedState?: string;
  /** audit action written when the change is accepted */
  auditAction: string;
  /** the success audit is written by a later step (where + which test proves it) */
  deferredAudit?: string;
  /** GET route that exposes the resource state */
  stateRoute: string;
  /** states right after acceptance, before the agent / provider reported (reconciliation) */
  pendingStates: readonly string[];
  /** terminal states (success and failure) the reconciliation ends in */
  finalStates: readonly string[];
  /**
   * P14 security finding id (docs/SECURITY_TEST_REPORT.md §P14) when the current control is weaker than
   * the threat model asks.
   */
  finding?: string;
}

const m = (x: HighRiskMutation): HighRiskMutation => x;

export const HIGH_RISK_MUTATIONS: readonly HighRiskMutation[] = [
  // ---------------------------------------------------------------- P4 deploy / rollback
  m({
    id: 'deployment.create',
    route: 'POST /api/v1/applications/:id/deployments',
    permission: 'apps.deploy',
    risk: 'privileged',
    productionApproval: 'POST /api/v1/deployments/:id/approve',
    stepUp: 'approver',
    refusal: { status: 403, code: 'STEP_UP_REQUIRED' },
    parkedState: 'awaiting_approval',
    auditAction: 'deployments.approve',
    stateRoute: 'GET /api/v1/deployments/:id',
    pendingStates: ['queued', 'preflight', 'pulling', 'starting', 'health_check', 'routing'],
    finalStates: ['succeeded', 'failed', 'rolled_back', 'requires_manual_recovery', 'cancelled'],
  }),
  m({
    id: 'deployment.rollback',
    route: 'POST /api/v1/applications/:id/rollback',
    permission: 'apps.deploy',
    risk: 'privileged',
    productionApproval: 'POST /api/v1/deployments/:id/approve',
    stepUp: 'approver',
    refusal: { status: 403, code: 'STEP_UP_REQUIRED' },
    parkedState: 'awaiting_approval',
    auditAction: 'deployments.rollback',
    stateRoute: 'GET /api/v1/deployments/:id',
    pendingStates: ['awaiting_approval', 'queued', 'preflight', 'pulling', 'starting'],
    finalStates: ['succeeded', 'failed', 'rolled_back', 'requires_manual_recovery', 'cancelled'],
  }),
  // ---------------------------------------------------------------- P3 nginx
  m({
    id: 'nginx.revision.apply',
    route: 'POST /api/v1/nginx-revisions/:id/apply',
    permission: 'nginx.write',
    risk: 'privileged',
    productionApproval: 'POST /api/v1/nginx-revisions/:id/approve',
    stepUp: 'production',
    refusal: { status: 409, code: 'APPROVAL_REQUIRED' },
    auditAction: 'nginx_revisions.apply',
    stateRoute: 'GET /api/v1/nginx-revisions/:id',
    pendingStates: ['applying'],
    finalStates: ['applied', 'apply_failed', 'reverted', 'requires_manual_recovery'],
  }),
  // ---------------------------------------------------------------- P6 restore
  m({
    id: 'restore.execute',
    route: 'POST /api/v1/restores/:id/execute',
    permission: 'backups.restore',
    risk: 'destructive',
    productionApproval: 'POST /api/v1/restores/:id/approve',
    stepUp: 'approver',
    refusal: { status: 409, code: 'APPROVAL_REQUIRED' },
    auditAction: 'restores.execute',
    stateRoute: 'GET /api/v1/restores/:id',
    pendingStates: ['running'],
    finalStates: ['verified', 'failed', 'requires_manual_recovery'],
  }),
  // ---------------------------------------------------------------- P11 firewall
  m({
    id: 'firewall.rollout.start',
    route: 'POST /api/v1/firewall/rollouts/:id/start',
    permission: 'policies.manage',
    risk: 'destructive',
    productionApproval: 'POST /api/v1/firewall/rollouts/:id/approve',
    stepUp: 'production',
    refusal: { status: 409, code: 'APPROVAL_REQUIRED' },
    auditAction: 'firewall.rollout.start',
    stateRoute: 'GET /api/v1/firewall/rollouts/:id',
    pendingStates: ['running'],
    finalStates: ['completed', 'partially_applied', 'failed', 'restored', 'cancelled'],
  }),
  m({
    id: 'firewall.cloud.write_enable',
    route: 'POST /api/v1/provider-integrations/:id/firewall-write',
    permission: 'policies.manage',
    risk: 'privileged',
    productionApproval: null,
    stepUp: 'always',
    refusal: { status: 403, code: 'STEP_UP_REQUIRED' },
    auditAction: 'firewall.cloud.write_enabled',
    stateRoute: 'GET /api/v1/provider-integrations',
    pendingStates: [],
    finalStates: ['firewallWrite=true', 'firewallWrite=false'],
  }),
  // ---------------------------------------------------------------- P12 plugins / databases
  m({
    id: 'plugin.plan.execute',
    route: 'POST /api/v1/plugin-plans/:id/execute',
    permission: 'plugins.install',
    risk: 'privileged',
    productionApproval: 'POST /api/v1/plugin-plans/:id/approve',
    stepUp: 'production',
    refusal: { status: 409, code: 'APPROVAL_REQUIRED' },
    auditAction: 'plugin.plan.execute',
    stateRoute: 'GET /api/v1/plugin-plans/:id',
    pendingStates: ['executing'],
    finalStates: ['completed', 'partially_failed', 'failed'],
  }),
  m({
    id: 'database.create',
    route: 'POST /api/v1/database-instances/:id/databases',
    permission: 'db.manage',
    risk: 'privileged',
    productionApproval: 'POST /api/v1/database-operations/:id/approve',
    stepUp: 'production',
    refusal: { status: 403, code: 'STEP_UP_REQUIRED' },
    auditAction: 'database.create',
    stateRoute: 'GET /api/v1/database-operations/:id',
    pendingStates: ['awaiting_approval', 'queued', 'running'],
    finalStates: ['succeeded', 'failed'],
  }),
  m({
    id: 'database.rotate',
    route: 'POST /api/v1/managed-databases/:id/rotate',
    permission: 'db.manage',
    risk: 'destructive',
    productionApproval: 'POST /api/v1/database-operations/:id/approve',
    stepUp: 'production',
    refusal: { status: 403, code: 'STEP_UP_REQUIRED' },
    auditAction: 'database.rotate',
    stateRoute: 'GET /api/v1/database-operations/:id',
    pendingStates: ['awaiting_approval', 'queued', 'running'],
    finalStates: ['succeeded', 'failed'],
  }),
  m({
    id: 'database.drop',
    route: 'POST /api/v1/managed-databases/:id/drop',
    permission: 'db.manage',
    risk: 'destructive',
    productionApproval: 'POST /api/v1/database-operations/:id/approve',
    stepUp: 'production',
    refusal: { status: 403, code: 'STEP_UP_REQUIRED' },
    auditAction: 'database.drop',
    stateRoute: 'GET /api/v1/database-operations/:id',
    pendingStates: ['awaiting_approval', 'queued', 'running'],
    finalStates: ['succeeded', 'failed'],
  }),
  // ---------------------------------------------------------------- P10 SSH
  m({
    id: 'ssh.grant.production',
    route: 'POST /api/v1/ssh/grants',
    permission: 'ssh.connect',
    risk: 'privileged',
    productionApproval: 'POST /api/v1/ssh/grants/:id/approve',
    stepUp: 'approver',
    // production grants are created awaiting_approval; a session on them is refused until approved
    refusal: { status: 403, code: 'SSH_GRANT_INVALID' },
    auditAction: 'ssh.grant.approve',
    stateRoute: 'GET /api/v1/ssh/grants',
    pendingStates: ['awaiting_approval'],
    finalStates: ['active', 'expired', 'revoked', 'rejected'],
  }),
  m({
    id: 'ssh.session.production',
    route: 'POST /api/v1/ssh/sessions',
    permission: 'ssh.connect',
    risk: 'privileged',
    productionApproval: null,
    stepUp: 'production',
    refusal: { status: 403, code: 'STEP_UP_REQUIRED' },
    auditAction: 'ssh.session.open',
    deferredAudit:
      'ticket mint is not audited on success; ssh.session.open is written when the WebSocket opens (tests/security/ssh/ssh-gateway.spec.ts), refusals as ssh.session.denied',
    stateRoute: 'GET /api/v1/ssh/sessions',
    pendingStates: ['pending'],
    finalStates: ['open', 'closed', 'failed'],
  }),
  // ---------------------------------------------------------------- P9 gateway
  m({
    id: 'gateway.plan.apply',
    route: 'POST /api/v1/gateway-plans/:id/apply',
    permission: 'policies.manage',
    risk: 'privileged',
    productionApproval: 'POST /api/v1/gateway-plans/:id/approve',
    stepUp: 'production',
    refusal: { status: 409, code: 'APPROVAL_REQUIRED' },
    auditAction: 'gateway_plans.apply',
    stateRoute: 'GET /api/v1/gateway-plans/:id',
    pendingStates: ['applying'],
    finalStates: ['applied', 'failed', 'rolled_back'],
  }),
  // ---------------------------------------------------------------- P9 connection policy
  m({
    id: 'server.connection_policy.private_only',
    route: 'PATCH /api/v1/servers/:id',
    permission: 'servers.operate',
    risk: 'destructive',
    productionApproval: null,
    stepUp: 'production',
    refusal: { status: 403, code: 'STEP_UP_REQUIRED' },
    auditAction: 'servers.update',
    stateRoute: 'GET /api/v1/servers/:id',
    pendingStates: [],
    finalStates: ['connectionPolicy=private_only'],
    // threat model §4 lists this as destructive (approval); the API contract chose step-up only
    finding: 'SEC-P14-02',
  }),
  m({
    id: 'server.revoke',
    route: 'POST /api/v1/servers/:id/revoke',
    permission: 'servers.revoke',
    risk: 'destructive',
    productionApproval: null,
    stepUp: 'production',
    refusal: { status: 403, code: 'STEP_UP_REQUIRED' },
    auditAction: 'servers.revoke',
    stateRoute: 'GET /api/v1/servers/:id',
    pendingStates: [],
    finalStates: ['revoked'],
    // threat model §4 lists this as destructive (approval); the API contract chose step-up only
    finding: 'SEC-P14-02',
  }),
  // ---------------------------------------------------------------- P13 MCP clients
  m({
    id: 'mcp.client.create',
    route: 'POST /api/v1/mcp/clients',
    permission: 'ai.admin',
    risk: 'privileged',
    productionApproval: null,
    stepUp: 'always',
    refusal: { status: 403, code: 'STEP_UP_REQUIRED' },
    auditAction: 'mcp.client.create',
    stateRoute: 'GET /api/v1/mcp/clients/:id',
    pendingStates: [],
    finalStates: ['active'],
  }),
  m({
    id: 'mcp.client.rotate_secret',
    route: 'POST /api/v1/mcp/clients/:id/rotate-secret',
    permission: 'ai.admin',
    risk: 'privileged',
    productionApproval: null,
    stepUp: 'always',
    refusal: { status: 403, code: 'STEP_UP_REQUIRED' },
    auditAction: 'mcp.client.rotate_secret',
    stateRoute: 'GET /api/v1/mcp/clients/:id',
    pendingStates: [],
    finalStates: ['active'],
  }),
  m({
    id: 'mcp.client.revoke',
    route: 'POST /api/v1/mcp/clients/:id/revoke',
    permission: 'ai.admin',
    risk: 'destructive',
    productionApproval: null,
    stepUp: 'always',
    refusal: { status: 403, code: 'STEP_UP_REQUIRED' },
    auditAction: 'mcp.client.revoke',
    stateRoute: 'GET /api/v1/mcp/clients/:id',
    pendingStates: [],
    finalStates: ['revoked'],
  }),
  // ---------------------------------------------------------------- P1 users / roles
  // P14 (SEC-P14-01, fixed): step-up in every environment, refusals audited as denied
  m({
    id: 'user.create',
    route: 'POST /api/v1/users',
    permission: 'users.manage',
    risk: 'privileged',
    productionApproval: null,
    stepUp: 'always',
    refusal: { status: 403, code: 'STEP_UP_REQUIRED' },
    auditAction: 'users.create',
    stateRoute: 'GET /api/v1/users',
    pendingStates: [],
    finalStates: ['active'],
  }),
  m({
    id: 'role_binding.create',
    route: 'POST /api/v1/users/:id/role-bindings',
    permission: 'users.manage',
    risk: 'privileged',
    productionApproval: null,
    stepUp: 'always',
    refusal: { status: 403, code: 'STEP_UP_REQUIRED' },
    auditAction: 'role_bindings.create',
    stateRoute: 'GET /api/v1/users',
    pendingStates: [],
    finalStates: ['bound'],
  }),
  m({
    id: 'role_binding.delete',
    route: 'DELETE /api/v1/role-bindings/:id',
    permission: 'users.manage',
    risk: 'privileged',
    productionApproval: null,
    stepUp: 'always',
    refusal: { status: 403, code: 'STEP_UP_REQUIRED' },
    auditAction: 'role_bindings.delete',
    stateRoute: 'GET /api/v1/users',
    pendingStates: [],
    finalStates: ['unbound'],
  }),
];

export const HIGH_RISK_ROUTES: ReadonlySet<string> = new Set(
  HIGH_RISK_MUTATIONS.map((x) => x.route),
);
