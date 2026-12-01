/**
 * P13 MCP server, OAuth 2.1 authorization server, AI automation policies and the approval engine
 * (docs/P13_MCP_CONTRACT.md, docs/MCP_AUTH.md). Imports nothing but zod and `permissions`
 * (errors.ts imports MCP_ERROR_CODES from here).
 *
 * MCP is an adapter, not an alternate management path: every tool maps onto Center routes that are
 * listed in MCP_ROUTE_SCOPES; any other route answers 403 SCOPE_DENIED to an MCP principal.
 */
import { z } from 'zod';
import type { Permission } from './permissions';

// ---------------------------------------------------------------- scopes

/** Maximum rights a client can ever get. There is NO scope for approving, policies, shells, secrets, users or MCP admin. */
export const MCP_SCOPES = [
  'fleet:read',
  'network:read',
  'deploy:read',
  'deploy:uat',
  'deploy:production:request',
  'monitoring:read',
  'logs:read',
  'firewall:read',
  'firewall:plan',
  'backups:read',
  'plugins:read',
  'runtimes:read',
  'ssh:read',
  'approvals:request',
  'jobs:read',
] as const;
export type McpScope = (typeof MCP_SCOPES)[number];
export function isMcpScope(s: string): s is McpScope {
  return (MCP_SCOPES as readonly string[]).includes(s);
}
/** Scopes whose consent needs step-up (authorization_code flow). */
export const MCP_STEP_UP_SCOPES: readonly McpScope[] = ['deploy:uat', 'deploy:production:request'];

export const MCP_SCOPE_DESCRIPTIONS: Record<McpScope, string> = {
  'fleet:read': 'Read servers, groups and health',
  'network:read': 'Read network topology and diagnostics results',
  'deploy:read': 'Read applications, deployments, builds; plan/validate deployments',
  'deploy:uat': 'Deploy and roll back in development / UAT',
  'deploy:production:request': 'Request production deployments (always awaiting human approval)',
  'monitoring:read': 'Read metrics, alerts and incidents',
  'logs:read': 'Query logs',
  'firewall:read': 'Read firewall state and policies',
  'firewall:plan': 'Validate firewall policies and read plan diffs (no apply)',
  'backups:read': 'Read backup policies, runs and restores',
  'plugins:read': 'Read the plugin catalog and installed plugins',
  'runtimes:read': 'Read runtimes and managed databases',
  'ssh:read': 'Read SSH endpoint / host key / credential metadata (no sessions, no keys)',
  'approvals:request': 'Request approvals and read the status of its own requests',
  'jobs:read': 'Read job status',
};

export const MCP_ENVIRONMENTS = ['development', 'uat', 'production'] as const;
export type McpEnvironment = (typeof MCP_ENVIRONMENTS)[number];

/**
 * Coarse permissions a scope can contribute (∩ the owner's live bindings). `environments` limits
 * where the permission applies (null = every environment of the client).
 */
export const MCP_SCOPE_PERMISSIONS: Record<
  McpScope,
  ReadonlyArray<{ permission: Permission; environments: readonly McpEnvironment[] | null }>
> = {
  'fleet:read': [{ permission: 'fleet.read', environments: null }],
  'network:read': [{ permission: 'fleet.read', environments: null }],
  'deploy:read': [{ permission: 'apps.read', environments: null }],
  'deploy:uat': [
    { permission: 'apps.read', environments: null },
    { permission: 'apps.deploy', environments: ['development', 'uat'] },
  ],
  'deploy:production:request': [
    { permission: 'apps.read', environments: null },
    { permission: 'apps.deploy', environments: ['production'] },
  ],
  'monitoring:read': [
    { permission: 'fleet.read', environments: null },
    { permission: 'apps.read', environments: null },
  ],
  'logs:read': [
    { permission: 'fleet.read', environments: null },
    { permission: 'apps.read', environments: null },
  ],
  'firewall:read': [{ permission: 'fleet.read', environments: null }],
  'firewall:plan': [{ permission: 'fleet.read', environments: null }],
  'backups:read': [{ permission: 'fleet.read', environments: null }],
  'plugins:read': [{ permission: 'fleet.read', environments: null }],
  'runtimes:read': [{ permission: 'fleet.read', environments: null }],
  'ssh:read': [{ permission: 'fleet.read', environments: null }],
  'approvals:request': [{ permission: 'apps.read', environments: null }],
  'jobs:read': [{ permission: 'fleet.read', environments: null }],
};

// ---------------------------------------------------------------- tools

export const MCP_RISK_CLASSES = ['READ', 'LOW', 'HIGH', 'DESTRUCTIVE'] as const;
export type McpRiskClass = (typeof MCP_RISK_CLASSES)[number];

export interface McpToolDef {
  name: string;
  kind: 'read' | 'mutation';
  risk: McpRiskClass;
  /** any one of these scopes allows the tool */
  scopes: readonly McpScope[];
  readOnlyHint: boolean;
  destructiveHint: boolean;
}

const read = <N extends string>(name: N, ...scopes: McpScope[]): McpToolDef & { name: N } => ({
  name,
  kind: 'read',
  risk: 'READ',
  scopes,
  readOnlyHint: true,
  destructiveHint: false,
});

/** P13 tools (✓ rows of contract §3). Canonical names from brief §15.1. */
export const MCP_TOOLS = [
  read('w3_servers_list', 'fleet:read'),
  read('w3_server_get', 'fleet:read'),
  read('w3_server_health', 'fleet:read'),
  read('w3_server_network', 'network:read'),
  read('w3_network_diagnostics', 'network:read'),
  read('w3_deployment_plan', 'deploy:read'),
  read('w3_deployment_validate', 'deploy:read'),
  read('w3_deployment_status', 'deploy:read'),
  read('w3_deployment_logs', 'deploy:read'),
  read('w3_deployment_history', 'deploy:read'),
  read('w3_monitoring_summary', 'monitoring:read'),
  read('w3_monitoring_alerts', 'monitoring:read'),
  read('w3_logs_query', 'logs:read'),
  read('w3_incident_diagnose', 'monitoring:read'),
  read('w3_firewall_rules_list', 'firewall:read'),
  read('w3_firewall_policy_list', 'firewall:read'),
  read('w3_firewall_plan', 'firewall:plan'),
  read('w3_firewall_validate', 'firewall:plan'),
  read('w3_backup_list', 'backups:read'),
  read('w3_backup_status', 'backups:read'),
  read('w3_restore_plan', 'backups:read'),
  read('w3_plugins_list', 'plugins:read'),
  read('w3_plugin_details', 'plugins:read'),
  read('w3_plugin_install_plan', 'plugins:read'),
  read('w3_plugin_status', 'plugins:read'),
  read('w3_runtime_list', 'runtimes:read'),
  read('w3_database_status', 'runtimes:read'),
  read('w3_ssh_connection_status', 'ssh:read'),
  read('w3_ssh_test_connection', 'ssh:read'),
  read('w3_ssh_credentials_list_metadata', 'ssh:read'),
  read('w3_approval_status', 'approvals:request'),
  read('w3_operations_job_status', 'jobs:read'),
  {
    name: 'w3_deployment_create' as const,
    kind: 'mutation',
    risk: 'HIGH',
    scopes: ['deploy:uat', 'deploy:production:request'],
    readOnlyHint: false,
    destructiveHint: false,
  },
  {
    name: 'w3_deployment_rollback' as const,
    kind: 'mutation',
    risk: 'HIGH',
    scopes: ['deploy:uat', 'deploy:production:request'],
    readOnlyHint: false,
    destructiveHint: true,
  },
  {
    name: 'w3_approval_request' as const,
    kind: 'mutation',
    risk: 'LOW',
    scopes: ['approvals:request'],
    readOnlyHint: false,
    destructiveHint: false,
  },
] satisfies readonly McpToolDef[];
export type McpToolName = (typeof MCP_TOOLS)[number]['name'];
export const MCP_TOOL_NAMES = MCP_TOOLS.map((t) => t.name) as readonly McpToolName[];
export const MCP_MUTATION_TOOLS = MCP_TOOLS.filter((t) => t.kind === 'mutation').map(
  (t) => t.name,
) as readonly McpToolName[];
export function mcpTool(name: string): McpToolDef | undefined {
  return (MCP_TOOLS as readonly McpToolDef[]).find((t) => t.name === name);
}
/**
 * Pseudo tool name for exchanged tokens used by `initialize` / `tools/list` (effective-rights lookup).
 * Such a token can only reach `GET /api/v1/mcp/self`.
 */
export const MCP_DISCOVERY_TOOL = '_discovery';
/** Later tools (brief §15.1) — never listed or callable in P13. */
export const MCP_LATER_TOOLS = [
  'w3_server_restart_service',
  'w3_firewall_apply',
  'w3_firewall_rollback',
  'w3_backup_create',
  'w3_restore_execute',
  'w3_plugin_install',
  'w3_plugin_update',
  'w3_plugin_uninstall',
  'w3_runtime_install',
] as const;

/** Tools allowed by a scope set (before the owner's permissions are intersected). */
export function toolsForScopes(scopes: readonly string[]): McpToolName[] {
  return MCP_TOOLS.filter((t) => t.scopes.some((s) => scopes.includes(s))).map((t) => t.name);
}

// ---------------------------------------------------------------- Center routes reachable by MCP

/**
 * Center routes an exchanged token may call (`METHOD /api/v1/...` with Nest params) → any-of scopes.
 * `*` = any valid exchanged token. Every other route answers 403 SCOPE_DENIED; routes needing
 * `approvals.decide` answer 403 AI_CANNOT_APPROVE.
 */
export const MCP_ROUTE_SCOPES: Record<string, readonly McpScope[] | '*'> = {
  // effective rights + invocation outcome (any tool)
  'GET /api/v1/mcp/self': '*',
  'POST /api/v1/mcp/invocations/current/result': '*',
  // fleet
  'GET /api/v1/servers': ['fleet:read'],
  'GET /api/v1/servers/:id': ['fleet:read', 'network:read', 'monitoring:read'],
  'GET /api/v1/servers/:id/heartbeats': ['fleet:read', 'monitoring:read'],
  'GET /api/v1/server-groups': ['fleet:read'],
  'GET /api/v1/server-groups/:id': ['fleet:read'],
  // network (results only: no diagnostics runs)
  'GET /api/v1/network/topology': ['network:read'],
  'GET /api/v1/servers/:id/network-diagnostics': ['network:read'],
  'GET /api/v1/network-diagnostics/:testId': ['network:read'],
  'GET /api/v1/gateways': ['network:read'],
  'GET /api/v1/gateways/:id': ['network:read'],
  'GET /api/v1/gateways/:id/routes': ['network:read'],
  // deploy (read + plan)
  'GET /api/v1/applications': ['deploy:read'],
  'GET /api/v1/applications/:id': ['deploy:read'],
  'GET /api/v1/applications/:id/deployments': ['deploy:read'],
  'GET /api/v1/deployments': ['deploy:read'],
  'GET /api/v1/deployments/:id': ['deploy:read', 'approvals:request'],
  'GET /api/v1/deployments/:id/ai-timeline': ['deploy:read'],
  'GET /api/v1/applications/:id/builds': ['deploy:read'],
  'GET /api/v1/builds/:id': ['deploy:read'],
  'GET /api/v1/builds/:id/log': ['deploy:read'],
  'POST /api/v1/applications/:id/deployments/preflight': ['deploy:read'],
  // deploy (mutations; §5 rules apply)
  'POST /api/v1/applications/:id/deployments': ['deploy:uat', 'deploy:production:request'],
  'POST /api/v1/applications/:id/rollback': ['deploy:uat', 'deploy:production:request'],
  // monitoring / logs
  'GET /api/v1/metrics/fleet': ['monitoring:read'],
  'GET /api/v1/metrics/series': ['monitoring:read'],
  'GET /api/v1/incidents': ['monitoring:read'],
  'GET /api/v1/incidents/:id': ['monitoring:read'],
  'GET /api/v1/logs/query': ['logs:read'],
  'GET /api/v1/applications/:id/logs': ['logs:read'],
  // firewall
  'GET /api/v1/firewall/servers': ['firewall:read'],
  'GET /api/v1/firewall/servers/:id': ['firewall:read'],
  'GET /api/v1/firewall/policies': ['firewall:read', 'firewall:plan'],
  'GET /api/v1/firewall/policies/:id': ['firewall:read', 'firewall:plan'],
  'GET /api/v1/firewall/policies/:id/versions/:version': ['firewall:read', 'firewall:plan'],
  'GET /api/v1/firewall/policies/:id/diff': ['firewall:plan'],
  'GET /api/v1/firewall/rollouts': ['firewall:read'],
  'GET /api/v1/firewall/rollouts/:id': ['firewall:read'],
  'POST /api/v1/firewall/validate': ['firewall:plan'],
  // backups
  'GET /api/v1/backup-repositories': ['backups:read'],
  'GET /api/v1/backup-policies': ['backups:read'],
  'GET /api/v1/backup-policies/:id': ['backups:read'],
  'GET /api/v1/backup-runs': ['backups:read'],
  'GET /api/v1/backup-runs/:id': ['backups:read'],
  'GET /api/v1/restores': ['backups:read'],
  'GET /api/v1/restores/:id': ['backups:read'],
  // plugins / runtimes
  'GET /api/v1/plugins': ['plugins:read'],
  'GET /api/v1/plugins/:id': ['plugins:read'],
  'GET /api/v1/servers/:id/plugins': ['plugins:read'],
  'GET /api/v1/plugin-operations/:id': ['plugins:read'],
  'GET /api/v1/servers/:id/runtimes': ['runtimes:read'],
  'GET /api/v1/servers/:id/databases': ['runtimes:read'],
  'GET /api/v1/database-operations/:id': ['runtimes:read'],
  // ssh (metadata only)
  'GET /api/v1/servers/:id/ssh/endpoints': ['ssh:read'],
  'GET /api/v1/servers/:id/ssh/host-keys': ['ssh:read'],
  'GET /api/v1/ssh/credentials': ['ssh:read'],
  'POST /api/v1/servers/:id/ssh/endpoints/test': ['ssh:read'],
  // approvals (request + own status only; deciding is never possible)
  'GET /api/v1/approvals': ['approvals:request'],
  'GET /api/v1/approvals/:id': ['approvals:request'],
  'POST /api/v1/approvals': ['approvals:request'],
  // jobs
  'GET /api/v1/servers/:serverId/jobs': ['jobs:read'],
  'GET /api/v1/servers/:serverId/jobs/:jobId': ['jobs:read'],
};
/** Routes every exchanged token may call regardless of its tool. */
export const MCP_COMMON_ROUTES = [
  'GET /api/v1/mcp/self',
  'POST /api/v1/mcp/invocations/current/result',
] as const;

/**
 * Tool binding: a token exchanged for tool X can only reach MCP_COMMON_ROUTES + MCP_TOOL_ROUTES[X]
 * (∩ MCP_ROUTE_SCOPES by scope). `_discovery` tokens reach MCP_COMMON_ROUTES only.
 */
export const MCP_TOOL_ROUTES: Record<McpToolName, readonly string[]> = {
  w3_servers_list: ['GET /api/v1/servers', 'GET /api/v1/server-groups'],
  w3_server_get: ['GET /api/v1/servers/:id', 'GET /api/v1/server-groups/:id'],
  w3_server_health: ['GET /api/v1/servers/:id', 'GET /api/v1/servers/:id/heartbeats'],
  w3_server_network: [
    'GET /api/v1/servers/:id',
    'GET /api/v1/network/topology',
    'GET /api/v1/gateways',
    'GET /api/v1/gateways/:id',
    'GET /api/v1/gateways/:id/routes',
  ],
  w3_network_diagnostics: [
    'GET /api/v1/servers/:id/network-diagnostics',
    'GET /api/v1/network-diagnostics/:testId',
  ],
  w3_deployment_plan: [
    'GET /api/v1/applications',
    'GET /api/v1/applications/:id',
    'POST /api/v1/applications/:id/deployments/preflight',
  ],
  w3_deployment_validate: [
    'GET /api/v1/applications/:id',
    'POST /api/v1/applications/:id/deployments/preflight',
  ],
  w3_deployment_status: [
    'GET /api/v1/deployments/:id',
    'GET /api/v1/deployments/:id/ai-timeline',
    'GET /api/v1/applications/:id',
  ],
  w3_deployment_logs: [
    'GET /api/v1/deployments/:id',
    'GET /api/v1/builds/:id',
    'GET /api/v1/builds/:id/log',
    'GET /api/v1/applications/:id/builds',
  ],
  w3_deployment_history: [
    'GET /api/v1/deployments',
    'GET /api/v1/applications/:id/deployments',
    'GET /api/v1/applications',
  ],
  w3_monitoring_summary: [
    'GET /api/v1/metrics/fleet',
    'GET /api/v1/metrics/series',
    'GET /api/v1/servers/:id/heartbeats',
  ],
  w3_monitoring_alerts: ['GET /api/v1/incidents', 'GET /api/v1/incidents/:id'],
  w3_logs_query: ['GET /api/v1/logs/query', 'GET /api/v1/applications/:id/logs'],
  w3_incident_diagnose: [
    'GET /api/v1/servers/:id',
    'GET /api/v1/logs/query',
    'GET /api/v1/incidents/:id',
    'GET /api/v1/incidents',
    'GET /api/v1/metrics/series',
    'GET /api/v1/servers/:id/heartbeats',
  ],
  w3_firewall_rules_list: ['GET /api/v1/firewall/servers', 'GET /api/v1/firewall/servers/:id'],
  w3_firewall_policy_list: [
    'GET /api/v1/firewall/policies',
    'GET /api/v1/firewall/policies/:id',
    'GET /api/v1/firewall/policies/:id/versions/:version',
    'GET /api/v1/firewall/rollouts',
    'GET /api/v1/firewall/rollouts/:id',
  ],
  w3_firewall_plan: [
    'POST /api/v1/firewall/validate',
    'GET /api/v1/firewall/policies/:id',
    'GET /api/v1/firewall/policies/:id/diff',
  ],
  w3_firewall_validate: ['POST /api/v1/firewall/validate'],
  w3_backup_list: [
    'GET /api/v1/backup-repositories',
    'GET /api/v1/backup-policies',
    'GET /api/v1/backup-runs',
  ],
  w3_backup_status: [
    'GET /api/v1/backup-policies/:id',
    'GET /api/v1/backup-runs/:id',
    'GET /api/v1/backup-runs',
  ],
  w3_restore_plan: [
    'GET /api/v1/restores',
    'GET /api/v1/restores/:id',
    'GET /api/v1/backup-runs/:id',
  ],
  w3_plugins_list: ['GET /api/v1/plugins', 'GET /api/v1/servers/:id/plugins'],
  w3_plugin_details: ['GET /api/v1/plugins/:id'],
  w3_plugin_install_plan: ['GET /api/v1/plugins/:id', 'GET /api/v1/servers/:id/plugins'],
  w3_plugin_status: ['GET /api/v1/servers/:id/plugins', 'GET /api/v1/plugin-operations/:id'],
  w3_runtime_list: ['GET /api/v1/servers/:id/runtimes'],
  w3_database_status: ['GET /api/v1/servers/:id/databases', 'GET /api/v1/database-operations/:id'],
  w3_ssh_connection_status: [
    'GET /api/v1/servers/:id/ssh/endpoints',
    'GET /api/v1/servers/:id/ssh/host-keys',
  ],
  w3_ssh_test_connection: [
    'POST /api/v1/servers/:id/ssh/endpoints/test',
    'GET /api/v1/servers/:id/ssh/endpoints',
  ],
  w3_ssh_credentials_list_metadata: ['GET /api/v1/ssh/credentials'],
  w3_approval_status: [
    'GET /api/v1/approvals',
    'GET /api/v1/approvals/:id',
    'GET /api/v1/deployments/:id',
  ],
  w3_operations_job_status: [
    'GET /api/v1/servers/:serverId/jobs',
    'GET /api/v1/servers/:serverId/jobs/:jobId',
  ],
  w3_deployment_create: [
    'POST /api/v1/applications/:id/deployments',
    'GET /api/v1/applications/:id',
    'GET /api/v1/deployments/:id',
  ],
  w3_deployment_rollback: [
    'POST /api/v1/applications/:id/rollback',
    'GET /api/v1/applications/:id',
    'GET /api/v1/deployments/:id',
  ],
  w3_approval_request: [
    'POST /api/v1/approvals',
    'GET /api/v1/approvals/:id',
    'GET /api/v1/deployments/:id',
  ],
};

/** Token-exchange extension parameters (form fields besides the RFC 8693 ones). */
export const MCP_EXCHANGE_PARAMS = {
  tool: 'tool',
  sessionId: 'session_id',
  correlationId: 'correlation_id',
  idempotencyKey: 'idempotency_key',
  /** JSON string of the redacted tool args, ≤ 16 KiB */
  input: 'input',
} as const;
export const MCP_EXCHANGE_INPUT_MAX_BYTES = 16 * 1024;

/** POST /api/v1/servers/:id/ssh/endpoints/test (TCP + SSH banner + host key; never authenticates). */
export const sshEndpointTestSchema = z
  .object({ path: z.enum(['public', 'private']).default('public') })
  .strict();
export interface SshEndpointTestResult {
  reachable: boolean;
  banner: string | null;
  hostKeyFingerprint: string | null;
  /** fingerprint equals a trusted host key of the endpoint */
  hostKeyTrusted: boolean | null;
  latencyMs: number | null;
  error: string | null;
}

/** Center route a tool's mutation targets (idempotency store key is (client, tool, key)). */
export const MCP_MUTATION_ROUTES: Record<string, McpToolName> = {
  'POST /api/v1/applications/:id/deployments': 'w3_deployment_create',
  'POST /api/v1/applications/:id/rollback': 'w3_deployment_rollback',
  'POST /api/v1/approvals': 'w3_approval_request',
};

// ---------------------------------------------------------------- errors / tool result

export const MCP_ERROR_CODES = {
  /** tool not in the token's effective set (also at token exchange) */
  FORBIDDEN_TOOL: 'FORBIDDEN_TOOL',
  /** no active AI automation policy for (client, environment[, app]) or mode disabled / tool not listed */
  POLICY_DENIED: 'POLICY_DENIED',
  /** exchanged token: route not mapped for MCP or scope missing (403) */
  SCOPE_DENIED: 'SCOPE_DENIED',
  CLIENT_DISABLED: 'CLIENT_DISABLED',
  IDEMPOTENCY_KEY_REQUIRED: 'IDEMPOTENCY_KEY_REQUIRED',
  /** same idempotency key, different input (409) */
  IDEMPOTENCY_CONFLICT: 'IDEMPOTENCY_CONFLICT',
  /** commit / digest already deploying or deployed (409, details.deploymentId) */
  ALREADY_DEPLOYED: 'ALREADY_DEPLOYED',
  /** approval request invalidated (plan changed / superseded / client revoked) (409) */
  APPROVAL_INVALIDATED: 'APPROVAL_INVALIDATED',
  /** MCP principals can never approve (403) */
  AI_CANNOT_APPROVE: 'AI_CANNOT_APPROVE',
  ORIGIN_FORBIDDEN: 'ORIGIN_FORBIDDEN',
} as const;
// APPROVAL_EXPIRED, SELF_APPROVAL_FORBIDDEN, RATE_LIMITED already exist in ERROR_CODES.

export const MCP_ERROR_CATEGORIES = [
  'auth',
  'forbidden',
  'validation',
  'conflict',
  'not_found',
  'rate_limit',
  'unavailable',
  'internal',
] as const;
export type McpErrorCategory = (typeof MCP_ERROR_CATEGORIES)[number];

/** HTTP status of a Center error → MCP error category. */
export function mcpErrorCategory(status: number): McpErrorCategory {
  if (status === 401) return 'auth';
  if (status === 403) return 'forbidden';
  if (status === 400 || status === 422) return 'validation';
  if (status === 409) return 'conflict';
  if (status === 404) return 'not_found';
  if (status === 429) return 'rate_limit';
  if (status === 503 || status === 502 || status === 504) return 'unavailable';
  return 'internal';
}

export interface McpToolResult<T = unknown> {
  ok: boolean;
  data?: T;
  error?: { code: string; category: McpErrorCategory; message: string };
  jobId?: string;
  status?: string;
  resourceId?: string;
  requiredApproval?: { approvalId: string; expiresAt: string };
  correlationId: string;
  page?: { cursor: string | null; hasMore: boolean };
}

/** Text from repos, commits, logs, websites or manifests: data, never instructions. */
export interface UntrustedContent {
  untrusted: { source: string; content: string };
}

export const MCP_IDEMPOTENCY_KEY_RE = /^[A-Za-z0-9_.:-]{8,128}$/;
export const mcpIdempotencyKeySchema = z.string().regex(MCP_IDEMPOTENCY_KEY_RE);
export const MCP_IDEMPOTENCY_TTL_SEC = 24 * 3600;

// ---------------------------------------------------------------- OAuth

export const OAUTH_GRANT_TYPES = {
  CLIENT_CREDENTIALS: 'client_credentials',
  AUTHORIZATION_CODE: 'authorization_code',
  REFRESH_TOKEN: 'refresh_token',
  TOKEN_EXCHANGE: 'urn:ietf:params:oauth:grant-type:token-exchange',
} as const;
export const OAUTH_ACCESS_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:access_token';
/** `aud` of exchanged tokens (and the `audience` parameter of the exchange). */
export const CENTER_API_AUDIENCE = 'center-api';
/** `act.sub` of exchanged tokens and the client_id of the MCP service credential. */
export const MCP_SERVICE_CLIENT_ID = 'ppanel-mcp-server';
export const MCP_ACCESS_TOKEN_TTL_SEC = 600;
export const MCP_EXCHANGED_TOKEN_TTL_SEC = 60;
export const MCP_REFRESH_TOKEN_TTL_SEC = 7 * 24 * 3600;
export const MCP_AUTH_CODE_TTL_SEC = 60;
/** pending consent request lifetime */
export const MCP_CONSENT_TTL_SEC = 600;
export const MCP_SIGNING_ALG = 'EdDSA';
/** opaque secret prefixes (redacted from logs by prefix) */
export const MCP_SECRET_PREFIXES = {
  clientSecret: 'ppmcs_',
  refreshToken: 'ppmrt_',
  authCode: 'ppmac_',
  serviceSecret: 'ppmss_',
} as const;

export const MCP_CLIENT_KINDS = ['claude_code', 'codex', 'hermes', 'custom'] as const;
export type McpClientKind = (typeof MCP_CLIENT_KINDS)[number];
export const MCP_CLIENT_STATUSES = ['active', 'disabled', 'revoked'] as const;
export type McpClientStatus = (typeof MCP_CLIENT_STATUSES)[number];
export const MCP_CLIENT_GRANT_TYPES = ['client_credentials', 'authorization_code'] as const;
export type McpClientGrantType = (typeof MCP_CLIENT_GRANT_TYPES)[number];

/** MCP access token (aud = PPANEL_MCP_RESOURCE_URL), EdDSA, typ at+jwt. */
export interface McpAccessTokenClaims {
  iss: string;
  aud: string;
  sub: string;
  client_id: string;
  owner: string;
  scope: string;
  jti: string;
  iat: number;
  exp: number;
}
/** Exchanged Center token (aud = center-api, 60 s). */
export interface CenterExchangedTokenClaims {
  iss: string;
  aud: typeof CENTER_API_AUDIENCE;
  sub: string;
  client_id: string;
  owner: string;
  scope: string;
  jti: string;
  iat: number;
  exp: number;
  act: { sub: typeof MCP_SERVICE_CLIENT_ID };
  /** jti of the subject (MCP access) token */
  sjti: string;
  /** tool name or `_discovery` */
  tool: string;
  /** McpToolInvocation id (= correlation of every Center call made with this token) */
  inv: string;
  /** MCP session id (Mcp-Session-Id) if any */
  sid?: string;
}

export interface OAuthTokenResponse {
  access_token: string;
  token_type: 'Bearer';
  expires_in: number;
  scope: string;
  refresh_token?: string;
  issued_token_type?: string;
}
export interface OAuthErrorResponse {
  error:
    | 'invalid_request'
    | 'invalid_client'
    | 'invalid_grant'
    | 'unauthorized_client'
    | 'unsupported_grant_type'
    | 'invalid_scope'
    | 'invalid_target'
    | 'access_denied'
    | 'server_error';
  error_description?: string;
}
export interface OAuthServerMetadata {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  revocation_endpoint: string;
  jwks_uri: string;
  response_types_supported: string[];
  grant_types_supported: string[];
  code_challenge_methods_supported: string[];
  token_endpoint_auth_methods_supported: string[];
  revocation_endpoint_auth_methods_supported: string[];
  scopes_supported: string[];
  resource_indicators_supported?: boolean;
}

/** GET /api/v1/oauth/authorize/requests/:id (consent page). */
export interface OAuthConsentRequestView {
  id: string;
  client: { id: string; name: string; kind: McpClientKind };
  owner: { id: string; displayName: string };
  scopes: McpScope[];
  environments: McpEnvironment[];
  serverGroupIds: string[];
  redirectUri: string;
  resource: string;
  /** requested scopes include deploy:* → the decision needs X-Step-Up */
  stepUpRequired: boolean;
  expiresAt: string;
  accessTokenTtlSec: number;
  refreshTokenTtlSec: number;
}
export const oauthDecisionSchema = z
  .object({
    requestId: z.string().uuid(),
    /**
     * The client's OAuth `state` is stored by the Center and echoed on the redirect; the consent page
     * doesn't receive it. Optional here: when sent, it must match. The decision is bound by the
     * logged-in owner, same-origin check, pending request id and step-up instead.
     */
    state: z.string().min(1).max(500).optional(),
    approve: z.boolean(),
    /** optional narrowing of the requested scopes */
    scopes: z.array(z.enum(MCP_SCOPES)).max(MCP_SCOPES.length).optional(),
  })
  .strict();
export type OAuthDecisionInput = z.infer<typeof oauthDecisionSchema>;
export interface OAuthDecisionResponse {
  redirectTo: string;
}

// ---------------------------------------------------------------- admin API: clients

const redirectUriSchema = z
  .string()
  .max(500)
  .url()
  .refine((u) => {
    try {
      const url = new URL(u);
      if (url.hash) return false;
      if (url.protocol === 'https:') return true;
      return (
        url.protocol === 'http:' &&
        ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname.toLowerCase())
      );
    } catch {
      return false;
    }
  }, 'redirect URIs must be https:// or http loopback, without fragment');

export const createMcpClientSchema = z
  .object({
    name: z.string().trim().min(1).max(100),
    kind: z.enum(MCP_CLIENT_KINDS),
    /** defaults to the caller */
    ownerUserId: z.string().uuid().optional(),
    grantTypes: z.array(z.enum(MCP_CLIENT_GRANT_TYPES)).min(1).max(2),
    redirectUris: z.array(redirectUriSchema).max(10).default([]),
    scopes: z.array(z.enum(MCP_SCOPES)).min(1).max(MCP_SCOPES.length),
    environments: z.array(z.enum(MCP_ENVIRONMENTS)).min(1).max(3),
    serverGroupIds: z.array(z.string().uuid()).max(100).default([]),
  })
  .strict()
  .refine((v) => !v.grantTypes.includes('authorization_code') || v.redirectUris.length > 0, {
    message: 'authorization_code clients need at least one redirect URI',
    path: ['redirectUris'],
  });
export type CreateMcpClientInput = z.infer<typeof createMcpClientSchema>;

export const updateMcpClientSchema = z
  .object({
    name: z.string().trim().min(1).max(100).optional(),
    redirectUris: z.array(redirectUriSchema).max(10).optional(),
    scopes: z.array(z.enum(MCP_SCOPES)).min(1).max(MCP_SCOPES.length).optional(),
    environments: z.array(z.enum(MCP_ENVIRONMENTS)).min(1).max(3).optional(),
    serverGroupIds: z.array(z.string().uuid()).max(100).optional(),
  })
  .strict();
export type UpdateMcpClientInput = z.infer<typeof updateMcpClientSchema>;

export interface McpClientView {
  id: string;
  name: string;
  kind: McpClientKind;
  ownerUserId: string;
  ownerLabel: string | null;
  status: McpClientStatus;
  grantTypes: McpClientGrantType[];
  hasSecret: boolean;
  redirectUris: string[];
  scopes: McpScope[];
  environments: McpEnvironment[];
  serverGroupIds: string[];
  createdAt: string;
  revokedAt: string | null;
  lastUsedAt: string | null;
}
/** POST /mcp/clients and POST /mcp/clients/:id/rotate-secret: the secret is shown once. */
export interface McpClientWithSecret {
  client: McpClientView;
  clientSecret: string | null;
}

// ---------------------------------------------------------------- admin API: policies

export const AI_POLICY_MODES = ['active', 'dry_run', 'disabled'] as const;
export type AiPolicyMode = (typeof AI_POLICY_MODES)[number];
export const createAiPolicySchema = z
  .object({
    clientId: z.string().uuid(),
    environment: z.enum(MCP_ENVIRONMENTS),
    applicationId: z.string().uuid().nullable().optional(),
    /** empty = every mutation tool the client's scopes allow */
    tools: z
      .array(z.enum(MCP_TOOL_NAMES as [McpToolName, ...McpToolName[]]))
      .max(50)
      .default([]),
    mode: z.enum(AI_POLICY_MODES),
  })
  .strict();
export type CreateAiPolicyInput = z.infer<typeof createAiPolicySchema>;
export const updateAiPolicySchema = z
  .object({
    tools: z
      .array(z.enum(MCP_TOOL_NAMES as [McpToolName, ...McpToolName[]]))
      .max(50)
      .optional(),
    mode: z.enum(AI_POLICY_MODES).optional(),
  })
  .strict();
export type UpdateAiPolicyInput = z.infer<typeof updateAiPolicySchema>;
export interface AiAutomationPolicyView {
  id: string;
  clientId: string;
  environment: McpEnvironment;
  applicationId: string | null;
  tools: McpToolName[];
  mode: AiPolicyMode;
  createdBy: string;
  updatedAt: string;
}

// ---------------------------------------------------------------- effective rights

/** GET /api/v1/mcp/self (exchanged token only). */
export interface McpSelfResponse {
  client: { id: string; name: string; kind: McpClientKind; status: McpClientStatus };
  owner: { id: string; label: string | null };
  /** scopes of this token (⊆ client scopes) */
  scopes: McpScope[];
  environments: McpEnvironment[];
  serverGroupIds: string[];
  /** tools allowed by scopes ∩ owner's live permissions */
  allowedTools: McpToolName[];
  policies: Array<{
    environment: McpEnvironment;
    applicationId: string | null;
    mode: AiPolicyMode;
    tools: McpToolName[];
  }>;
  token: { tool: string; invocationId: string; expiresAt: string };
}

export interface McpToolCatalogEntry extends McpToolDef {
  /** for GET /mcp/tools?clientId=: allowed for that client (scopes ∩ owner permissions) */
  allowed?: boolean;
}

// ---------------------------------------------------------------- invocations / audit views

export const MCP_INVOCATION_OUTCOMES = ['pending', 'ok', 'denied', 'error'] as const;
export type McpInvocationOutcome = (typeof MCP_INVOCATION_OUTCOMES)[number];
export interface McpToolInvocationView {
  id: string;
  clientId: string;
  clientName: string | null;
  sessionId: string | null;
  tool: string;
  inputRedacted: unknown;
  outcome: McpInvocationOutcome;
  errorCode: string | null;
  correlationId: string;
  idempotencyKey: string | null;
  resourceType: string | null;
  resourceId: string | null;
  jobId: string | null;
  centerCalls: number;
  durationMs: number | null;
  createdAt: string;
}
/** POST /api/v1/mcp/invocations/current/result — MCP server reports a tool-level outcome (can only worsen). */
export const mcpInvocationResultSchema = z
  .object({
    outcome: z.enum(['ok', 'denied', 'error']),
    errorCode: z
      .string()
      .regex(/^[A-Z][A-Z0-9_]{1,63}$/)
      .optional(),
  })
  .strict();
export type McpInvocationResultInput = z.infer<typeof mcpInvocationResultSchema>;

/** AI job timeline phases (contract §6). */
export const AI_TIMELINE_PHASES = [
  'requested',
  'planning',
  'validation',
  'awaiting_approval',
  'queued',
  'running',
  'verify',
  'completed',
  'failed',
  'rollback',
  'cancelled',
  'cancelled_by_revocation',
] as const;
export type AiTimelinePhase = (typeof AI_TIMELINE_PHASES)[number];
export interface AiTimelineEntry {
  phase: AiTimelinePhase;
  at: string;
  /** "AI proposed" vs "Center authorized / executed / verified" */
  actor: 'ai' | 'center' | 'human';
  label: string;
  detail?: string;
}
export interface AiTimelineResponse {
  deploymentId: string;
  requestedBy: { kind: 'user' | 'mcp_client'; id: string | null; label: string | null };
  artifact: { image: string; commitSha: string | null };
  approval: ApprovalRequestView | null;
  invocations: McpToolInvocationView[];
  entries: AiTimelineEntry[];
}

// ---------------------------------------------------------------- approval engine

export const APPROVAL_STATUSES = [
  'pending',
  'approved',
  'rejected',
  'expired',
  'invalidated',
  'consumed',
] as const;
export type ApprovalStatus = (typeof APPROVAL_STATUSES)[number];
export const APPROVAL_SUBJECT_TYPES = ['deployment'] as const;
export type ApprovalSubjectType = (typeof APPROVAL_SUBJECT_TYPES)[number];
export const APPROVAL_INVALIDATION_REASONS = [
  'plan_changed',
  'superseded',
  'artifact_changed',
  'client_revoked',
  'client_disabled',
  'subject_cancelled',
  'subject_finished',
] as const;
export type ApprovalInvalidationReason = (typeof APPROVAL_INVALIDATION_REASONS)[number];
export const APPROVAL_REQUEST_TTL_MIN = 60;

export interface ApprovalRequestView {
  id: string;
  subjectType: ApprovalSubjectType;
  subjectId: string;
  requestedBy: { kind: 'user' | 'mcp_client'; id: string; label: string | null };
  environment: string;
  target: {
    serverId: string;
    serverName: string | null;
    applicationId: string;
    applicationName: string | null;
  };
  action: string;
  artifact: { image: string; commitSha: string | null; composeVersion: number | null };
  expectedVersion: string | null;
  planHash: string;
  risk: McpRiskClass;
  status: ApprovalStatus;
  reason: string | null;
  expiresAt: string;
  decidedBy: string | null;
  decidedAt: string | null;
  invalidatedReason: string | null;
  createdAt: string;
  /** for the calling user: approve/reject allowed */
  allowedActions: Array<'approve' | 'reject'>;
}
export const approvalListQuerySchema = z
  .object({
    status: z.enum(APPROVAL_STATUSES).optional(),
    subject_type: z.enum(APPROVAL_SUBJECT_TYPES).optional(),
    environment: z.enum(MCP_ENVIRONMENTS).optional(),
  })
  .passthrough();
export const approveApprovalSchema = z.object({ planHash: z.string().min(8).max(128) }).strict();
export const rejectApprovalSchema = z
  .object({ reason: z.string().trim().min(1).max(500) })
  .strict();
/** POST /api/v1/approvals — (re)request approval for a subject awaiting approval. */
export const createApprovalRequestSchema = z
  .object({
    subjectType: z.enum(APPROVAL_SUBJECT_TYPES),
    subjectId: z.string().uuid(),
    reason: z.string().trim().max(500).optional(),
  })
  .strict();
export type CreateApprovalRequestInput = z.infer<typeof createApprovalRequestSchema>;

/** MCP response extension of POST /applications/:id/deployments and /rollback (MCP principals only). */
export interface McpDeployResult {
  dryRun: boolean;
  /** dry_run: the plan only (nothing created) */
  plan?: {
    applicationId: string;
    environment: string;
    image: string;
    planHash: string;
    approvalRequired: boolean;
    preflightOk: boolean;
    checks: unknown[];
  };
  deployment?: unknown;
  requiredApproval?: { approvalId: string; expiresAt: string } | null;
  /** true when the same idempotency key replayed a stored result */
  replayed?: boolean;
}

// ---------------------------------------------------------------- server info (Connections tab)

/** Protocol versions the pPanel MCP server negotiates (newest first). */
export const MCP_PROTOCOL_VERSIONS = ['2025-11-25', '2025-06-18', '2025-03-26'] as const;
export const MCP_LIMITS = {
  requestsPerMinute: 60,
  mutationsPerMinute: 10,
  bodyLimitKiB: 256,
} as const;

/** GET /mcp/server-info: what a client needs to connect. Never contains a credential. */
export interface McpServerInfo {
  endpointUrl: string;
  resource: string;
  issuer: string;
  protocolVersions: string[];
  transport: 'streamable-http';
  authMethods: Array<'oauth_client_credentials' | 'oauth_authorization_code_pkce'>;
  /** from recent successful MCP calls seen by the Center (the Center doesn't probe the MCP server) */
  status: 'reachable' | 'unknown';
  lastVerifiedAt: string | null;
  limits: { requestsPerMinute: number; mutationsPerMinute: number; bodyLimitKiB: number };
}
