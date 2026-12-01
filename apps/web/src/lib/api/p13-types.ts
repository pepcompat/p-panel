/**
 * P13 shapes (docs/P13_MCP_CONTRACT.md §1–§6). Scopes, tools, clients, policies, invocations,
 * approvals, the AI timeline and OAuth consent come from @ppanel/shared-contracts (`mcp.ts`) so the
 * web renders exactly what the API returns. Fields marked "web-requested" are optional display
 * extras the UI tolerates being absent (the Center decides; the UI only explains).
 */
import type {
  AiAutomationPolicyView,
  AiTimelineResponse,
  ApprovalRequestView as SharedApprovalRequestView,
  McpClientView as SharedMcpClientView,
  McpRiskClass,
  McpToolCatalogEntry,
  McpToolInvocationView,
} from '@ppanel/shared-contracts';

export type {
  AiAutomationPolicyView,
  AiPolicyMode as PolicyMode,
  AiTimelineEntry,
  AiTimelinePhase,
  ApprovalStatus,
  McpClientGrantType as McpGrantType,
  McpClientKind,
  McpClientStatus,
  McpEnvironment as AiEnvironment,
  McpInvocationOutcome as InvocationOutcome,
  McpRiskClass as ToolRisk,
  McpScope,
  McpToolName,
  OAuthConsentRequestView as ConsentDetails,
  OAuthDecisionInput as ConsentDecisionInput,
} from '@ppanel/shared-contracts';
export {
  AI_POLICY_MODES as POLICY_MODES,
  APPROVAL_STATUSES,
  MCP_CLIENT_GRANT_TYPES as MCP_GRANT_TYPES,
  MCP_CLIENT_KINDS,
  MCP_CLIENT_STATUSES,
  MCP_ENVIRONMENTS as AI_ENVIRONMENTS,
  MCP_LATER_TOOLS,
  MCP_RISK_CLASSES as TOOL_RISKS,
  MCP_SCOPES,
  MCP_STEP_UP_SCOPES,
  MCP_TOOLS,
} from '@ppanel/shared-contracts';

/** GET /mcp/clients item (never a secret or its hash). */
export type McpClientView = SharedMcpClientView & {
  /** web-requested */
  serverGroupNames?: string[];
  disabledAt?: string | null;
  secretRotatedAt?: string | null;
};

/** POST /mcp/clients body (the owner defaults to the caller). */
export interface McpClientInput {
  name: string;
  kind: McpClientView['kind'];
  grantTypes: McpClientView['grantTypes'];
  redirectUris: string[];
  scopes: McpClientView['scopes'];
  environments: McpClientView['environments'];
  serverGroupIds: string[];
}

/** POST /mcp/clients and /mcp/clients/:id/rotate-secret: the secret is shown once. */
export interface McpClientWithSecret {
  client: McpClientView;
  clientSecret: string | null;
}

/** POST /mcp/clients/:id/disable|enable|revoke */
export interface McpClientStatusResult {
  client: McpClientView;
  /** queued (not started) deployments cancelled by disable/revoke; running ones finish */
  cancelledDeployments?: string[];
  /** web-requested */
  invalidatedApprovals?: number;
}

export type AiPolicyView = AiAutomationPolicyView & {
  /** web-requested */
  applicationName?: string | null;
  createdByLabel?: string | null;
};

export interface AiPolicyInput {
  clientId: string;
  environment: AiPolicyView['environment'];
  applicationId: string | null;
  tools: AiPolicyView['tools'];
  mode: AiPolicyView['mode'];
}

/** GET /mcp/tools item (`allowed` when queried with ?clientId=). */
export type McpToolView = McpToolCatalogEntry;

export interface DeniedEvidence {
  reason?: string | null;
  requiredScope?: string | null;
  grantedScopes?: string[] | null;
  environment?: string | null;
  policyMode?: 'active' | 'dry_run' | 'disabled' | 'none' | null;
}

/** GET /mcp/invocations item (input already redacted by the Center). */
export type McpInvocationView = McpToolInvocationView & {
  /** web-requested */
  errorCategory?: string | null;
  outputSummary?: string | null;
  deniedEvidence?: DeniedEvidence | null;
};

export interface ApprovalPlanChange {
  field: string;
  from: string | null;
  to: string | null;
}

/** GET /approvals item. */
export type ApprovalRequestView = SharedApprovalRequestView & {
  /** web-requested: for mcp_client requests, the client's owner (who may not approve it) */
  clientOwnerUserId?: string | null;
  clientOwnerLabel?: string | null;
  decidedByLabel?: string | null;
  rejectReason?: string | null;
  consumedByJobId?: string | null;
  target: SharedApprovalRequestView['target'] & { route?: string | null };
  /** web-requested: plan summary lines + config diff */
  plan?: { summary: string[]; changes: ApprovalPlanChange[] } | null;
};

/** GET /deployments/:id/ai-timeline */
export type AiTimelineView = AiTimelineResponse & {
  /** web-requested display joins */
  applicationName?: string | null;
  serverName?: string | null;
  environment?: AiPolicyView['environment'] | null;
  clientStatus?: McpClientView['status'] | null;
  logs?: string[];
};

/** Later tools (contract §3 "later") are listed for transparency with the policy doc's risk. */
export const LATER_TOOL_RISK: Record<string, McpRiskClass> = {
  w3_server_restart_service: 'HIGH',
  w3_firewall_apply: 'DESTRUCTIVE',
  w3_firewall_rollback: 'HIGH',
  w3_backup_create: 'HIGH',
  w3_restore_execute: 'DESTRUCTIVE',
  w3_plugin_install: 'HIGH',
  w3_plugin_update: 'HIGH',
  w3_plugin_uninstall: 'DESTRUCTIVE',
  w3_runtime_install: 'HIGH',
};

/**
 * GET /mcp/server-info (web-requested; not in the contract yet): what a client needs to connect.
 * Never contains a credential. The Connections tab says so honestly when the route is missing.
 */
export interface McpServerInfo {
  endpointUrl: string;
  resource: string;
  issuer: string;
  protocolVersions: string[];
  transport: string;
  authMethods: string[];
  status: 'reachable' | 'unreachable' | 'unknown';
  lastVerifiedAt: string | null;
  limits: { requestsPerMinute: number; mutationsPerMinute: number; bodyLimitKiB: number };
}

/**
 * Main input fields per tool for the catalog (names from the apps/mcp Zod schemas; `?` = optional).
 * Display metadata only — the MCP server validates the real (strict) schemas.
 */
export const TOOL_INPUTS: Record<string, string> = {
  w3_servers_list: 'environment? status? q? limit? cursor?',
  w3_server_get: 'serverId',
  w3_server_health: 'serverId',
  w3_server_network: 'serverId',
  w3_network_diagnostics: 'serverId testId?',
  w3_deployment_plan: 'applicationId image?',
  w3_deployment_validate: 'applicationId image?',
  w3_deployment_status: 'deploymentId',
  w3_deployment_logs: 'deploymentId',
  w3_deployment_history: 'applicationId limit? cursor?',
  w3_monitoring_summary: 'serverId?',
  w3_monitoring_alerts: 'status? severity?',
  w3_logs_query: 'serverId? appId? source? level? q? from? to? tail?',
  w3_incident_diagnose: 'incidentId',
  w3_firewall_rules_list: 'serverId',
  w3_firewall_policy_list: 'limit? cursor?',
  w3_firewall_plan: 'policyId serverIds',
  w3_firewall_validate: 'planId',
  w3_backup_list: 'policyId? status?',
  w3_backup_status: 'backupId',
  w3_restore_plan: 'snapshotId',
  w3_plugins_list: 'limit? cursor?',
  w3_plugin_details: 'pluginId',
  w3_plugin_install_plan: 'pluginId serverId version?',
  w3_plugin_status: 'serverId operationId?',
  w3_runtime_list: 'serverId',
  w3_database_status: 'serverId',
  w3_ssh_connection_status: 'serverId',
  w3_ssh_test_connection: 'serverId',
  w3_ssh_credentials_list_metadata: 'limit? cursor?',
  w3_approval_status: 'approvalId',
  w3_operations_job_status: 'jobId',
  w3_deployment_create: 'applicationId image? buildId? sourceRef? reason idempotencyKey',
  w3_deployment_rollback: 'applicationId reason idempotencyKey',
  w3_approval_request: 'subjectType subjectId reason?',
};

export const toolInputs = (name: string) =>
  (TOOL_INPUTS[name] ?? '')
    .split(' ')
    .filter(Boolean)
    .map((f) => ({ name: f.replace('?', ''), required: !f.endsWith('?') }));
