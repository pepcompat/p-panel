import { MCP_ERROR_CODES } from './mcp';
import { PLUGIN_ERROR_CODES } from './plugins';

/** Stable error codes used in `{ error: { code } }`. Clients must branch on these, never on message text. */
export const ERROR_CODES = {
  BAD_REQUEST: 'BAD_REQUEST',
  VALIDATION_FAILED: 'VALIDATION_FAILED',
  UNAUTHENTICATED: 'UNAUTHENTICATED',
  INVALID_CREDENTIALS: 'INVALID_CREDENTIALS',
  MFA_INVALID: 'MFA_INVALID',
  MFA_REQUIRED: 'MFA_REQUIRED',
  MFA_ALREADY_ENABLED: 'MFA_ALREADY_ENABLED',
  MFA_NOT_PENDING: 'MFA_NOT_PENDING',
  /** PPANEL_REQUIRE_MFA: the session may only enrol TOTP (GET /auth/me, totp setup/confirm, logout) */
  MFA_ENROLLMENT_REQUIRED: 'MFA_ENROLLMENT_REQUIRED',
  STEP_UP_REQUIRED: 'STEP_UP_REQUIRED',
  REFRESH_INVALID: 'REFRESH_INVALID',
  REFRESH_REUSED: 'REFRESH_REUSED',
  CSRF_REQUIRED: 'CSRF_REQUIRED',
  FORBIDDEN: 'FORBIDDEN',
  NOT_FOUND: 'NOT_FOUND',
  CONFLICT: 'CONFLICT',
  VERSION_CONFLICT: 'VERSION_CONFLICT',
  ALREADY_BOOTSTRAPPED: 'ALREADY_BOOTSTRAPPED',
  SETUP_TOKEN_INVALID: 'SETUP_TOKEN_INVALID',
  LAST_OWNER: 'LAST_OWNER',
  PAYLOAD_TOO_LARGE: 'PAYLOAD_TOO_LARGE',
  RATE_LIMITED: 'RATE_LIMITED',
  INTERNAL_ERROR: 'INTERNAL_ERROR',
  /** a dependency (database) is temporarily unreachable (503 + Retry-After); retry later */
  SERVICE_UNAVAILABLE: 'SERVICE_UNAVAILABLE',
  // agent / enrollment
  ENROLLMENT_TOKEN_INVALID: 'ENROLLMENT_TOKEN_INVALID',
  CSR_INVALID: 'CSR_INVALID',
  AGENT_CERT_REVOKED: 'AGENT_CERT_REVOKED',
  AGENT_PROTOCOL_UNSUPPORTED: 'AGENT_PROTOCOL_UNSUPPORTED',
  SERVER_REVOKED: 'SERVER_REVOKED',
  /** P8: agent older than the Center's minAgentVersion → mutating jobs refused (409); read-only jobs still run */
  AGENT_OUTDATED: 'AGENT_OUTDATED',
  // jobs
  JOB_TYPE_UNKNOWN: 'JOB_TYPE_UNKNOWN',
  RESOURCE_NOT_OWNED: 'RESOURCE_NOT_OWNED',
  JOB_NOT_CANCELLABLE: 'JOB_NOT_CANCELLABLE',
  TASK_EXPIRED: 'TASK_EXPIRED',
  TASK_NOT_LEASED: 'TASK_NOT_LEASED',
  /** nginx.validate/apply/revert can only be created through the revision workflow (§6.3). */
  JOB_TYPE_RESTRICTED: 'JOB_TYPE_RESTRICTED',
  // P3 discovery / ownership / nginx revisions
  IMPORT_MODE_NOT_ALLOWED: 'IMPORT_MODE_NOT_ALLOWED',
  OWNERSHIP_STEP_INVALID: 'OWNERSHIP_STEP_INVALID',
  MANUAL_REVIEW_REQUIRED: 'MANUAL_REVIEW_REQUIRED',
  UNSUPPORTED_CONFIG: 'UNSUPPORTED_CONFIG',
  OWNERSHIP_REQUIRED: 'OWNERSHIP_REQUIRED',
  REVISION_IN_PROGRESS: 'REVISION_IN_PROGRESS',
  REVISION_STATE_INVALID: 'REVISION_STATE_INVALID',
  DRIFT_REVIEW_REQUIRED: 'DRIFT_REVIEW_REQUIRED',
  PATH_NOT_ALLOWED: 'PATH_NOT_ALLOWED',
  PLAN_HASH_MISMATCH: 'PLAN_HASH_MISMATCH',
  APPROVAL_REQUIRED: 'APPROVAL_REQUIRED',
  APPROVAL_NOT_REQUIRED: 'APPROVAL_NOT_REQUIRED',
  APPROVAL_EXPIRED: 'APPROVAL_EXPIRED',
  APPROVER_IS_CREATOR: 'APPROVER_IS_CREATOR',
  /** a concurrent approval of the same plan already won (409); approvals are single-use per plan */
  APPROVAL_ALREADY_EXISTS: 'APPROVAL_ALREADY_EXISTS',
  SCAN_NOT_COMPLETED: 'SCAN_NOT_COMPLETED',
  NGINX_READ_FAILED: 'NGINX_READ_FAILED',
  // P4a containers / deployments / secrets / routing / webhooks
  NOT_CONTAINER_APP: 'NOT_CONTAINER_APP',
  IMAGE_NOT_PINNED: 'IMAGE_NOT_PINNED',
  DEPLOYMENT_IN_PROGRESS: 'DEPLOYMENT_IN_PROGRESS',
  DEPLOYMENT_STATE_INVALID: 'DEPLOYMENT_STATE_INVALID',
  NO_CURRENT_DEPLOYMENT: 'NO_CURRENT_DEPLOYMENT',
  ROLLBACK_UNAVAILABLE: 'ROLLBACK_UNAVAILABLE',
  SECRETS_ALREADY_FETCHED: 'SECRETS_ALREADY_FETCHED',
  SECRET_KEY_RESERVED: 'SECRET_KEY_RESERVED',
  /** preflight codes (also returned per check in `deployment.preflight[]`) */
  PREFLIGHT_FAILED: 'PREFLIGHT_FAILED',
  AGENT_OFFLINE: 'AGENT_OFFLINE',
  MANAGED_ROUTING_DISABLED: 'MANAGED_ROUTING_DISABLED',
  SECRETS_MISSING: 'SECRETS_MISSING',
  DOMAIN_CONFLICT: 'DOMAIN_CONFLICT',
  NO_PORT_AVAILABLE: 'NO_PORT_AVAILABLE',
  DISK_LOW: 'DISK_LOW',
  DISK_UNKNOWN: 'DISK_UNKNOWN',
  MANAGED_ROUTING_IN_PROGRESS: 'MANAGED_ROUTING_IN_PROGRESS',
  MANAGED_ROUTING_ALREADY_ENABLED: 'MANAGED_ROUTING_ALREADY_ENABLED',
  APP_NAME_TAKEN: 'APP_NAME_TAKEN',
  ENVIRONMENT_MISMATCH: 'ENVIRONMENT_MISMATCH',
  WEBHOOK_SIGNATURE_INVALID: 'WEBHOOK_SIGNATURE_INVALID',
  INTEGRATION_DISABLED: 'INTEGRATION_DISABLED',
  REGISTRY_NOT_ALLOWED: 'REGISTRY_NOT_ALLOWED',
  IMAGE_RESOLVE_FAILED: 'IMAGE_RESOLVE_FAILED',
  COMPOSE_TOO_LARGE: 'COMPOSE_TOO_LARGE',
  // P4b builds / compose
  NO_BUILD_NODE: 'NO_BUILD_NODE',
  BUILD_CONFIG_MISSING: 'BUILD_CONFIG_MISSING',
  GIT_HOST_NOT_ALLOWED: 'GIT_HOST_NOT_ALLOWED',
  BUILD_STATE_INVALID: 'BUILD_STATE_INVALID',
  BUILD_NOT_SUPPORTED: 'BUILD_NOT_SUPPORTED',
  NOT_COMPOSE_APP: 'NOT_COMPOSE_APP',
  COMPOSE_INVALID: 'COMPOSE_INVALID',
  COMPOSE_VERSION_NOT_FOUND: 'COMPOSE_VERSION_NOT_FOUND',
  OPERATION_NOT_SUPPORTED: 'OPERATION_NOT_SUPPORTED',
  /** agent result codes surfaced on builds / compose deployments (see BUILD_ERROR_CODES) */
  BUILD_FAILED: 'BUILD_FAILED',
  COMPOSE_SERVICE_UNHEALTHY: 'COMPOSE_SERVICE_UNHEALTHY',
  // P5 monitoring / logs / alerts
  /** Prometheus unreachable or answered with an error (503) */
  METRICS_BACKEND_UNAVAILABLE: 'METRICS_BACKEND_UNAVAILABLE',
  /** Loki unreachable (503); on log ingest the agent keeps the batch and retries */
  LOGS_BACKEND_UNAVAILABLE: 'LOGS_BACKEND_UNAVAILABLE',
  /** live-tail token unknown, used, expired or bound to other params/user (401) */
  TAIL_TOKEN_INVALID: 'TAIL_TOKEN_INVALID',
  /** more than LOG_TAIL_MAX_PER_USER concurrent tails (429) */
  TAIL_LIMIT_REACHED: 'TAIL_LIMIT_REACHED',
  /** webhook URL rejected by the scheme/SSRF policy (422) */
  WEBHOOK_URL_NOT_ALLOWED: 'WEBHOOK_URL_NOT_ALLOWED',
  /** an alert rule references a channel id that does not exist (422) */
  CHANNEL_NOT_FOUND: 'CHANNEL_NOT_FOUND',
  /** incident already acknowledged / resolved (409) */
  INCIDENT_STATE_INVALID: 'INCIDENT_STATE_INVALID',
  /** email channel used but PPANEL_SMTP_URL is not configured */
  SMTP_NOT_CONFIGURED: 'SMTP_NOT_CONFIGURED',
  // P6 backups / restores (see BACKUP_CENTER_ERROR_CODES in backup.ts)
  REPO_NOT_INITIALIZED: 'REPO_NOT_INITIALIZED',
  REPO_ACCESS_MISSING: 'REPO_ACCESS_MISSING',
  BACKUP_IN_PROGRESS: 'BACKUP_IN_PROGRESS',
  BACKUP_TARGET_INVALID: 'BACKUP_TARGET_INVALID',
  SCHEDULE_INVALID: 'SCHEDULE_INVALID',
  RUN_NOT_UPLOADED: 'RUN_NOT_UPLOADED',
  SNAPSHOT_NOT_IN_RUN: 'SNAPSHOT_NOT_IN_RUN',
  RESTORE_TARGET_MISMATCH: 'RESTORE_TARGET_MISMATCH',
  RESTORE_STATE_INVALID: 'RESTORE_STATE_INVALID',
  IMPACT_CONFIRMATION_REQUIRED: 'IMPACT_CONFIRMATION_REQUIRED',
  VERIFY_IN_PROGRESS: 'VERIFY_IN_PROGRESS',
  // P9 networking / gateway
  /** request arrived on a gateway listener whose path the server's connection policy forbids (403) */
  CONNECTION_PATH_NOT_ALLOWED: 'CONNECTION_PATH_NOT_ALLOWED',
  /** private_only needs a healthy private probe reported within the last 5 min (422) */
  PRIVATE_PATH_UNVERIFIED: 'PRIVATE_PATH_UNVERIFIED',
  /** server group still has servers (409) */
  GROUP_NOT_EMPTY: 'GROUP_NOT_EMPTY',
  /** target server has no known private IPv4 (422) */
  NO_PRIVATE_ADDRESS: 'NO_PRIVATE_ADDRESS',
  /** diagnostics target address / port outside the allowed set (422) */
  DIAGNOSE_TARGET_NOT_ALLOWED: 'DIAGNOSE_TARGET_NOT_ALLOWED',
  /** provider api_base not in the allowlist / blocked by the SSRF policy (422) */
  PROVIDER_API_NOT_ALLOWED: 'PROVIDER_API_NOT_ALLOWED',
  /** provider rejected the token (401/403 from the provider API) (422) */
  PROVIDER_AUTH_FAILED: 'PROVIDER_AUTH_FAILED',
  /** provider API unreachable / timed out / malformed answer (502) */
  PROVIDER_UNAVAILABLE: 'PROVIDER_UNAVAILABLE',
  /** a sync of this integration is already running (409) */
  PROVIDER_SYNC_IN_PROGRESS: 'PROVIDER_SYNC_IN_PROGRESS',
  /** inventory row matched no / several servers (422) */
  INVENTORY_SERVER_UNRESOLVED: 'INVENTORY_SERVER_UNRESOLVED',
  /** the server already is a gateway / gateway name taken (409) */
  GATEWAY_EXISTS: 'GATEWAY_EXISTS',
  /** gateway still has routes (409) */
  GATEWAY_NOT_EMPTY: 'GATEWAY_NOT_EMPTY',
  /** route domain already routed by this or another gateway (409) */
  ROUTE_DOMAIN_TAKEN: 'ROUTE_DOMAIN_TAKEN',
  /** backend address is not one of the backend server's known addresses (422) */
  BACKEND_ADDRESS_UNKNOWN: 'BACKEND_ADDRESS_UNKNOWN',
  /** more routes than one plan can render (422) */
  GATEWAY_TOO_MANY_ROUTES: 'GATEWAY_TOO_MANY_ROUTES',
  /** gateway plan is in a state that does not allow this action (409) */
  GATEWAY_PLAN_STATE_INVALID: 'GATEWAY_PLAN_STATE_INVALID',
  /** production approval needs a completed shadow test (409) */
  SHADOW_TEST_REQUIRED: 'SHADOW_TEST_REQUIRED',
  /** probe target outside the plan's domains / known addresses (422) */
  PROBE_TARGET_NOT_ALLOWED: 'PROBE_TARGET_NOT_ALLOWED',
  // P10 SSH gateway
  /** imported private key is encrypted and no passphrase was given / passphrase wrong (422) */
  SSH_KEY_ENCRYPTED: 'SSH_KEY_ENCRYPTED',
  /** unsupported key type, RSA < 3072 bits or not a private key (422) */
  SSH_KEY_UNSUPPORTED: 'SSH_KEY_UNSUPPORTED',
  /** endpoint host is not a known address of that scope for the server (422) */
  SSH_ENDPOINT_UNVERIFIED: 'SSH_ENDPOINT_UNVERIFIED',
  /** `root` is never an allowed ssh user (422) */
  SSH_ROOT_FORBIDDEN: 'SSH_ROOT_FORBIDDEN',
  /** no installed deployment of an active credential for (server, sshUser) (422) */
  SSH_NO_CREDENTIAL: 'SSH_NO_CREDENTIAL',
  /** no trusted host key for the endpoint (422 / WS 4409) */
  SSH_HOST_KEY_UNTRUSTED: 'SSH_HOST_KEY_UNTRUSTED',
  /** presented host key differs from the trusted one (WS 4409); no authentication attempted */
  SSH_HOST_KEY_MISMATCH: 'SSH_HOST_KEY_MISMATCH',
  /** grant not active / not owned by the caller / expired (403) */
  SSH_GRANT_INVALID: 'SSH_GRANT_INVALID',
  /** per-user / per-server / global session limit reached (429) */
  SSH_SESSION_LIMIT: 'SSH_SESSION_LIMIT',
  /** TCP / SSH handshake to the endpoint failed (502) */
  SSH_CONNECT_FAILED: 'SSH_CONNECT_FAILED',
  /** sshd refused the credential (502) */
  SSH_AUTH_FAILED: 'SSH_AUTH_FAILED',
  /** the requester of a grant cannot approve it (403) */
  SELF_APPROVAL_FORBIDDEN: 'SELF_APPROVAL_FORBIDDEN',
  /** credential / grant / host key is in a state that does not allow this action (409) */
  SSH_STATE_INVALID: 'SSH_STATE_INVALID',
  // P11 firewall
  /** a plan would cut a protected management path (422, details per target) */
  MANAGEMENT_LOCKOUT: 'MANAGEMENT_LOCKOUT',
  /** a rule / default needs a capability the target backend lacks (422) */
  CAPABILITY_UNSUPPORTED: 'CAPABILITY_UNSUPPORTED',
  /** pPanel's own objects drifted and the drift is not reviewed (422) */
  DRIFT_UNREVIEWED: 'DRIFT_UNREVIEWED',
  /** no usable firewall backend on a target (422) */
  BACKEND_UNAVAILABLE: 'BACKEND_UNAVAILABLE',
  /** a server / group / center address resolves to nothing (422) */
  ADDRESS_UNRESOLVED: 'ADDRESS_UNRESOLVED',
  /** high findings not listed in acknowledgedRisks (422) */
  RISK_NOT_ACKNOWLEDGED: 'RISK_NOT_ACKNOWLEDGED',
  /** the plan's inputs changed since it was computed (409); create a new rollout */
  PLAN_STALE: 'PLAN_STALE',
  /** target outcome not reported within 5 min after the watchdog deadline */
  OUTCOME_UNKNOWN: 'OUTCOME_UNKNOWN',
  /** DigitalOcean firewall writes are not enabled on the integration (409) */
  CLOUD_WRITE_DISABLED: 'CLOUD_WRITE_DISABLED',
  /** rollout / target state does not allow this action (409) */
  FIREWALL_STATE_INVALID: 'FIREWALL_STATE_INVALID',
  /** target's backend kind/status differs from the plan; nothing was sent to the host */
  BACKEND_CHANGED: 'BACKEND_CHANGED',
  // P12 plugins / runtimes / databases (docs/P12_PLUGINS_CONTRACT.md §5)
  ...PLUGIN_ERROR_CODES,
  // P13 MCP / approvals (docs/P13_MCP_CONTRACT.md §7)
  ...MCP_ERROR_CODES,
} as const;
export type ErrorCode = (typeof ERROR_CODES)[keyof typeof ERROR_CODES];
