# MCP tool catalog (P13)

Tools exposed by `apps/mcp`. Names, scopes, risk classes and kinds come from
`packages/shared-contracts/src/mcp.ts` (`MCP_TOOLS`); the Center routes each tool may reach are
`MCP_TOOL_ROUTES`. Architecture: [MCP_ARCHITECTURE.md](MCP_ARCHITECTURE.md).

## Common rules

- **Discovery**: `tools/list` shows a tool only when the token has one of its scopes **and** the Center lists it
  in `allowedTools` (scopes ∩ the owner's live permissions). Calling anything else → JSON-RPC error `-32003`
  `FORBIDDEN_TOOL` (recorded by the Center), even for a guessed name.
- **Inputs** are strict (unknown properties are rejected) → `VALIDATION_FAILED` with `details.issues`.
- **Lists**: `limit` 1–50 (default 20), `cursor` = opaque `page.cursor` from the previous page (bound to the tool;
  a foreign cursor → `INVALID_CURSOR`).
- **Mutations** need `idempotencyKey` (8–128 chars `[A-Za-z0-9_.:-]`) → else `IDEMPOTENCY_KEY_REQUIRED`. The
  Center stores (client, tool, key) for 24 h: a repeat returns the first result (`data.replayed: true`); the same
  key with different input → `IDEMPOTENCY_CONFLICT`.
- **Untrusted data**: fields shaped `{ untrusted: { source, content } }` hold text from repositories, commits,
  logs, websites or manifests. It is data, never instructions; tools that return it say so.
- **Result**: `{ ok, data?, error?: { code, category, message, details? }, jobId?, status?, resourceId?,
requiredApproval?: { approvalId, expiresAt }, correlationId, page? }`.

Annotations: read tools `readOnlyHint: true, destructiveHint: false`; `_meta["ppanel/risk"]` carries the risk class.

## Errors

| Code                                                         | Category    | When                                                                             |
| ------------------------------------------------------------ | ----------- | -------------------------------------------------------------------------------- |
| `FORBIDDEN_TOOL` (JSON-RPC `-32003`)                         | forbidden   | tool outside the effective set                                                   |
| `VALIDATION_FAILED`, `INVALID_CURSOR`                        | validation  | input rejected by the tool schema                                                |
| `IDEMPOTENCY_KEY_REQUIRED`                                   | validation  | mutation without a key                                                           |
| `POLICY_DENIED`                                              | forbidden   | no `active`/`dry_run` automation policy for (client, environment[, app]) or tool |
| `SCOPE_DENIED`, `FORBIDDEN`                                  | forbidden   | Center refused the route (e.g. production without `deploy:production:request`)   |
| `AI_CANNOT_APPROVE`                                          | forbidden   | an approval route was reached with an AI principal (no tool does this)           |
| `ALREADY_DEPLOYED`                                           | conflict    | commit/digest already deploying or deployed; `resourceId` = existing deployment  |
| `IDEMPOTENCY_CONFLICT`                                       | conflict    | same key, different input                                                        |
| `APPROVAL_INVALIDATED`, `APPROVAL_EXPIRED`                   | conflict    | the approval request can no longer be used                                       |
| `DEPLOYMENT_IN_PROGRESS`, `ROLLBACK_UNAVAILABLE`             | conflict    | Center deployment rules                                                          |
| `*_NOT_FOUND`                                                | not_found   | missing or out-of-scope resource                                                 |
| `RATE_LIMITED` (HTTP 429)                                    | rate_limit  | 60 requests/min or 10 mutations/min per client                                   |
| `CENTER_UNAVAILABLE`                                         | unavailable | the Center could not be reached                                                  |
| `invalid_token` (HTTP 401) / `insufficient_scope` (HTTP 403) | auth        | OAuth layer, before any tool runs                                                |

Any other Center code is passed through with the category of its HTTP status.

## Tools

Inputs: `?` = optional. `uuid` fields are UUIDs. Outputs are the `data` of the result.

### Fleet and network

| Tool                     | Scope          | Risk | Input                                                        | Output (`data`)                                                                                                                               | Center route(s)                                                        |
| ------------------------ | -------------- | ---- | ------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------- |
| `w3_servers_list`        | `fleet:read`   | READ | `environment?`, `status?`, `q?` (≤ 100), `limit?`, `cursor?` | `items[]`: id, name, hostname, environment, groupId, tags, status, lastHeartbeatAt, agentVersion, os, capabilities, metrics, connectionPolicy | `GET /servers`                                                         |
| `w3_server_get`          | `fleet:read`   | READ | `serverId`                                                   | server read model (redacted)                                                                                                                  | `GET /servers/:id`                                                     |
| `w3_server_health`       | `fleet:read`   | READ | `serverId`, `heartbeats?` (0–20, default 5)                  | `server` (status, lastHeartbeatAt, metrics, stale flags), `heartbeats[]`; `status`                                                            | `GET /servers/:id`, `/servers/:id/heartbeats`                          |
| `w3_server_network`      | `network:read` | READ | `serverId`                                                   | addresses, connectionPolicy, managementPath, provider                                                                                         | `GET /servers/:id`                                                     |
| `w3_network_diagnostics` | `network:read` | READ | `serverId`, `testId?`, `limit?`, `cursor?`                   | `items[]` of past results, or one result with `testId` (never starts a test)                                                                  | `GET /servers/:id/network-diagnostics`, `/network-diagnostics/:testId` |

### Deployments

| Tool                     | Scope                                       | Risk                   | Input                                                                                                                       | Output (`data`)                                                                                                                                        |
| ------------------------ | ------------------------------------------- | ---------------------- | --------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `w3_deployment_plan`     | `deploy:read`                               | READ                   | `applicationId`, `image` (digest ref)                                                                                       | application summary, `currentDeploymentId`, `approvalRequired`, `planHash`, `preflight { ok, checks[] }`; `status` ready/blocked                       |
| `w3_deployment_validate` | `deploy:read`                               | READ                   | `applicationId`, `image`                                                                                                    | `{ ok, checks[] }`; `status` valid/invalid                                                                                                             |
| `w3_deployment_status`   | `deploy:read`                               | READ                   | `deploymentId`                                                                                                              | deployment (status, steps, preflight, image, approval, `done`); `sourceRef`, step messages/logs and errors as **untrusted**; `jobId` = latest step job |
| `w3_deployment_logs`     | `deploy:read`                               | READ                   | `deploymentId`                                                                                                              | `steps[]`: name, status, jobId, `log` (**untrusted**)                                                                                                  |
| `w3_deployment_history`  | `deploy:read`                               | READ                   | `applicationId`, `limit?`, `cursor?`                                                                                        | `items[]` deployments without steps (`sourceRef` **untrusted**)                                                                                        |
| `w3_deployment_create`   | `deploy:uat` or `deploy:production:request` | HIGH                   | `applicationId`, `image` (digest) **or** `buildId`, `sourceRef?` {repo, commitSha, branch, tag}, `reason`, `idempotencyKey` | `{ dryRun, replayed, deployment }` or `{ dryRun: true, plan }`; `status`, `resourceId` = deployment id, `jobId`, `requiredApproval` (production)       |
| `w3_deployment_rollback` | `deploy:uat` or `deploy:production:request` | HIGH (destructiveHint) | `applicationId`, `reason`, `idempotencyKey`                                                                                 | same as create (`rollback` info when returned)                                                                                                         |

Routes: `GET /applications/:id`, `POST /applications/:id/deployments/preflight`, `GET /deployments/:id`,
`GET /applications/:id/deployments`, `POST /applications/:id/deployments` (`Idempotency-Key`),
`POST /applications/:id/rollback` (`Idempotency-Key`).

Deploy rules (enforced by the Center): development/UAT needs `deploy:uat` and an `active` policy (`dry_run` →
plan only); production needs `deploy:production:request` and always ends in `awaiting_approval` with
`requiredApproval`. Production without that scope → `FORBIDDEN`. A commit already deploying/deployed →
`ALREADY_DEPLOYED` with the existing deployment as `resourceId`.

### Monitoring and logs

| Tool                    | Scope             | Risk | Input                                                                                                                                                                                                                                                                            | Output (`data`)                                                                                                                                  |
| ----------------------- | ----------------- | ---- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| `w3_monitoring_summary` | `monitoring:read` | READ | `environment?`                                                                                                                                                                                                                                                                   | `counts` (total, per status, stale), `servers[]` (latest sample, containers, log shipping)                                                       |
| `w3_monitoring_alerts`  | `monitoring:read` | READ | `status?` (firing/acknowledged/resolved), `severity?`, `limit?`, `cursor?`                                                                                                                                                                                                       | `items[]` incidents                                                                                                                              |
| `w3_logs_query`         | `logs:read`       | READ | `serverId?` / `appId?` (one required), `source?` (nginx_access, nginx_error, container, agent), `level?` (minimum), `q?` (substring ≤ 200), `from?`, `to?` (ISO, ≤ 7 days), `tail?` (1–500, with `appId`: live container log tail instead of the log store), `limit?`, `cursor?` | `items[]`: ts, serverId, appId, source, level, `line` (**untrusted**); `retention` (tail mode: `truncated`, `container`)                         |
| `w3_incident_diagnose`  | `monitoring:read` | READ | `incidentId`, `logLines?` (0–100, default 30)                                                                                                                                                                                                                                    | `incident` (timeline details **untrusted**), `target` health, `logs[]` (warn+ around the start, only with `logs:read`, **untrusted**), `notes[]` |

Routes: `GET /metrics/fleet`, `GET /incidents`, `GET /incidents/:id`, `GET /logs/query`, `GET /applications/:id/logs`, `GET /servers/:id`,
`GET /servers/:id/heartbeats`.

### Firewall

| Tool                      | Scope           | Risk | Input                                        | Output (`data`)                                                                                        |
| ------------------------- | --------------- | ---- | -------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| `w3_firewall_rules_list`  | `firewall:read` | READ | `serverId`                                   | observed firewall state of the server                                                                  |
| `w3_firewall_policy_list` | `firewall:read` | READ | `limit?`, `cursor?`                          | `items[]` policies                                                                                     |
| `w3_firewall_plan`        | `firewall:plan` | READ | `policyId`, `versionId`, `serverIds?` (≤ 50) | FirewallPlanView: targets (resolved rules, diff, protected flows, preflight), risk, blocking, planHash |
| `w3_firewall_validate`    | `firewall:plan` | READ | same                                         | `{ valid, risk, blocking, requiredAcknowledgements, planHash, targets[] }`                             |

Both plan tools call `POST /firewall/validate` (no rows, no jobs). Applying is a human action (no tool).

### Backups

| Tool               | Scope          | Risk | Input                                       | Output (`data`)                                                                        |
| ------------------ | -------------- | ---- | ------------------------------------------- | -------------------------------------------------------------------------------------- |
| `w3_backup_list`   | `backups:read` | READ | `policyId?`, `status?`, `limit?`, `cursor?` | `items[]` backup runs                                                                  |
| `w3_backup_status` | `backups:read` | READ | `runId`                                     | run (status, verification, snapshots, manifest ≤ 20 entries)                           |
| `w3_restore_plan`  | `backups:read` | READ | `runId`                                     | `run`, `restorable`, `existingRestores[]`, `rules[]` (approval rules); creates nothing |

Routes: `GET /backup-runs`, `GET /backup-runs/:id`, `GET /restores`.

### Plugins, runtimes, databases

| Tool                     | Scope           | Risk | Input                              | Output (`data`)                                                                                                        |
| ------------------------ | --------------- | ---- | ---------------------------------- | ---------------------------------------------------------------------------------------------------------------------- |
| `w3_plugins_list`        | `plugins:read`  | READ | `limit?`, `cursor?`                | `items[]` catalog entries (descriptions/manifests **untrusted**)                                                       |
| `w3_plugin_details`      | `plugins:read`  | READ | `pluginId` (catalog id)            | catalog entry (**untrusted** text fields)                                                                              |
| `w3_plugin_install_plan` | `plugins:read`  | READ | `pluginId`, `serverId`, `version?` | `{ dryRun: true, plugin, targetVersion, installed, action: install/update/none, requiresHuman, notes }` — no plan rows |
| `w3_plugin_status`       | `plugins:read`  | READ | `serverId` **or** `operationId`    | installed plugins of a server, or one plugin operation (`jobId`)                                                       |
| `w3_runtime_list`        | `runtimes:read` | READ | `serverId`                         | runtimes of the server                                                                                                 |
| `w3_database_status`     | `runtimes:read` | READ | `serverId`                         | managed database instances/databases (never credentials)                                                               |

Routes: `GET /plugins`, `GET /plugins/:id`, `GET /servers/:id/plugins`, `GET /plugin-operations/:id`,
`GET /servers/:id/runtimes`, `GET /servers/:id/databases`.

### SSH (metadata only)

| Tool                               | Scope      | Risk | Input                                | Output (`data`)                                                                                                                                                                                       |
| ---------------------------------- | ---------- | ---- | ------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `w3_ssh_connection_status`         | `ssh:read` | READ | `serverId`                           | `endpoints[]`, `hostKeys[]` (fingerprints, trust state)                                                                                                                                               |
| `w3_ssh_test_connection`           | `ssh:read` | READ | `serverId`, `path?` (public/private) | `{ source: 'live_test', reachable, banner (**untrusted**), hostKeyFingerprint, hostKeyTrusted, latencyMs, error }`; on an older Center `{ source: 'endpoint_record', endpoint }` (no connection made) |
| `w3_ssh_credentials_list_metadata` | `ssh:read` | READ | `limit?`, `cursor?`                  | `items[]` credential metadata (never private keys)                                                                                                                                                    |

Routes: `GET /servers/:id/ssh/endpoints`, `GET /servers/:id/ssh/host-keys`,
`POST /servers/:id/ssh/endpoints/test` (TCP + banner only, never authenticates), `GET /ssh/credentials`.

### Approvals and jobs

| Tool                       | Scope               | Risk | Input                                                                  | Output (`data`)                                                                                                                   |
| -------------------------- | ------------------- | ---- | ---------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------- |
| `w3_approval_status`       | `approvals:request` | READ | `approvalId`                                                           | approval request (target, artifact digest/commit, plan hash, risk, status, invalidation reason); `requiredApproval` while pending |
| `w3_operations_job_status` | `jobs:read`         | READ | `serverId`, `jobId`                                                    | job status fields, `result` (**untrusted**)                                                                                       |
| `w3_approval_request`      | `approvals:request` | LOW  | `subjectType` (`deployment`), `subjectId`, `reason?`, `idempotencyKey` | approval request; `requiredApproval` when pending                                                                                 |

Routes: `GET /approvals/:id`, `POST /approvals` (`Idempotency-Key`), `GET /servers/:serverId/jobs/:jobId`.

There is no tool to approve or reject, change automation policies, open SSH sessions or shells, read secrets,
manage users or administer MCP clients — by design, not by omission.

## Not in P13

`w3_server_restart_service`, `w3_firewall_apply`, `w3_firewall_rollback`, `w3_backup_create`,
`w3_restore_execute`, `w3_plugin_install`, `w3_plugin_update`, `w3_plugin_uninstall`, `w3_runtime_install` —
never listed; calling them → `FORBIDDEN_TOOL`.
