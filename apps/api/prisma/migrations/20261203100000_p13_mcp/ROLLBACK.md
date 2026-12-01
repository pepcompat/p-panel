# Rollback plan — 20261203100000_p13_mcp

Expand-only: adds `mcp_clients`, `mcp_oauth_codes`, `mcp_refresh_tokens`, `mcp_token_denylist`,
`mcp_signing_keys` (OAuth signing keys, encrypted under `PPANEL_MASTER_KEY`), `mcp_services` (service-secret
hash), `ai_automation_policies`, `approval_requests`, `mcp_idempotency`, `mcp_tool_invocations` (closed-enum
CHECKs). No existing table changes.

The normal path is `rollback.sh` with the pre-upgrade dump (`docs/MIGRATION_RUNBOOK.md` §8), which also removes
the `mcp` service. Use this file only when no usable dump exists.

Every AI client, token, signing key and automation policy is gone afterwards; MCP clients must be re-registered
on a later upgrade. Production deployments awaiting approval stay approvable the P4 way: `approval_requests`
only wraps `operation_approvals`.

Stop the `mcp` service and the Center first, then:

```sql
BEGIN;
DROP TABLE IF EXISTS "mcp_tool_invocations";
DROP TABLE IF EXISTS "mcp_idempotency";
DROP TABLE IF EXISTS "approval_requests";
DROP TABLE IF EXISTS "ai_automation_policies";
DROP TABLE IF EXISTS "mcp_services";
DROP TABLE IF EXISTS "mcp_signing_keys";
DROP TABLE IF EXISTS "mcp_token_denylist";
DROP TABLE IF EXISTS "mcp_refresh_tokens";
DROP TABLE IF EXISTS "mcp_oauth_codes";
DROP TABLE IF EXISTS "mcp_clients";
DELETE FROM "_prisma_migrations" WHERE "migration_name" = '20261203100000_p13_mcp';
COMMIT;
```

Then deploy the previous Center image.
