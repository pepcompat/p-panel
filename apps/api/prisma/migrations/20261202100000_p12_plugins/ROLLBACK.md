# Rollback plan — 20261202100000_p12_plugins

Expand-only: adds `plugin_installations`, `plugin_plans`, `plugin_plan_targets`, `plugin_operations`,
`runtime_bindings`, `database_instances`, `managed_databases`, `database_credential_refs`, `database_operations`
(closed-enum CHECKs, a partial unique index on managed database names), the nullable `servers.plugin_facts` and
`jobs.secret_params_enc` columns.

The normal path is `rollback.sh` with the pre-upgrade dump (`docs/MIGRATION_RUNBOOK.md` §8). Use this file only
when no usable dump exists.

Rolling back the schema does not touch hosts: installed packages, app-scoped runtimes under
`/opt/ppanel/runtimes` and PostgreSQL instances/databases stay where they are, unmanaged. The encrypted database
credential refs are **lost** with `database_credential_refs` — record the passwords you still need first (they are
only readable through the API's secret-reference flow with the same `PPANEL_MASTER_KEY`). Finish running plugin
operations first.

Stop the Center first, then:

```sql
BEGIN;
DROP TABLE IF EXISTS "database_operations";
DROP TABLE IF EXISTS "managed_databases";
DROP TABLE IF EXISTS "database_credential_refs";
DROP TABLE IF EXISTS "database_instances";
DROP TABLE IF EXISTS "runtime_bindings";
DROP TABLE IF EXISTS "plugin_operations";
DROP TABLE IF EXISTS "plugin_plan_targets";
DROP TABLE IF EXISTS "plugin_plans";
DROP TABLE IF EXISTS "plugin_installations";
ALTER TABLE "jobs" DROP COLUMN IF EXISTS "secret_params_enc";
ALTER TABLE "servers" DROP COLUMN IF EXISTS "plugin_facts";
DELETE FROM "_prisma_migrations" WHERE "migration_name" = '20261202100000_p12_plugins';
COMMIT;
```

Then deploy the previous Center image. Queued `plugin.*` / `db.postgres.*` jobs are unknown job types for an
older Center and expire.
