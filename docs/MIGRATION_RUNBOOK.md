# pPanel — Database migration runbook (P8.04, updated for 0.9.0-rc.1 / P14-06)

How Center schema changes are written, reviewed, shipped and — when something goes wrong — recovered.
Release-level policy: `docs/RELEASE_CONTRACT.md` §2. Operator procedure: `docs/UPGRADE_RUNBOOK.md`.
Team standard: migrations via Prisma with a rollback plan; snake_case tables/columns, pk `id`, fk
`<table>_id`.

## 1. How migrations run

- Source of truth: `apps/api/prisma/schema.prisma` + `apps/api/prisma/migrations/<timestamp>_<name>/`
  (`migration.sql` + `ROLLBACK.md`). The latest applied migration name is the Center's `schemaVersion`
  (`GET /api/v1/version`, `backup-center.sh dump` output).
- Production applies them with `prisma migrate deploy` only — never `migrate dev`, `db push` or
  `migrate reset`. In the release image: `ppanel-api migrate` (what `upgrade.sh` runs, step 6), and
  `ppanel-api serve` runs `migrate deploy` before boot (a no-op when already applied; set
  `PPANEL_SKIP_MIGRATE=1` to skip it). `ppanel-api migrate-status` = `prisma migrate status`.
- Prisma records each migration in `_prisma_migrations` (checksum, `finished_at`, `rolled_back_at`, logs).
  `migrate deploy` refuses to continue while any migration is recorded as failed.
- A migration file never changes after it has been released (the checksum would no longer match).

## 2. Expand / contract (mandatory)

Each release must leave the schema readable **and writable** by the previous release's Center code,
because a rollback window exists (`docs/UPGRADE_RUNBOOK.md` §6) and `rollback.sh` brings old code back.
Destructive changes are split over releases:

| Change                         | Release N (expand)                                                                                                                               | Release N+1 or later (contract)                      |
| ------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------- |
| add column                     | nullable, or `NOT NULL DEFAULT …`; old code ignores it                                                                                           | —                                                    |
| rename column / table          | add the new one, write both, backfill, read the new one                                                                                          | drop the old one once no supported release reads it  |
| drop column / table            | stop reading and writing it (code only)                                                                                                          | drop it                                              |
| change type / tighten          | add a new column with the new type, dual-write, backfill                                                                                         | swap reads, then drop the old column                 |
| new `CHECK` / enum value       | widen first (old values still valid); old code must tolerate the new value                                                                       | tighten only after every supported release writes it |
| new `NOT NULL` without default | add nullable + backfill + code always writes it                                                                                                  | `SET NOT NULL`                                       |
| big backfill / index           | separate migration; `CREATE INDEX CONCURRENTLY` is not possible inside Prisma's transaction — keep tables small or schedule a maintenance window | —                                                    |

"Supported release" = the current one and the one before it (the rollback target). Never drop or rename,
in the same release, anything the previous release reads.

## 3. Authoring checklist

- [ ] `pnpm --filter @ppanel/api exec prisma migrate dev --name <phase>_<what>` against a **dev** DB;
      the folder name is `<UTC timestamp>_<snake_case_name>`.
- [ ] Read the generated SQL. Add hand-written parts (partial indexes, `CHECK`s, data fixes) in the same
      `migration.sql`; allowlist objects Prisma cannot model in `apps/api/prisma/drift-allowlist.txt`.
- [ ] Expand/contract respected (§2); tables/columns snake_case, pk `id`, fk `<table>_id`; money as
      `numeric`, timestamps `timestamptz` (UTC), enums as text + `CHECK`.
- [ ] Idempotency where cheap (`IF NOT EXISTS` / `IF EXISTS`) — a re-run after a partial failure is then
      simpler (§5).
- [ ] Data-changing statements are deterministic and documented (e.g. P7 raised `server_offline.for_sec`
      < 90 to 90 — not reversible, said so in `ROLLBACK.md`).
- [ ] **`ROLLBACK.md`** next to `migration.sql` (§4).
- [ ] Drift check passes: CI step "Prisma migrate (fresh DB) + drift check" runs `prisma migrate deploy`
      on a fresh DB, then `apps/api/scripts/check-migration-drift.sh`, which runs `prisma migrate diff`
      from the migrations to `schema.prisma` against a shadow DB and fails on any non-allowlisted diff.
      Locally: `SHADOW_DATABASE_URL=postgresql://…/ppanel_shadow apps/api/scripts/check-migration-drift.sh`.
- [ ] Integration tests pass on the migrated schema (`pnpm test:integration`).
- [ ] Upgrade test from the previous release with data (`scripts/lab/e2e_p8_upgrade.py` pattern): tables
      retained, previous release still works after `rollback.sh`.
- [ ] Release notes list the migration, its expected duration on a large DB, and anything not reversible.

## 4. `ROLLBACK.md` convention

Every migration folder contains `ROLLBACK.md` (existing convention since P2, see
`apps/api/prisma/migrations/*/ROLLBACK.md`):

1. **What the migration adds/changes** in one paragraph, including data changes.
2. **What a rollback destroys** (tables, history, encrypted secrets) and how to export it first
   (`pg_dump -t …`).
3. **Preconditions** (stop the Center; no job of type X `leased`/`running` — with the SQL to check).
4. **The SQL**, in one `BEGIN; … COMMIT;` block, ending with
   `DELETE FROM "_prisma_migrations" WHERE "migration_name" = '<name>';` so a later `migrate deploy`
   re-applies it cleanly.
5. Which previous API build to deploy afterwards and how it behaves on leftovers.

The normal operator rollback does **not** use these files: `rollback.sh` restores the pre-upgrade dump,
which is exact and covers every migration of the release at once. `ROLLBACK.md` is for the cases where no
usable dump exists, for undoing a single migration in dev/lab, and as the reviewed statement of what is
reversible.

## 5. A migration failed (or was interrupted) during an upgrade

`upgrade.sh` stops with `database migration failed` and prints the rollback command. The API and web are
stopped; the old images are still on the host; the pre-upgrade dump is in `/opt/ppanel/backups`.

**Default: roll back, then investigate.**

```bash
sudo /opt/ppanel/rollback.sh /opt/ppanel/backups/pre-upgrade-<from>-<to>-<ts>.sql.gz <from>
```

This is always safe: the schema is reset and the dump restored in one transaction, whatever state the
failed migration left (Prisma wraps each migration in a transaction, but a failed migration still leaves a
`_prisma_migrations` row marked failed, and statements Prisma cannot run transactionally may be partial).

Then, with the Center back on `<from>`, find out why:

```bash
cd /opt/ppanel
docker compose logs --no-color api | tail -n 200                           # upgrade output also on stderr
docker compose exec -T postgres psql -U ppanel -d ppanel -c \
  "SELECT migration_name, started_at, finished_at, rolled_back_at, left(logs, 400) FROM _prisma_migrations ORDER BY started_at DESC LIMIT 5"
```

Typical causes: data that violates a new constraint (fix the data on `<from>`, or ship a fixed migration
in a patch release), lock timeouts on a busy table (retry in a quieter window), disk full.

**Only if you must go forward without a rollback** (and understand the failed statement):

1. Inspect the failed row and the migration SQL; determine exactly which statements were applied.
2. Either undo the partial changes by hand and mark the migration rolled back, then retry:
   ```bash
   docker compose run --rm --no-deps api node_modules/.bin/prisma migrate resolve --rolled-back <migration_name>
   sudo ./upgrade.sh <to>      # same version: resumes migrate + start
   ```
   or complete the remaining statements by hand and mark it applied:
   ```bash
   docker compose run --rm --no-deps api node_modules/.bin/prisma migrate resolve --applied <migration_name>
   ```
   (the image entrypoint runs any other command as given, from `/app`.)
3. `docker compose run --rm --no-deps api migrate-status` must say "Database schema is up to date".

Never edit `_prisma_migrations` checksums, never delete a failed row without undoing its effect, and keep
the pre-upgrade dump until the release has been in use for its whole rollback window.

## 6. Pre-flight failures

`upgrade.sh` refuses to start when `prisma migrate status` of the **current** image is not clean:

- **Pending migrations** on the current version: an earlier start did not finish `migrate deploy`. Run
  `docker compose run --rm --no-deps api migrate`, check `docker compose up -d --wait`, then upgrade.
- **Failed migration** recorded: handle it as in §5 on the current version before upgrading.
- **Drift** (the database has objects no migration created, e.g. a manual hotfix): capture it with
  `prisma migrate diff --from-url "$DATABASE_URL" --to-migrations prisma/migrations --script` in a dev
  checkout, turn it into a proper migration in the next release, or revert the manual change.

## 7. Release 0.8.0-rc.1

`0.8.0-rc.1` adds **no** migration: the schema stays at `20261128100000_p7_resilience`, so the
`0.7.0 → 0.8.0-rc.1` upgrade runs `migrate deploy` as a no-op and a rollback is schema-neutral (verified in
P8-T02). New P8 behaviour (`/version`, `/health`, `AGENT_OUTDATED`, `agentOutdated` in server facts) is
computed, not stored.

## 8. Release 0.9.0-rc.1 (P9–P13)

`0.9.0-rc.1` adds **five** migrations. All are **expand-only**: new tables, nullable columns, one column with
a default and one widened CHECK — no existing row is rewritten, so a 0.8.0-rc.1 Center keeps working
against the new schema during the rollback window. `upgrade.sh` applies them in one `migrate deploy` after
the pre-upgrade dump; on the lab substitute (`0.8.0-rc.1 → 0.9.0-rc.1`, a small database) the whole upgrade
took 53 s (`rollback.sh` 19 s) and every key table kept its checksum (`docs/evidence/2026-12-01/certification/p8-upgrade.json`).
Expected duration grows with nothing but the size of `servers`, `applications` and `jobs` (only `ALTER … ADD
COLUMN` without a rewrite and one `CHECK` validation touch existing tables).

| Migration                     | Phase | Adds                                                                                                                                                                                                                                                             | Touches existing tables                                                                                                       | Rollback notes                                                                                                                                                                                                                                                                                                            |
| ----------------------------- | ----- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `20261129100000_p9_network`   | P9    | `server_connections`, `server_network_inventory`, `provider_integrations` (cloud tokens, encrypted), `network_connectivity_tests`, `gateways`, `gateway_routes`, `gateway_change_plans`                                                                          | `applications_kind_check` widened with `gateway`; new CHECK `servers_connection_policy_check` (values were already validated) | `ROLLBACK.md` in the folder. Revert Gateway Nginx plans first if wanted; set `private_only` servers back to `auto` before going back to 0.8.x; provider tokens are lost with the table.                                                                                                                                   |
| `20261130100000_p10_ssh`      | P10   | `ssh_credentials` (Center-held private keys, encrypted), `ssh_endpoints`, `ssh_key_deployments`, `ssh_host_keys`, `ssh_access_grants`, `ssh_sessions`                                                                                                            | nullable `servers.ssh_facts`                                                                                                  | `ROLLBACK.md` in the folder. The pPanel block in `authorized_keys` stays on the hosts: revoke credentials and let `ssh.keys.sync` finish first if the keys must go. Live terminals close (`center_shutdown`).                                                                                                             |
| `20261201100000_p11_firewall` | P11   | `firewall_backends`, `firewall_policies`, `firewall_policy_versions`, `firewall_assignments`, `firewall_observations`, `firewall_rollouts`, `firewall_rollout_targets`                                                                                           | nullable `servers.firewall_facts`; `provider_integrations.firewall_write BOOLEAN NOT NULL DEFAULT false`                      | `ROLLBACK.md` in the folder (verified on a scratch DB): drop the seven `firewall_*` tables, `servers.firewall_facts`, `provider_integrations.firewall_write`. Rules already applied on hosts/cloud stay as last rolled out — finish or roll back running rollouts first; the host watchdog keeps its last known-good set. |
| `20261202100000_p12_plugins`  | P12   | `plugin_installations`, `plugin_plans`, `plugin_plan_targets`, `plugin_operations`, `runtime_bindings`, `database_instances`, `managed_databases`, `database_credential_refs` (DB passwords, encrypted), `database_operations`                                   | nullable `servers.plugin_facts`, nullable `jobs.secret_params_enc` (encrypted in-flight DB passwords only)                    | `ROLLBACK.md` in the folder (verified on a scratch DB): drop the nine tables and the two columns. Installed packages, runtimes and PostgreSQL instances stay on the hosts unmanaged; credential refs are lost (record DB passwords you still need first).                                                                 |
| `20261203100000_p13_mcp`      | P13   | `mcp_clients`, `mcp_oauth_codes`, `mcp_refresh_tokens`, `mcp_token_denylist`, `mcp_signing_keys` (OAuth signing keys, encrypted), `mcp_services` (service-secret hash), `ai_automation_policies`, `approval_requests`, `mcp_idempotency`, `mcp_tool_invocations` | none                                                                                                                          | `ROLLBACK.md` in the folder (verified on a scratch DB): drop the ten tables. Every AI client, token and policy is gone; production deployments awaiting approval stay approvable the P4 way (`approval_requests` only wraps `operation_approvals`). Stop the `mcp` service first (`rollback.sh` does).                    |

**Normal rollback = `rollback.sh` with the pre-upgrade dump** (resets the schema to 0.8.0-rc.1 exactly; P14
verified the P9–P13 tables are gone and the 16 key-table checksums equal the pre-upgrade snapshot). The
per-migration notes above are for the cases in §4 (no usable dump, dev/lab undo). Undo them in **reverse
order** (P13 → P9), each in its own `BEGIN; … COMMIT;` ending with
`DELETE FROM "_prisma_migrations" WHERE "migration_name" = '<name>';`, with the Center stopped.

Data written after the upgrade into the new tables is lost by either path (SSH credentials, firewall
policies, plugin installations, managed-DB credential refs, MCP clients): export what you need first
(`pg_dump -t '<table>'`), and remember the encrypted columns are only readable with the same
`PPANEL_MASTER_KEY`.

P11, P12 and P13 now ship `ROLLBACK.md` like the earlier migrations; applying all migrations to a scratch
database and running the three rollbacks in reverse order leaves the schema at `20261130100000_p10_ssh`.
