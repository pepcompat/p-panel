---
title: Backups and restore
description: Back up host paths, app volumes and databases to append-only restic repositories, prove the backups restore, and restore through a reviewed, approved plan.
section: Using pPanel
order: 90
---

pPanel backs up host paths, application volumes and application databases with restic, verifies that backups
actually restore, and restores data through a planned, reviewed and (when needed) approved flow.

Each server writes to its **own append-only** restic repository behind a rest-server. Agents can create and read
snapshots but can never forget, prune or delete them. Retention, the offsite copy and lock removal run from a
separate **maintenance identity** that only you hold; the Center never stores it.

This page covers backups of your servers. To back up the Center itself, see
[Back up the Center](/docs/center-backup).

## Who can do what

| Task                                                         | Permission                | Built-in roles            | Extra                  |
| ------------------------------------------------------------ | ------------------------- | ------------------------- | ---------------------- |
| Create repositories, add per-server access, mark initialized | `policies.manage`         | Platform Owner, Ops Admin | —                      |
| Export repository passwords for escrow                       | `policies.manage`         | Platform Owner, Ops Admin | 2FA always, audited    |
| Policies, manual runs, verification, live snapshot list      | `backups.create`          | Platform Owner, Ops Admin | —                      |
| Plan, dry-run and run a restore                              | `backups.restore`         | Platform Owner, Ops Admin | —                      |
| Approve a restore                                            | `approvals.decide`        | Platform Owner, Ops Admin | 2FA; not the requester |
| Read repositories, policies and runs                         | `fleet.read` (per server) | all four                  | —                      |

You need a backup host running rest-server with `--private-repos --append-only` for the agents, and a separate
full-access listener on the same data that only the operator can reach. Agents need `restic` 0.17 or newer for path
backups; volume and database backups use a helper image set in the agent's config.

## 1. Repository and per-server access (once)

1. Open **Backups** → **Repositories** → **New repository**.
2. Enter a **Name** and the rest-server base URL (`https://host[:port]/`, no credentials and no per-server path;
   https in production). Optionally tick **Copy offsite to S3** and enter the **S3 endpoint** and **Bucket**.
3. Click **Create repository**.
4. Under the repository, click **Add server access**, choose the server and enter the rest-server user (its
   private path `/<user>/`) and the **rest-server password** (at least 12 characters). Leave the **Repository
   password** empty to let the Center generate one. Click **Save access**.

The passwords are stored encrypted and never shown again. **Rotate credentials** changes them later; a different
user means a different private repository that must be initialized again.

Agents cannot initialize a repository (they are append-only). Initialize it with the maintenance identity on the
backup host, then click **Mark initialized**:

```bash
scripts/backup/maintenance.sh init <serverUser>
```

Runs against an uninitialized repository are refused (`REPO_NOT_INITIALIZED`).

### Escrow the repository passwords now

Click **Recovery export** → **Export recovery passwords** and enter a 2FA code. The passwords are shown **once**.
Store them offline (printed and sealed, or encrypted to an operator key), and do it again after adding a server.

> **Warning** Without these passwords your backups cannot be decrypted if the Center is lost.

## 2. Create a policy

1. Open **Backups** → **Policies** → **+ New policy**.
2. Fill in the policy name, **Server** and **Repository**.
3. Under **What to back up**, add **Host paths**, an **App volume** or an **App database**.
4. Set the **Schedule** (5-field cron plus a timezone; presets and the next three runs are shown).
5. Set **Retention** (keep daily, weekly, monthly) and **Verification** (after each backup: nothing, a
   repository check, or a test restore; plus an optional weekly or monthly test restore).
6. Tick **Enabled (scheduled runs)** and click **Create policy**.

- Paths must be absolute. `/`, `/proc`, `/sys`, `/dev`, `/run` and the agent's own directories are refused (422
  `BACKUP_TARGET_INVALID`).
- A database target names a Compose app's PostgreSQL or MySQL service and the **secret** that holds its password.
  The password is read at run time, never stored in the policy.
- Retention is **recorded** in the policy but applied by the maintenance script, not by the agents or the panel.
- A run missed while the Center was down runs **once** when it starts. A run that comes due while the previous one
  is still running is skipped and audited.

## 3. Runs and verification

Click **Back up now** or wait for the schedule. Open **Runs** → **Details** to see the snapshots, the file manifest
(path, size, SHA-256; up to 10 000 files), the database manifest (tables and rows) and the job log.

A run is **Uploaded** only when every target produced a snapshot. Anything else is **Failed** (for example
`BACKUP_PARTIAL`, `REPO_UNREACHABLE`, `REPO_LOCKED`). An interrupted backup never reports success.

| Badge                            | Meaning                                                      | How you get it                                 |
| -------------------------------- | ------------------------------------------------------------ | ---------------------------------------------- |
| Snapshot uploaded — not verified | The upload worked; nobody restored it yet                    | —                                              |
| Repository checked               | `restic check` found the repository intact; no data restored | **Verify: check**                              |
| Restore verified                 | An isolated restore matched the manifest                     | **Verify: test restore**, or a staging restore |
| Verification failed              | The last verification did not match                          | Do not rely on it until verified again         |

A later check never downgrades **Restore verified**. Policies show when the last run was verified.

The **Snapshots** tab lists the repository live through the agent (read-only; the agent must be online).

## 4. Restore

Start from an uploaded run: **Runs** → **Restore…**. The wizard steps are **Snapshot → Target → Impact →
Dry-run → Approval → Execution → Result**.

| Target                          | Effect                                                                         | Approval                                  |
| ------------------------------- | ------------------------------------------------------------------------------ | ----------------------------------------- |
| Isolated staging copy (default) | Restored next to the live data (new directory or volume); nothing live touched | none outside production                   |
| Scratch database (default)      | Restored into an isolated database, compared, then removed                     | none outside production                   |
| In place — overwrite live data  | A safety backup first, then the live data is overwritten                       | **always**, and for any production target |

For an in-place restore:

1. Review the **Impact**: what will be overwritten and the app downtime.
2. Run the **Dry-run**.
3. Another person with `approvals.decide` approves the plan with a 2FA code (**Approve restore {hash}**). Restores
   awaiting approval are also listed in the [Approval Inbox](/docs/approvals).
4. Tick the box confirming the data will be overwritten, then click **Overwrite and restore**.

Execution runs **Safety backup** (must upload) → **Stop app** → **Restore** → **Start app and health check** →
**Verify**. An in-place database restore keeps the database service running. You can cancel a restore before it
runs.

> **Note** A data restore is not an app rollback, and an app rollback never restores data.

## 5. Maintenance: prune, offsite copy, check, unlock

Run these on the backup host with the maintenance credential (from the environment or a file, never on the command
line). Schedule them with cron or a systemd timer.

```bash
scripts/backup/maintenance.sh --report https://<center> --repository-id <uuid> prune <serverUser> --keep-daily 7 --keep-weekly 4 --keep-monthly 6
scripts/backup/maintenance.sh --report https://<center> --repository-id <uuid> copy  <serverUser>
scripts/backup/maintenance.sh --report https://<center> --repository-id <uuid> check <serverUser> --read-data-subset 5
scripts/backup/maintenance.sh unlock <serverUser>
```

`--report` posts the outcome to the Center with a report-only token (`PPANEL_BACKUP_REPORT_TOKEN`) that cannot
delete anything. **Repositories → Retention & offsite status** shows the last report of each kind.

## Common errors

| Symptom                                     | Meaning and fix                                                                                                       |
| ------------------------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| `REPO_NOT_INITIALIZED`                      | Run `maintenance.sh init`, then **Mark initialized**                                                                  |
| `REPO_UNREACHABLE`                          | The rest-server did not answer within 60 s; nothing was backed up                                                     |
| `REPO_LOCKED`                               | A stale lock after an interrupted run: `maintenance.sh unlock <serverUser>`                                           |
| `BACKUP_PARTIAL`                            | Not every target finished; fix the target and run again                                                               |
| `BACKUP_IN_PROGRESS` / `VERIFY_IN_PROGRESS` | Wait for the active run or verification                                                                               |
| 422 `IMPACT_CONFIRMATION_REQUIRED`          | Tick the overwrite confirmation for an in-place restore                                                               |
| 409 `APPROVAL_REQUIRED`                     | The restore needs a second person's approval first                                                                    |
| Restore **Requires manual recovery**        | It stopped part-way; the app may be stopped and data partly overwritten. Use the safety snapshot shown on the restore |
| 409 `AGENT_OUTDATED`                        | Upgrade the agent before running backups or restores                                                                  |

To be alerted on failures, create a **Backup failed** alert rule ([Monitoring and alerts](/docs/monitoring-alerts)).

## Limitations

- Pruning and the offsite copy are never started from the UI, by design.
- In-place restores of paths and volumes are covered by automated tests, not by a full end-to-end run.
- A failed volume staging restore leaves its new volume behind (agents never delete volumes).
- Database row counts in the manifest come from a read after the dump, so they are not transactionally consistent
  with it.
- Snapshots taken after a Center restore are not re-imported as runs.

## API

Paths are relative to `/api/v1`.

```http
POST /backup-repositories          { "name": "primary", "kind": "rest", "baseUrl": "https://backup.internal:8000" }
PUT  /backup-repositories/:id/servers/:serverId     { "restUser": "node-a", "restPassword": "…" }
POST /backup-repositories/:id/servers/:serverId/initialized
GET  /backup-repositories/:id/recovery-export       X-Step-Up: <token>
POST /backup-policies              PATCH /backup-policies/:id (If-Match)
POST /backup-policies/:id/run      Idempotency-Key: <uuid>
POST /backup-runs/:id/verify       { "level": "check" }   or   { "level": "restore_test" }
POST /restores                     { "runId": "…", "snapshotId": "…", "target": { … } }
POST /restores/:id/dry-run
POST /restores/:id/approve         X-Step-Up: <token>   { "planHash": "…" }
POST /restores/:id/execute         { "confirmImpact": true }
```
