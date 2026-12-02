---
title: Center backup
description: Back up the Center database with backup-center.sh, schedule it, and know what a Center recovery needs.
section: Installation
order: 80
---

The Center database holds users, 2FA factors, roles, servers, agent certificates, the CA key, encrypted
secrets, policies, run history and the audit log. This page covers backing it up and what you need to
recover it. Backups of your **servers' data** are a separate feature, see [Backups](/docs/backups).

## What to protect

| Item                                              | How                                                                               |
| ------------------------------------------------- | --------------------------------------------------------------------------------- |
| Center database                                   | `backup-center.sh dump` (local file) or `backup-center.sh restic` (separate repo) |
| `PPANEL_MASTER_KEY`                               | **offline escrow only**, never in any backup                                      |
| `PPANEL_CENTER_BACKUP_PASSWORD`                   | offline escrow                                                                    |
| `PPANEL_MCP_SERVICE_SECRET`, catalog trusted keys | offline escrow (when used)                                                        |
| Recovery export of each server backup repository  | offline escrow (step-up, audited), see [Backups](/docs/backups)                   |
| Non-secret configuration in `.env`                | copied, with secrets removed, into every restic Center backup                     |
| `ppanel_caddy_data` volume                        | back it up if you use `--tls internal` and agents trust its CA                    |

A database backup without the master key cannot be decrypted. A database backup **with** the master key is
a full compromise. Keep them apart. Escrow is described in [Install the Center](/docs/install-center).

## Option 1: local dump

```bash
sudo /opt/ppanel/backup-center.sh dump
```

This runs `pg_dump` inside the `postgres` container and writes a gzip-compressed SQL file, mode 0600, to
`/opt/ppanel/backups/center-<version>-<timestamp>.sql.gz`. You can pass your own file name as a second
argument. The script checks that the dump is complete and prints a JSON line:

```json
{
  "file": "/opt/ppanel/backups/center-0.9.0-rc.3-20261202T101500Z.sql.gz",
  "bytes": 482113,
  "version": "0.9.0-rc.3",
  "schemaVersion": "…"
}
```

A local dump protects against mistakes, not against losing the host. Copy it elsewhere, encrypted, or use
option 2.

## Option 2: restic repository

The restic mode writes a custom-format dump plus a checksum manifest, the migration list and a sanitized
copy of `.env` to a restic repository that is **separate** from your server backup repositories.

1. Set the repository and its password. The script reads them from the environment or from
   `/opt/ppanel/.env`:

   ```text
   PPANEL_CENTER_BACKUP_REPO=rest:https://center:<rest-password>@backup.internal:8000/center/
   PPANEL_CENTER_BACKUP_PASSWORD=<repository password>
   ```

2. Initialise the repository once:

   ```bash
   sudo /opt/ppanel/backup-center.sh restic init
   ```

3. Take a backup and list snapshots:

   ```bash
   sudo /opt/ppanel/backup-center.sh restic
   sudo /opt/ppanel/backup-center.sh restic snapshots
   ```

The script uses `pg_dump` and `restic` from the host if present, otherwise pinned Docker images.

> **Note** The scheduled job needs the repository password at run time, so a copy must be on the host
> (in `.env`, root-only, or in the job's environment). Keep the escrowed copy offline as well.

## Schedule it

Run a Center backup at least hourly. pPanel does not install a timer for you; use cron or a systemd timer.
For example, `/etc/cron.d/ppanel-center-backup`:

```text
0 * * * * root /opt/ppanel/backup-center.sh restic >> /var/log/ppanel-center-backup.log 2>&1
```

Check the log and the snapshot list regularly. Local dumps in `/opt/ppanel/backups` are not pruned
automatically.

## What a recovery looks like

With hourly backups you lose up to one hour of Center metadata. Your servers keep serving throughout. In
outline (the full procedure is in the project's
[recovery runbook](https://github.com/pepcompat/p-panel/blob/main/docs/RECOVERY_RUNBOOK.md)):

1. Install the **same pPanel version** on the new host.
2. Fetch the escrow: master key, backup password, repository URL.
3. Restore a snapshot into an **empty** database with `/opt/ppanel/lib/center-restore.sh <snapshot|latest> <database-url>`.
4. Rebuild `.env` from the sanitized copy in the snapshot plus the escrowed secrets, with the **same**
   master key.
5. Start the Center. A wrong master key makes the API refuse to start.
6. Verify: sign in with 2FA, servers reconnect with their existing certificates.
7. Re-enroll any server enrolled, or whose certificate renewed, after the snapshot; revoke again any server
   revoked after it; re-run jobs that ended `expired` or `failed`.

> **Warning** Center recovery is proven by an automated integration test, not yet by a full run on a
> separate host. The restore helper was written for a source checkout and expects tools such as `pnpm` for
> its final migration check. Rehearse a recovery before you depend on it.

## Common errors

| Message                                      | Fix                                                                    |
| -------------------------------------------- | ---------------------------------------------------------------------- |
| `cannot read /opt/ppanel/.env (run as root)` | Run with `sudo`.                                                       |
| `postgres is not running`                    | `cd /opt/ppanel && sudo docker compose up -d postgres`                 |
| `dump is incomplete` / `dump is corrupt`     | Disk full or interrupted. Free space and run again.                    |
| `set PPANEL_CENTER_BACKUP_REPO`              | Configure the repository (step 1 of option 2).                         |
| `… lib/center-backup.sh missing`             | The bundle is incomplete; re-run `install.sh` from the release bundle. |

## Related pages

- [Install the Center](/docs/install-center)
- [Upgrade and rollback](/docs/upgrade-rollback)
- [Backups](/docs/backups)
- [Security](/docs/security)
