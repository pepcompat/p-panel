---
title: Upgrade and rollback
description: Upgrade the Center with upgrade.sh, then the agents, and roll back with rollback.sh and the pre-upgrade dump.
section: Installation
order: 70
---

`upgrade.sh` moves an installed Center to a new release with a database dump taken first. `rollback.sh`
puts the Center back on the previous release using that dump. Both scripts are idempotent and refuse to
change anything when a check fails.

## Rules

- **Center first, then agents.** A Center supports agents of its own minor release and the previous one.
  Never upgrade agents past the Center.
- **One minor at a time**, for example 0.8 to 0.9, then 0.9 to 0.10. Release candidates of the same minor
  (0.9.0-rc.1 to 0.9.0-rc.6) and patch releases are fine.
- **No downgrade through `upgrade.sh`.** Going back means `rollback.sh` with the pre-upgrade dump.
- **The master key never changes** during an upgrade or a rollback.

> **Note** The upgrade and rollback paths are tested end to end on Ubuntu systemd containers (0.7.0 to
> 0.8.0-rc.1 to 0.9.0-rc.1 and back), not yet on real VMs.

## Before the maintenance window

| Check               | How                                                                                                        |
| ------------------- | ---------------------------------------------------------------------------------------------------------- |
| Release notes read  | new settings, migrations, agent changes                                                                    |
| Center healthy      | `cd /opt/ppanel && sudo docker compose ps`: every service healthy                                          |
| Master key escrowed | `upgrade.sh` prints a 16-character fingerprint of the key; compare it with your escrowed copy              |
| Independent backup  | a recent Center backup exists ([Center backup](/docs/center-backup)); the pre-upgrade dump is extra        |
| Disk                | `/opt/ppanel/backups` has at least 2 × database size + 256 MB free (checked); room for ~1 GB of new images |
| No long jobs        | no deployment, build, backup or restore running; they are interrupted when the API stops                   |
| Agents current      | every agent on the current or previous minor; upgrade outdated ones first                                  |

The UI, API and agent gateway are down from the dump until the new API is healthy: seconds on a small
database, minutes on a large one. Workloads on your servers keep running and agents reconnect by
themselves.

## 1. Get and verify the new bundle

The simplest way is the new release's `get-ppanel.sh` with `--dry-run`: it downloads, verifies and unpacks
the bundle into `/opt/ppanel-installer` without touching the running Center.

```bash
curl -fsSLO https://github.com/pepcompat/p-panel/releases/download/v<new>/get-ppanel.sh
sudo bash get-ppanel.sh --dry-run
```

Or by hand:

```bash
BASE=https://github.com/pepcompat/p-panel/releases/download/v<new>
curl -fsSLO $BASE/ppanel-center-<new>.tar.gz -O $BASE/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
tar xzf ppanel-center-<new>.tar.gz
```

## 2. Upgrade the Center

Run `upgrade.sh` from the **unpacked bundle of the target version**:

```bash
cd /opt/ppanel-installer/ppanel-center-<new>
sudo ./upgrade.sh <new>
```

Add `--with-mcp` to enable the MCP server in the same step, or `--images-dir DIR` for an offline upgrade.

What it does, in order:

1. **Pre-flight**, read-only: root, `.env` present, bundle version equals the target, running version
   matches `.env`, target is newer, no pending or failed migrations, master key present (fingerprint
   printed), enough disk.
2. **New images**: loads or pulls them and checks their version label. If an image is missing or wrong it
   stops here; **the old version keeps running**.
3. **Maintenance**: stops `api` and `web` (and `mcp`), then writes the pre-upgrade dump
   `/opt/ppanel/backups/pre-upgrade-<from>-<to>-<timestamp>.sql.gz` and a `.release.tar.gz` snapshot of
   the previous files and image pins. If the dump fails, the old stack is restarted.
4. Installs the new bundle files; new `.env` keys are added with their defaults, existing values are
   never changed.
5. Pins the new images by tag and digest.
6. Runs the database migrations with the new image.
7. Starts the stack and checks the running images, `/api/v1/version` and `/api/v1/health`.

On success it prints one JSON line (`{"upgraded":true,"from":…,"to":…}`) and the exact rollback command
for this upgrade. **Copy that command into your change record.**

Re-running `upgrade.sh <installed version>` does nothing on a healthy stack. After an interrupted upgrade
it resumes at migrate and start, without a new dump.

### upgrade.sh options

| Option               | Meaning                                                         |
| -------------------- | --------------------------------------------------------------- |
| `<version>`          | target version (required)                                       |
| `--images-dir DIR`   | `docker load` every `*.tar` / `*.tar.gz` in DIR first (offline) |
| `--image-prefix P`   | registry prefix for the new images (default: the one in `.env`) |
| `--dir DIR`          | install root (default `/opt/ppanel`)                            |
| `--wait-timeout SEC` | how long to wait for a healthy stack (default 420)              |
| `--with-mcp`         | enable the MCP server with this upgrade                         |

## 3. Verify the Center

```bash
curl -fsS https://panel.example.com/api/v1/version
cd /opt/ppanel && sudo docker compose ps
sudo docker compose logs --since 10m api | grep -E '"level":"(error|fatal)"' || echo "no errors"
```

Then sign in with 2FA, check that every server is back **Online** (none outdated), open an application and
run a read-only action. If something is wrong, decide **now** whether to roll back: every minute of use
adds data that a rollback discards.

## 4. Upgrade the agents

Only after the Center is verified. On each server, start with one UAT server as a canary:

```bash
sudo bash install-agent.sh --version <new>
```

No re-enrollment: the script keeps the identity and prints `already enrolled …; not re-enrolling`. Check
that the server comes back Online with the new agent version, then do the rest in batches. Agents on the
previous minor keep working, but finish the fleet before the next Center upgrade.

## Upgrading to 0.9.0-rc.6

0.9.0-rc.6 has no database migration and no agent change. It adds `--alt-host`, so the Center can be reached at
its domain and its IP at the same time. After the upgrade, run the new bundle's `install.sh --alt-host auto` to
turn it on ([Install the Center](/docs/install-center)).

## Upgrading to 0.9.0-rc.5

0.9.0-rc.5 has no database migration and no agent change. `upgrade.sh` also installs `ppanel.service`, so after the
upgrade `sudo systemctl status ppanel` works ([Install the Center](/docs/install-center)).

## Upgrading from 0.9.0-rc.1, rc.2 or rc.3

0.9.0-rc.4 has no database migration and no agent change. After the upgrade, production users without 2FA must
set it up at their next sign-in (`PPANEL_REQUIRE_MFA`, see [First login](/docs/first-login)), and servers on
**Private-only** without a private listener should be moved to **Private preferred** first.

0.9.0-rc.3 has no database migration and no agent change. It fixes release download URLs that pointed to
a repository name that does not exist. If you stay on rc.1 or rc.2 for now, set this in
`/opt/ppanel/.env` and run `sudo docker compose up -d --wait`, so enrollment commands work:

```text
PPANEL_AGENT_DOWNLOAD_BASE=https://github.com/pepcompat/p-panel/releases/download/v<your version>/
```

## Roll back the Center

Use the command `upgrade.sh` printed:

```bash
sudo /opt/ppanel/rollback.sh /opt/ppanel/backups/pre-upgrade-<from>-<to>-<timestamp>.sql.gz <from>
```

It asks you to type the version to confirm (`--yes` skips this). What it does:

1. **Checks**, nothing changes yet: the dump is complete, its release snapshot belongs to `<from>` and
   carries the same master key as `.env`, and the previous images are available.
2. Takes a **safety dump** of the current database: `backups/pre-rollback-<current>-<timestamp>.sql.gz`.
3. Stops `api` and `web`.
4. Restores the dump in one transaction (schema reset, then the dump). A failing restore leaves the
   database unchanged.
5. Puts back the previous release files, image pins and MCP state.
6. Starts the stack and checks the version, health and schema.

### rollback.sh options

| Option               | Meaning                                            |
| -------------------- | -------------------------------------------------- |
| `<backup-file>`      | the pre-upgrade dump                               |
| `<previous-version>` | the version to return to                           |
| `--images-dir DIR`   | load the previous images from DIR first (offline)  |
| `--dir DIR`          | install root (default `/opt/ppanel`)               |
| `--yes`              | do not ask for confirmation                        |
| `--wait-timeout SEC` | how long to wait for a healthy stack (default 420) |

### What a rollback loses

The database returns to the moment of the dump. Everything written after it is gone from the Center:

- users, role changes, 2FA enrolments and sessions;
- servers enrolled after the dump (re-enroll them);
- jobs, deployments, Nginx revisions, approvals and audit events;
- backup runs recorded after the dump (the snapshots stay in restic);
- alert rules, channels, settings, SSH credentials, firewall policies, plugin records and MCP clients.

Workloads on your servers, applied Nginx config and firewall rules, and restic snapshots are not touched.
Roll back within the maintenance window; after that, prefer a forward fix. The safety dump still holds
the newer data if you need to recover something by hand.

Agents already upgraded keep working against the rolled-back Center. Downgrade them with
`install-agent.sh --version <from>` only if you want a uniform fleet.

## Common errors

| Message                                       | Meaning and fix                                                                          |
| --------------------------------------------- | ---------------------------------------------------------------------------------------- |
| `this bundle is 'X', not Y`                   | You ran another release's `upgrade.sh`. Unpack the bundle of the target version.         |
| `cannot get image … nothing changed`          | Wrong version or prefix, or no registry access. Use `--images-dir`.                      |
| `image … is labelled version 'X', expected Y` | The tag points at another build. Fix the registry or image file.                         |
| `pending or failed migrations`                | The current install is not clean. Resolve it before upgrading.                           |
| `refusing to downgrade`                       | Use `rollback.sh` with the pre-upgrade dump.                                             |
| `not enough free space`                       | Free disk under `/opt/ppanel/backups` and in Docker's data directory.                    |
| `database migration failed`                   | Run the printed `rollback.sh` command, then investigate with the API logs.               |
| `stack did not become healthy`                | `sudo docker compose logs api`; fix and re-run `upgrade.sh <new>`, or roll back.         |
| `PPANEL_MASTER_KEY differs …` (rollback)      | `.env` was changed. Put back the escrowed key used when the dump was taken.              |
| `/mcp` answers 502 after enabling MCP         | `sudo docker compose logs mcp`; re-run `install.sh --with-mcp` if the secret is missing. |

## Related pages

- [Center backup](/docs/center-backup)
- [Enroll servers](/docs/enroll-servers)
- [Known limitations](/docs/known-limitations)
