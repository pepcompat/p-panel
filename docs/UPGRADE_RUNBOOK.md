# pPanel — Upgrade and rollback runbook (P8.04, updated for 0.9.0-rc.4)

How to move an installed Center (`/opt/ppanel`, `docs/INSTALL.md`) and its agents to a new release, and
how to go back. Policies: `docs/RELEASE_CONTRACT.md` §2 (mixed versions) and §4 (scripts). Version
support matrix: `docs/COMPATIBILITY.md`. How migrations are written and what to do when one fails:
`docs/MIGRATION_RUNBOOK.md`.

> **Validation status.** `0.7.0 → 0.8.0-rc.1 → rollback to 0.7.0` was tested end to end with data and a
> mixed-version fleet on Ubuntu 24.04 **systemd containers** (`scripts/lab/e2e_p8_upgrade.py`, evidence
> `docs/evidence/2026-11-24/p8-t02-upgrade.json`): **PASS (lab substitute)**. On a real VM it is still
> **BLOCKED** until a VM is provided. The `0.7.0` used there is commit `aa92403` plus a minimal packaging
> patch (`docs/evidence/2026-11-24/p8-t02-v070-packaging.patch`), because no release before 0.8.0 had an
> installer (§9).
>
> **0.8.0-rc.1 → 0.9.0-rc.1** (P9–P13 migrations, MCP server enabled during the upgrade) **→ rollback to
> 0.8.0-rc.1** was tested the same way (`scripts/lab/e2e_p14_upgrade.py`, evidence
> `docs/evidence/2026-12-01/certification/p8-upgrade.json`): **PASS (lab substitute)**; real VM **BLOCKED**.
> Read §0 before upgrading a 0.8.0-rc.1 Center.

## 0. Upgrading 0.8.0-rc.1 → 0.9.0-rc.1 (what is different)

- **Five migrations** (P9 network, P10 SSH, P11 firewall, P12 plugins, P13 MCP), all expand-only —
  `docs/MIGRATION_RUNBOOK.md` §8 lists each one with its rollback notes. Nothing else changes in the
  procedure below; the pre-upgrade dump still covers every migration at once.
- **New `.env` keys** are appended from `env.template` with safe defaults (`PPANEL_ENABLE_MCP=0`,
  `PPANEL_MCP_*`, `PPANEL_PRIVATE_GATEWAY_URL`, `PPANEL_CENTER_SOURCE_CIDRS`/`_DEST_CIDRS`,
  `PPANEL_CATALOG_DIR`/`_TRUSTED_KEYS`). Fill the P11 Center CIDRs before rolling out firewall policies
  (lockout prevention, `docs/FIREWALL_POLICY.md`).
- **MCP server (optional):** add `--with-mcp` to enable it with the upgrade — `upgrade.sh` then also needs the
  `ppanel-mcp:<new>` image (checked before anything changes), generates `PPANEL_MCP_SERVICE_SECRET` after the
  dump (never printed — **escrow it with the master key**, `RECOVERY_RUNBOOK.md` §2), adds `mcp` to
  `COMPOSE_PROFILES` and pins `PPANEL_MCP_IMAGE`. It can also be enabled later with `sudo ./install.sh
--with-mcp` from the same bundle. MCP URL: `https://<domain>/mcp` (`docs/MCP_CLIENT_SETUP.md`).
- **Agents:** 0.8.0-rc.1 agents keep working with a 0.9.0-rc.1 Center (N-1; `minAgentVersion` = `0.8.0-0`).
  Upgrade them afterwards; no re-enrollment. (An earlier 0.9.0-rc.1 build flagged them outdated — P14-B-01,
  fixed; `docs/COMPATIBILITY.md` §2.)
- **Lab timings** (small database, Ubuntu systemd containers): `upgrade.sh 0.9.0-rc.1 --with-mcp` 53 s,
  `rollback.sh` 19 s (P8-T02 for 0.8.0-rc.1: 13 s / 8 s); plan for minutes on a real database.

## 1. Rules

- **Center first, then agents.** A Center supports agents of its own minor and the previous minor
  (`minAgentVersion` = N-1, same protocol major). Never upgrade agents past the Center.
- **Rollback is the reverse order:** downgrade agents only if you have to (they keep working with an
  older Center of the same protocol major), then roll back the Center.
- **One release at a time** within a major: `0.7.x → 0.8.x`, then `0.8.x → 0.9.x`. Skipping minors is not
  supported (agents two minors behind become `outdated`, and expand/contract migrations assume each
  release ran once — `docs/COMPATIBILITY.md` §4).
- **No downgrade through `upgrade.sh`.** It refuses a lower version. Going back = `rollback.sh` with the
  pre-upgrade dump, which restores the database **exactly** as it was at that moment.
- The master key (`PPANEL_MASTER_KEY`) **never changes** in an upgrade or a rollback. A dump restored
  with a different key leaves every encrypted value (TOTP secrets, CA key, app secrets, backup repo
  passwords, SSH credentials, cloud provider tokens, managed-DB credential refs, MCP/OAuth signing keys)
  unreadable; `rollback.sh` refuses when the key differs from the one in the dump's snapshot.

## 2. Before the maintenance window

| Check                | How                                                                                                                                                   |
| -------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| Release notes read   | `docs/RELEASE_NOTES.md` of the target: new env keys, migrations, deprecations, agent changes                                                          |
| Supported path       | target is the next minor (or a patch/rc of the current one) — `docs/COMPATIBILITY.md` §4                                                              |
| Bundle verified      | `sha256sum -c --ignore-missing SHA256SUMS` + `openssl pkeyutl -verify -pubin -inkey ppanel-release.pub -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig` |
| Images reachable     | registry reachable from the Center, or `docker save`d images copied next to the bundle (`--images-dir`)                                               |
| Center healthy       | `cd /opt/ppanel && docker compose ps` — every service `healthy`; no failed jobs you still need                                                        |
| Master key escrowed  | the offline copy exists and matches: `upgrade.sh` prints a 16-hex fingerprint (`sha256` of the key) — compare it with the escrowed copy's             |
| Independent backup   | the scheduled `backup-center.sh restic` ran recently (`RECOVERY_RUNBOOK.md` §3); the pre-upgrade dump is **in addition**, on the same host            |
| Disk                 | `/opt/ppanel/backups` ≥ 2 × DB size + 256 MB free (checked); Docker root has room for two more images (~1 GB)                                         |
| No long jobs running | no deployment, build, backup or restore in progress (Jobs / Backups views); they are interrupted when the API stops                                   |
| Agents               | all agents at the current version or N-1 (Servers list, `agentVersion`); fix `outdated` ones first                                                    |

Downtime: the web UI, API and agent gateway are stopped from the dump until the new API is healthy (dump
time + image start + `migrate deploy`). In the P8-T02 lab with a small database the whole `upgrade.sh`
took 13 s and `rollback.sh` 8 s; plan for minutes on a large database (the dump and restore scale with
its size). Agents keep running their workloads and reconnect by themselves (within one heartbeat in the
lab); heartbeats during the window are simply missing.

## 3. Upgrade the Center

### 3.1 Get the bundle of the target version

Either download and verify it yourself (any directory; the GitHub release of `<new>` is
`https://github.com/pepcompat/p-panel/releases/download/v<new>/`):

```bash
base=https://github.com/pepcompat/p-panel/releases/download/v<new>
curl -fsSLO "$base/ppanel-center-<new>.tar.gz" -O "$base/SHA256SUMS"
curl -fsSLO "$base/SHA256SUMS.sig" -O "$base/ppanel-release.pub"   # signed releases only
sha256sum -c --ignore-missing SHA256SUMS
openssl pkeyutl -verify -pubin -inkey ppanel-release.pub -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig
tar xzf ppanel-center-<new>.tar.gz && cd ppanel-center-<new>
```

Compare `ppanel-release.pub` with a copy you obtained over a trusted channel: a key downloaded next to the
signature proves nothing on its own.

Or run the **new** release's `get-ppanel.sh` without install options:
`sudo bash get-ppanel.sh --version <new>`. It downloads and verifies the same files, unpacks the bundle to
`/opt/ppanel-installer/ppanel-center-<new>` and then hands over to that bundle's `install.sh`. On a host that
already has a Center, `install.sh` stops before touching anything with
`pPanel <installed> is installed in /opt/ppanel; use upgrade.sh <new> to change versions` (exit code 1): that
error is expected here, and the verified bundle stays in place. Then
`cd /opt/ppanel-installer/ppanel-center-<new>`. (`get-ppanel.sh --dry-run` is not a substitute: it unpacks into a
temporary directory that is removed when it exits.)

### 3.2 Run upgrade.sh

```bash
# on the Center host, as root, inside the unpacked bundle of <new>
sudo ./upgrade.sh <new>                               # images from the registry (PPANEL_IMAGE_PREFIX)
sudo ./upgrade.sh <new> --images-dir /path/to/images  # offline: docker load the *.tar first
sudo ./upgrade.sh <new> --with-mcp                    # also enable the MCP server (0.9.0+), see §0
```

Run it **from the unpacked bundle of the target version** (its `VERSION` must equal `<new>`): that is
where the new `compose.yml`, `Caddyfile`, `env.template` and scripts come from. What it does, in order:

1. **Pre-flight (read-only):** root, `/opt/ppanel/.env` present, bundle version = target, PostgreSQL
   running, running Center version = `PPANEL_VERSION` in `.env` (`GET /api/v1/version`; Centers older
   than 0.8.0 have no `/version`, so it falls back to `/api/v1/health` and `.env`), target > installed
   (downgrades refused), `prisma migrate status` of the **current** image is clean (no pending or failed
   migration), master key present (fingerprint printed), disk space for the dump.
2. **New images:** `docker load` from `--images-dir`, else `docker pull`; each image's
   `org.opencontainers.image.version` label must equal the target. A missing tag or an image of another
   release stops here — **nothing has changed, the old version is still serving**. With MCP enabled (in
   `.env` or by `--with-mcp`) the same applies to `ppanel-mcp:<new>`.
3. **Maintenance:** `docker compose stop api web` (and `mcp` when it runs; the proxy keeps answering 502),
   then the pre-upgrade
   dump `backups/pre-upgrade-<from>-<to>-<ts>.sql.gz` (`backup-center.sh dump`, plain SQL, gzip, 0600) and
   `…-<ts>.release.tar.gz` (0600: previous `compose.yml`, `Caddyfile`, `env.template`, `observability/`,
   `VERSION` and `.env` with the previous image pins). If the dump fails the old stack is restarted.
4. **New bundle files** are installed into `/opt/ppanel`; keys new in `env.template` are appended with
   their defaults (existing values are never changed).
5. **Pins:** `PPANEL_VERSION`, `PPANEL_API_IMAGE` / `PPANEL_WEB_IMAGE` (tag **and** digest) and the
   `*_IMAGE_ID`s in `.env`; with MCP also `PPANEL_ENABLE_MCP=1`, `PPANEL_MCP_IMAGE`/`_ID`, `mcp` in
   `COMPOSE_PROFILES` and (once) `PPANEL_MCP_SERVICE_SECRET`.
6. **Migrate:** `docker compose run --rm --no-deps api migrate` (= `prisma migrate deploy` with the new
   image).
7. **Start + verify:** `docker compose up -d --wait`; running image IDs = pins; `GET /api/v1/version`
   reports the target; `GET /api/v1/health` = 200.

Output on success: one JSON line (`{"upgraded":true,"from":…,"to":…,"schemaVersion":…,"dump":…,"mcp":…}`) and the
exact rollback command for this upgrade. **Copy that command into the change ticket.**

On failure after step 3 the script prints, for example:

```text
[upgrade] FAILED after the Center was stopped. Restore 0.7.0 exactly with:
  sudo /opt/ppanel/rollback.sh /opt/ppanel/backups/pre-upgrade-0.7.0-0.8.0-rc.1-20261124T101500Z.sql.gz 0.7.0
[upgrade] (or fix the cause and re-run: sudo …/upgrade.sh 0.8.0-rc.1 — it resumes migrate + start)
```

Re-running `upgrade.sh <installed version>` is a **no-op** when the stack is healthy and runs the pinned
images; when it is not (an interrupted upgrade), it resumes at migrate + start without a new dump.

## 4. Verify the Center

```bash
curl -fsS https://<domain>/api/v1/version   # version, commit, agentProtocol "1", minAgentVersion, schemaVersion
cd /opt/ppanel && docker compose ps         # all healthy (mcp too when enabled)
curl -fsS https://<domain>/.well-known/oauth-protected-resource/mcp   # MCP enabled: resource = https://<domain>/mcp
docker compose logs --since 10m api | grep -E '"level":"(error|fatal)"' || echo "no errors"
```

Then in the UI (or API): log in **with 2FA**; Servers — every agent back `online` within a heartbeat or two, none
`outdated` (agents N-1 are fine); open one application, the alert rules and the backup policies; run one
read-only job (inventory refresh). If anything is wrong, decide **now** whether to roll back (§7) — every
minute of use adds data that the rollback discards.

## 5. Upgrade the agents

Only after the Center is verified. Per host, **no re-enrollment** (the identity and mTLS certificate in
`/var/lib/ppanel-agent` are kept):

```bash
sudo bash install-agent.sh --version <new> [--pubkey ppanel-release.pub]        # from the GitHub release
sudo bash install-agent.sh --from-dir /path/to/release --pubkey ppanel-release.pub  # offline
```

The script verifies the checksum (always) and the signature (when a key is given or embedded), replaces
the binary and restarts `ppanel-agent.service`; it prints `already enrolled …; not re-enrolling`. Do a
canary host first (one `uat` server), check it is `online` with the new `agentVersion`, then the rest in
batches. Agents still on N-1 keep working, including mutating jobs (`docs/COMPATIBILITY.md` §2); finish
the fleet before the **next** Center upgrade, which will mark them `outdated`. No override is needed for N-1
agents: the default `minAgentVersion` is `<major>.<minor-1>.0-0`, so 0.8.0-rc.1 agents count as N-1 under a
0.9.x Center (P14-B-01 is fixed). If you set `PPANEL_MIN_AGENT_VERSION` in `.env` earlier as a workaround,
clear it (empty = default) and run `docker compose up -d --wait api proxy` in `/opt/ppanel`.

## 6. Rollback window

The rollback restores the pre-upgrade dump, so its cost grows with time:

| What is LOST on rollback (written after the dump)                                     | What is kept                                                    |
| ------------------------------------------------------------------------------------- | --------------------------------------------------------------- |
| users, role changes, 2FA enrolments, sessions/refresh tokens created after the dump   | everything that existed at the dump (same IDs, same content)    |
| servers enrolled after the dump (their agents then fail mTLS — re-enroll them)        | agents enrolled before: same identity, certificate, server ID   |
| jobs, deployments, builds, nginx revisions and approvals, audit events after the dump | workloads on the hosts (containers, nginx config) — not touched |
| backup runs / restores recorded after the dump (snapshots stay in restic, unindexed)  | restic repositories and their snapshots                         |
| alert rules, channels, incidents, settings changed after the dump                     | metrics/logs in Prometheus/Loki (outside the DB)                |
| 0.9: SSH credentials/grants, firewall policies, plugin and DB records, MCP clients    | rules/packages already applied on hosts (not touched)           |

Recommended window: **until the end of the maintenance window**, before users resume normal work. After
that, prefer a forward fix (patch release) over a rollback. `rollback.sh` always takes a safety dump of
the current database first (`backups/pre-rollback-<current>-<ts>.sql.gz`), so data written after the
upgrade can still be exported from it by hand if needed.

## 7. Roll back the Center

```bash
sudo /opt/ppanel/rollback.sh /opt/ppanel/backups/pre-upgrade-<from>-<to>-<ts>.sql.gz <from> [--images-dir DIR] [--yes]
```

1. **Checks (nothing changes yet):** dump is valid gzip with the pg_dump end marker; its schema version
   (last applied migration) is read from the dump; the `.release.tar.gz` next to it belongs to `<from>`
   and carries the **same master key** as `.env`; the previous images (`PPANEL_*_IMAGE` from the snapshot,
   else `<prefix>ppanel-{api,web}:<from>`) are present or pullable and labelled `<from>`. Without
   `--yes` it asks you to type the version.
2. **Safety dump** of the current database → `backups/pre-rollback-<current>-<ts>.sql.gz`.
3. **Stop api + web**, terminate remaining DB sessions.
4. **Restore** in one transaction: `DROP SCHEMA public CASCADE; CREATE SCHEMA public;` + the dump
   (`psql --single-transaction -v ON_ERROR_STOP=1`). The schema reset matters: `pg_dump --clean` only
   drops objects that exist in the dump, so tables added by the newer release's migrations would survive
   and break the next upgrade. A failing restore rolls back completely (database unchanged).
5. **Previous release files and pins:** `compose.yml`, `Caddyfile`, `env.template`, `observability/` from
   the snapshot; `PPANEL_VERSION`, image pins and IDs in `.env`; the MCP state (`PPANEL_ENABLE_MCP`,
   `COMPOSE_PROFILES`, `PPANEL_MCP_IMAGE`/`_ID`) of the snapshot. Rolling back to a release that did not run
   the MCP server (e.g. 0.8.0-rc.1) stops and removes the `mcp` container first; the start uses
   `--remove-orphans`. Other `.env` values (including `PPANEL_MCP_SERVICE_SECRET`) are kept.
6. **Start + verify:** `docker compose up -d --wait`; running image IDs = pins; the Center reports
   `<from>` (`/version`, or `/health` for pre-0.8 Centers, or the image label); schema = the dump's.

Agents: an agent already upgraded to `<to>` keeps working against the rolled-back Center (same protocol
major). Downgrade it with `install-agent.sh --version <from>` only if you want a uniform fleet. Agents
enrolled after the dump must be re-enrolled (their server rows are gone).

## 8. Troubleshooting

| Symptom                                                         | Meaning / action                                                                                                                      |
| --------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| `this bundle is 'X', not Y`                                     | you ran another release's `upgrade.sh`; unpack `ppanel-center-<Y>.tar.gz`                                                             |
| `cannot get image … nothing changed`                            | wrong version/prefix or no registry access; use `--images-dir`. The old Center is untouched                                           |
| `image … is labelled version 'X', expected Y … nothing changed` | the tag points at another build (retagged image, mirror mistake); fix the registry/tar                                                |
| `pending or failed migrations` in pre-flight                    | the **current** install is not clean — `docs/MIGRATION_RUNBOOK.md` §5 before upgrading                                                |
| `refusing to downgrade`                                         | use `rollback.sh` with the pre-upgrade dump                                                                                           |
| `database migration failed`                                     | run the printed `rollback.sh` command (restores the dump), then `docs/MIGRATION_RUNBOOK.md` §5 with the logs                          |
| `stack did not become healthy`                                  | `docker compose logs api` (config error? new required env key?) — fix and re-run `upgrade.sh <new>` (resumes), or roll back           |
| agents `outdated` after the upgrade                             | they are older than N-1 (`docs/COMPATIBILITY.md`); upgrade them (§5). Workloads keep running; only mutating jobs are refused (409)    |
| `PPANEL_MASTER_KEY differs …` in rollback                       | `.env` was edited or replaced; put back the escrowed key used when the dump was taken                                                 |
| 0.8.0-rc.1 agents `outdated` on 0.9.x                           | not expected (P14-B-01 is fixed): check `minAgentVersion` in `GET /api/v1/version` and clear any `PPANEL_MIN_AGENT_VERSION` in `.env` |
| `pPanel X is installed …; use upgrade.sh Y` from get-ppanel.sh  | expected on an existing Center: nothing changed; run `upgrade.sh Y` from `/opt/ppanel-installer/ppanel-center-Y` (§3.1)               |
| `cannot get image …ppanel-mcp…` with `--with-mcp`               | the MCP image was not loaded/pushed; copy `images/ppanel-mcp-<v>.tar` to `--images-dir`. Nothing changed                              |
| `mcp` unhealthy / `/mcp` answers 502                            | `docker compose logs mcp`: missing `PPANEL_MCP_SERVICE_SECRET` (re-run `install.sh --with-mcp`) or the API is not healthy             |

## 9. Lab substitute (P8-T02)

`python3 -I scripts/lab/e2e_p8_upgrade.py --worktree <dir outside the repo> --out docs/evidence/<date>/p8-t02-upgrade.json`
(needs `dist-release/<VERSION>` from `scripts/release/build.sh --save-images --sign-key …`). It builds
`0.7.0` from `aa92403` in a temporary git worktree with the minimal packaging patch — the P8 Dockerfiles
and entrypoint, `.dockerignore`, `prisma` moved to runtime dependencies (package.json + lockfile), the
Next.js standalone flag and a public `GET /api/v1/health` (status, db, version) — and removes the worktree.
`0.7.0` has no `/version`, so it is installed with the `0.8.0-rc.1` bundle's `install.sh --version 0.7.0
--no-start` followed by `docker compose up -d --wait`. It then covers: data with 2FA users, an imported
nginx application, an alert rule + channel, a backup repository + policies + run records; forced failures
(missing tag, mislabelled image) stopping before any change; the upgrade with checksums of 16 tables and 8
API listings unchanged; 2FA login; 0.7.0 agents reconnecting and not outdated; a mutating job on a 0.7.0
agent; re-run no-op; downgrade refusal; an agent upgrade without re-enrollment; the mixed fleet (and
`PPANEL_MIN_AGENT_VERSION` forcing `AGENT_OUTDATED`); and the rollback restoring the pre-upgrade snapshot
exactly while discarding post-upgrade writes. Differences from a real host: `docs/INSTALL.md` §11.

## 10. Lab substitute (P14-06, 0.8.0-rc.1 → 0.9.0-rc.1)

`python3 -I scripts/lab/e2e_p14_upgrade.py --worktree <dir outside the repo> --out docs/evidence/<date>/certification/p8-upgrade.json`
(or `--old-dist <dir>` with an existing 0.8.0-rc.1 build). It builds `v0.8.0-rc.1` with **that tag's own**
`scripts/release/build.sh` in a temporary git worktree (removed afterwards), installs it with its own bundle,
seeds the same data as P8-T02 (2FA users, imported nginx application, alert rule + channel, backup repository +
policies + run), forces two failures that must change nothing (missing api/web tag; `--with-mcp` without the
MCP image), upgrades with `upgrade.sh 0.9.0-rc.1 --with-mcp`, checks the five P9–P13 migrations and their
tables, the 16 key-table checksums and 8 API listings, 2FA login, agent reconnection, the agent-version policy
(if the build still flags 0.8.0-rc.1 agents outdated it records P14-B-01 and applies a
`PPANEL_MIN_AGENT_VERSION` override), a mutating job on a 0.8.0-rc.1 agent, the MCP smoke on the
upgraded Center (metadata, client_credentials, initialize, tools/list, tools/call), re-run no-op, downgrade
refusal, an agent upgrade without re-enrollment, and finally `rollback.sh` back to 0.8.0-rc.1: database equal to
the pre-upgrade snapshot (P9–P13 tables gone), MCP container removed and route gone, 2FA login, both agents
online.
