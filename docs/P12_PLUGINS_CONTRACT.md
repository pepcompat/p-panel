# P12 contract — trusted plugin catalog, runtimes and database operations

Brief §P12 + §13.1 items 1, 5, 7 + design §10.5 / D8. Every P12 workstream codes against this file; changes go
through the lead. All routes under `/api/v1`, COMPATTANA envelopes, camelCase bodies, snake_case filter fields.
**Gate: only verified adapters appear as installable; failed installs report their state and recovery
instructions. Lab only — never install packages on, or create databases on, a production host.**

## 0. Principles

1. **Manifests are data, adapters are code.** A plugin manifest declares metadata, versions, options, OS support,
   ports, dependencies, conflicts and risk. It **never contains commands**. Every action runs a **built-in agent
   adapter** (Go, compiled into the agent) selected by `adapter` id. A manifest naming an adapter the agent doesn't
   have is not installable.
2. **Signed and trusted.** Manifests are ed25519-signed. The Center loads them from `PPANEL_CATALOG_DIR` and
   verifies each one against `PPANEL_CATALOG_TRUSTED_KEYS` (comma list of base64 ed25519 public keys). An
   unsigned, badly signed or untrusted manifest is listed as `untrusted` and never installable. No key is
   committed; the lab generates one at run time. Production signing is BLOCKED until the maintainer's key exists,
   like the release key.
3. **Trusted sources only.** Packages come from the Ubuntu archive (candidate origin checked with `apt-cache
policy`; a third-party candidate → `UNTRUSTED_SOURCE`). Node.js app-scoped runtimes come from `nodejs.org/dist`
   tarballs whose sha256 per version and architecture is pinned in the signed manifest.
4. **No shell, no free text.** Options are typed and enumerated by the manifest; package names come from the
   adapter's own allowlist; every command is an exec argv (no `sh -c`), with `--` before positional args and
   `DEBIAN_FRONTEND=noninteractive`. Secrets (DB passwords) go through stdin or files with mode 0600, never argv.
5. **Honest status.** Every catalog entry has `support: 'verified' | 'unsupported'`. The UI shows unsupported
   entries, but they are not installable. Failed installs end in a named state with recovery instructions.

## 1. Catalog and manifest (P12-01)

`catalog/plugins/<id>.json` (source, in repo) → `scripts/catalog/sign.mjs --key <file> --out <dir>` writes
`<id>.json` + `<id>.json.sig` (base64 ed25519 over the canonical JSON bytes) into the catalog dir.

```ts
PluginManifest = {
  schemaVersion: 1,
  id: string;                     // ^[a-z][a-z0-9-]{1,40}$
  name: string; summary: string; description: string;
  category: 'security'|'web'|'runtimes'|'databases'|'containers'|'networking'|'monitoring'|'backups'|'utilities';
  publisher: string;              // e.g. 'ppanel'
  support: 'verified' | 'unsupported';
  adapter: string | null;         // built-in adapter id; null for unsupported entries
  scope: 'host' | 'app';          // host-wide package vs app-scoped runtime
  os: [{ id: 'ubuntu', versions: ['24.04'], arch: ['amd64','arm64'] }];
  versions: [{ id: string, default?: boolean, artifacts?: { [arch]: { url, sha256 } } }];
  options: [{ key, type: 'enum'|'boolean'|'port'|'string', values?, default?, pattern? }];  // all validated
  ports: [{ port: number, proto: 'tcp'|'udp', bind: 'localhost'|'private'|'any', optionKey?: string }];
  dependsOn: string[];            // other manifest ids
  conflicts: { packages: string[], plugins: string[] };
  services: string[];             // systemd units the adapter manages
  risk: 'low'|'medium'|'high';
  actions: ('install'|'verify'|'restart'|'uninstall'|'update')[];
  verification: string;           // human text: what verify checks
  rollback: string;               // human text: what a failed install undoes
}
```

- **Verified adapters (P12-03):** `fail2ban`, `docker-engine` (docker.io + docker-compose-v2), `nodejs-system`
  (archive nodejs, host-wide), `nodejs-app` (app-scoped tarball runtime under `/opt/ppanel/runtimes/node/<ver>`),
  `php-fpm` (php8.3-fpm + an extension allowlist), `postgresql` (postgresql-16, bound to localhost or private IP
  only).
- **Listed, unsupported:** UFW (firewall is P11), Nginx, Apache, Python, Composer, Git, MySQL/MariaDB, Redis,
  MongoDB, Certbot, Cron manager, systemd service manager, log viewer.
- Center: `GET /plugins` (`fleet.read`): `[{ manifest summary, support, trust: 'trusted'|'untrusted', trustError?,
installable (= trusted && verified && adapter), installedOn: n }]`. `GET /plugins/:id` returns the full manifest,
  trust and per-server state. `POST /plugins/reload` (`plugins.install`, step-up) rescans the catalog dir. The
  agent reports its built-in adapter ids in facts (`adapters: ['fail2ban', …]`). A server whose agent lacks the
  adapter gets `ADAPTER_MISSING` at preflight.

## 2. Plans, preflight and jobs (P12-02)

- `POST /plugins/:id/plans { serverIds, versionId?, options }` (`plugins.install`) → per target: preflight via
  agent job `plugin.preflight` (read-only), then a plan with `planHash`. 201 `{ planId, status, targets: [{
serverId, preflight: { ok, findings: [{ code, severity, message, detail }] }, actions: [human-readable steps] }],
approvalRequired }`.
- Preflight finding codes (agent + Center): blocking — `UNSUPPORTED_OS` (os id, version or arch not in the
  manifest), `ADAPTER_MISSING`, `UNTRUSTED_SOURCE`, `PACKAGE_CONFLICT` (a conflicting package or plugin is
  installed), `PORT_IN_USE` (manifest port already bound by another process), `DISK_LOW` (< 1 GiB free on `/`
  or `/var`), `DEPENDENCY_MISSING` (a `dependsOn` plugin isn't installed), `ALREADY_INSTALLED` (same version);
  warning — `SERVICE_EXISTS` (a unit with the same name exists and isn't from the package), `PUBLIC_BIND`
  (`bind: any` chosen).
- `POST /plugin-plans/:id/approve` (`approvals.decide`, step-up, approver ≠ creator, plan-hash compare-and-set) —
  required when any target is production or the manifest risk is `high`.
- `POST /plugin-plans/:id/execute` (`plugins.install`, step-up for production) → one `PluginOperation` per target,
  agent job `plugin.install` (or `plugin.uninstall` / `plugin.update` / `plugin.restart`, same flow).
- Agent jobs (typed, allowlisted): `plugin.preflight`, `plugin.install`, `plugin.verify`, `plugin.restart`,
  `plugin.uninstall`, `plugin.update`. Params `{ operationId, pluginId, adapter, versionId, options (validated
again by the adapter), artifacts? (url + sha256 from the signed manifest) }`. The agent re-validates everything
  and never trusts the Center for package names.
- Install flow on the agent: record the dpkg pre-state (installed packages) → preflight again → install → start
  services → verify → result. If verify fails, roll back: purge **only the packages this operation newly
  installed** and stop its services, then report. Result `{ status: 'installed'|'rolled_back'|
'requires_manual_recovery', version, packagesInstalled[], services: [{ unit, active }], verify: { ok, checks:
[{ name, ok, detail }] }, recovery?: string[] }`. `requires_manual_recovery` is used when the rollback itself
  fails, with concrete steps (e.g. `apt-get -f install`, `dpkg --configure -a`, the packages to purge).
- **Privilege separation:** when the agent runs under systemd, package and service operations run as a transient
  unit: `systemd-run --wait --pipe --collect --unit=ppanel-plugin-<operationId> -- <agent> adapter-exec --params
<0600 file>`, so the sandboxed agent unit stays read-only. Otherwise the agent runs `adapter-exec` directly.
- `PluginInstallation` state: `installing | installed | verify_failed | rolled_back | requires_manual_recovery |
uninstalling | uninstalled | failed`. `GET /servers/:id/plugins` and `GET /plugins/:id` show it with the last
  operation, verification checks and recovery text. Drift: the agent's `plugins` fact lists packages and service
  state per installed plugin; package missing or service inactive → `drift: true`.

## 3. Runtimes (P12-04)

- Agent facts `runtimes`: `php: [{ version, fpm: { unit, active, pools: [name] }, extensions: [] }]`, `node: [{
version, path, scope: 'system'|'app' }]`, `python: [{ version, path }]` (inventory only), `docker: { engine,
compose, active }`.
- `GET /servers/:id/runtimes` (`fleet.read`): inventory, which plugin manages each runtime, and app bindings.
- **Host-wide vs app-scoped:** a host-wide change (install/update/remove `nodejs-system`, `php-fpm`) shows every
  application on the server that may use it (impact list) and needs approval in production. An app-scoped runtime
  (`nodejs-app`) is installed side by side under `/opt/ppanel/runtimes/node/<version>` and never touches the host's
  `node`.
- `RuntimeBinding`: `POST /applications/:id/runtime-binding { runtime: 'node', version, scope: 'app'|'system' }`
  (`apps.deploy`) records which runtime an app uses (metadata for deploys and impact). Changing a binding never
  changes the host. Removing a runtime that is bound → 409 `RUNTIME_IN_USE`.

## 4. Databases (P12-05)

- `DatabaseInstance` (`database_instances`): `id, server_id, engine ('postgresql'), version, plugin_installation_id,
port, bind ('localhost'|'private'), status, created_at`. Created when the `postgresql` adapter installs.
- `ManagedDatabase` (`managed_databases`): `id, instance_id, name, owner_role, credential_ref_id, status
('creating'|'ready'|'failed'|'dropping'|'dropped'), backup_policy_id?, created_by, created_at`.
- `DatabaseCredentialRef` (`database_credential_refs`): `id, role, secret_enc (AES-256-GCM under
PPANEL_MASTER_KEY), rotated_at`. The password is generated by the Center and **never returned by any API**.
  It goes to the agent only inside the job params of `db.postgres.create` / `rotate`, which are redacted in
  job storage and logs. Apps get it through the existing P4 secret-reference mechanism (env var reference), not
  as plain text.
- Agent jobs: `db.postgres.status` (read-only: databases, roles, grants, service state, listen addresses),
  `db.postgres.create { database, role, password (stdin) }` (names `^[a-z][a-z0-9_]{0,62}$`; grants limited to
  that database; `CREATEDB`/`SUPERUSER` never granted), `db.postgres.rotate`, `db.postgres.drop` (production:
  approval + step-up).
- **No public DB port:** install renders `listen_addresses` = `localhost` (default) or the server's private IPv4
  (option `bind: private`). `bind: any` is not offered. After install, verify checks with `ss` that PostgreSQL
  doesn't listen on `0.0.0.0`, `::` or a public address → else `verify_failed` (and rollback).
- Backups: `POST /managed-databases/:id/backup-policy` creates a P6 backup policy with a `postgres` target that
  uses the credential ref (the agent reads the password the same way as the existing P6 postgres target). Restore
  tests use the existing P6 isolated (`scratch`) restore, never `in_place` from this screen.
- Routes: `GET /servers/:id/databases`, `GET/POST /database-instances/:id/databases`,
  `POST /managed-databases/:id/rotate|drop|backup-policy`. Writes `db.manage`; production create/drop/rotate need
  approval + step-up.

## 5. Security, audit, errors

- Audit (metadata only, never secrets): `plugin.catalog.reload`, `plugin.plan.create|approve|execute`,
  `plugin.install|uninstall|update|restart.succeeded|failed|rolled_back`, `runtime.binding.set`,
  `database.create|rotate|drop`, `database.backup_policy.create`.
- Errors: `PLUGIN_UNTRUSTED`, `PLUGIN_UNSUPPORTED`, `ADAPTER_MISSING`, `UNSUPPORTED_OS`, `UNTRUSTED_SOURCE`,
  `PACKAGE_CONFLICT`, `PORT_IN_USE`, `DISK_LOW`, `DEPENDENCY_MISSING`, `ALREADY_INSTALLED`, `PREFLIGHT_FAILED`,
  `VERIFY_FAILED`, `REQUIRES_MANUAL_RECOVERY`, `RUNTIME_IN_USE`, `INVALID_OPTION`, `PLAN_STALE`,
  `SELF_APPROVAL_FORBIDDEN`.

## 6. Lab (P12-T1..T4)

- Profile `p12`: `lab-node-p1` (Ubuntu 24.04, systemd PID 1, `privileged: true`, LAB ONLY, like the P8 `ubuntu`
  nodes; the agent runs as a systemd unit installed the way `install-agent.sh` does it, including the P11 firewall
  drop-in) and `lab-node-p2` (Debian 12, no systemd needed: only for `UNSUPPORTED_OS`). Both on `labnet`. Packages
  come from the live Ubuntu/Debian archives at run time (record versions). node-a/b/s/f1/f2 untouched.
  `scripts/lab/p12-plugins.sh up|down|status|reset`.
- Center for the E2E: `PPANEL_CATALOG_DIR` = a temp dir signed at run time with a generated key,
  `PPANEL_CATALOG_TRUSTED_KEYS` = its public key.
- `scripts/lab/e2e_p12.py` (stdlib only):
  - **T1** Fail2ban: plan → preflight ok → execute → installed; verify (service active, `fail2ban-client ping`
    → pong, sshd jail present) → restart → active again. Catalog shows unsupported entries as not installable;
    a manifest with a broken signature is `untrusted`.
  - **T2** safe failures: Debian node → `UNSUPPORTED_OS` (nothing installed); a listener already on 5432 →
    PostgreSQL `PORT_IN_USE`; `docker-engine` with a conflicting package pre-installed (e.g. `podman-docker`) →
    `PACKAGE_CONFLICT`; a forced verify failure (e.g. fail2ban with an option that fails verification, or the
    adapter's test hook enabled only in the lab agent config) → `rolled_back` with the dpkg state restored, and
    recovery text present.
  - **T3** injection: options and names like `"; rm -rf /"`, `$(id)`, `--config=…`, newlines, package names via
    options, a manifest whose `adapter` is unknown, an artifact URL off the trust list, and a sha256 mismatch on a
    Node tarball → rejected at the API (422) or the agent (`INVALID_OPTION` / `UNTRUSTED_SOURCE`), and nothing
    executes (checked with the dpkg log and a canary file).
  - **T4** PostgreSQL: install (bind localhost) → `ss` shows no public listener → create database + role (password
    never in any API response or job record) → backup policy → backup run → isolated scratch restore with
    verification ok → the restored data matches.
  - Runtimes: install `nodejs-app` 22.x side by side with `nodejs-system`; `node -v` of the host unchanged; app
    binding recorded; removing a bound runtime → 409 `RUNTIME_IN_USE`.
  - Evidence `docs/evidence/<date>/p12-*.json`.

## 7. Ownership

| Workstream  | Owns                                                                                                                                                      |
| ----------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Agent + lab | `apps/agent/**`, `infra/lab/**`, `infra/compose/lab.yml`, `scripts/lab/p12-plugins.sh`, `scripts/lab/e2e_p12.py`, `docs/AGENT_PROTOCOL.md` (P12 section)  |
| API         | `apps/api/**`, `packages/shared-contracts/**`, `catalog/**`, `scripts/catalog/**`, `tests/security/**` (P12 cases), `docs/API_CONTRACTS.md` (P12 section) |
| Web         | `apps/web/**` (Plugins & Software, Runtimes, Databases pages, server tabs, install wizard, mocks, EN/TH)                                                  |
| Lead        | this file, `docs/PLUGIN_SPEC.md`, `docs/RUNTIME_ADAPTERS.md`, `docs/guides/plugins.md`, `docs/IMPLEMENTATION_STATUS.md`, `docs/TEST_REPORT.md`            |

## 8. As built (deviations agreed by the lead)

- **Warnings are acknowledged server-side:** `POST /plugin-plans/:id/execute { planHash?, acknowledgedWarnings }`;
  a warning finding code not listed → 422 `RISK_NOT_ACKNOWLEDGED`. A plan with any blocking target is blocked as a
  whole (no partial execute); plans expire after 1 hour (`PLAN_STALE`). Restart / verify / uninstall plans only
  check OS, adapter and "installed".
- **Additional routes:** `GET /database-operations/:id`, `POST /database-operations/:id/approve` (production
  database approvals); `GET /plugins` items carry `os` and `attentionOn`; `GET /plugins/:id` carries open `plans`;
  managed database rows carry `lastBackup`.
- **Database password:** stored `[REDACTED]` in `jobs.params`; the value is encrypted in `jobs.secret_params_enc`,
  placed only into the agent's task grant and cleared when the job finishes. The agent sends PostgreSQL a
  SCRAM-SHA-256 verifier (via stdin), so the plaintext never reaches argv, psql or the server log. Objects pPanel
  creates carry the comment `ppanel:managed`; rotate/drop refuse anything else. Optional `applicationId` + `envKey`
  on create writes the password into that app's P4 secrets.
- **Managed-database backups** use a P6 target variant `{ type: 'postgres', source: 'managed_database',
credentialRefId, host, port, database, user, passwordSecretKey }` on the existing Docker-helper path (so the
  server needs Docker Engine — installable through the `docker-engine` plugin). Restore tests go through
  `POST /backup-runs/:id/verify { level: 'restore_test' }` into the isolated scratch container; a direct
  `/restores` call for a managed-database snapshot is refused. Default scratch image: `postgres:16-alpine` pinned by
  digest.
- **Node.js tarballs** are `.tar.xz` (Node 22.23.5 and 20.20.2, x64 + arm64, sha256 pinned): the agent decompresses
  with the host's `xz` (argv only) and extracts the tar itself with traversal/symlink checks; no `xz` →
  `DEPENDENCY_MISSING`.
- **Version ids:** `archive` for archive packages, `16` for PostgreSQL, `8.3` for PHP. Runtime bindings also accept
  `runtime: 'php'`. Extra codes: `NOT_INSTALLED`, `OPERATION_IN_PROGRESS`, `PLUGIN_STATE_INVALID`,
  `DATABASE_IN_USE`.
- **Lab hook:** `plugins.environment: lab` + `labTestHooks.forceVerifyFailure` in the agent config; refused outside
  `lab`, affects install/update only.
- The P11 firewall drop-in example now uses `ReadWritePaths=-/etc/ufw -/run/xtables.lock` (the agent unit failed to
  start on hosts without UFW).
