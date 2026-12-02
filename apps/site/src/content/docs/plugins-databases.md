---
title: Plugins, runtimes and databases
description: Install signed catalog software through built-in adapters with preflight and rollback, see runtimes per server, and manage PostgreSQL databases with backups.
section: Using pPanel
order: 130
---

pPanel installs software on your servers from a **signed catalog**. Each catalog entry is data (a manifest); the
install itself runs an adapter compiled into the agent, with typed options only. pPanel never runs downloaded
scripts. On top of the PostgreSQL plugin you can create and manage databases, with passwords pPanel never shows
and backups through [Backups and restore](/docs/backups).

## Who can do what

| Task                                                 | Permission                                            | Built-in roles                      |
| ---------------------------------------------------- | ----------------------------------------------------- | ----------------------------------- |
| See catalog, installations, runtimes, databases      | `fleet.read`                                          | all four                            |
| Plan and run installs, updates, restarts, uninstalls | `plugins.install` on every target (2FA on production) | Platform Owner, Ops Admin           |
| Approve a plugin plan                                | `approvals.decide` on every target + 2FA              | Platform Owner, Ops Admin           |
| Bind an application to a runtime                     | `apps.deploy` on the app's server                     | Platform Owner, Ops Admin, Deployer |
| Create, rotate, drop databases                       | `db.manage` (production: 2FA and approval)            | Platform Owner, Ops Admin           |
| Create a database backup policy                      | `db.manage` + `backups.create`                        | Platform Owner, Ops Admin           |

## Built-in adapters

| Adapter         | Scope      | Installs                                                                 |
| --------------- | ---------- | ------------------------------------------------------------------------ |
| `fail2ban`      | host-wide  | `fail2ban`                                                               |
| `docker-engine` | host-wide  | `docker.io`, `docker-compose-v2`                                         |
| `nodejs-system` | host-wide  | `nodejs` from the Ubuntu archive                                         |
| `nodejs-app`    | app-scoped | Node.js tarball (sha256 pinned) in `/opt/ppanel/runtimes/node/<version>` |
| `php-fpm`       | host-wide  | `php8.3-fpm` and extensions from an allowlist                            |
| `postgresql`    | host-wide  | `postgresql-16`, listening only on localhost or the private IPv4         |

Packages come from the Ubuntu archive. Package names come from the adapter, never from the Center or a user.

## 1. Browse the catalog

Open **Plugins & Software** in the sidebar. Each card shows:

- support: **verified adapter** can be installed; **unsupported** is listed only;
- trust: **signed · trusted**, or **untrusted** when the manifest's signature is missing, invalid or from an unknown
  key (untrusted entries cannot be installed);
- risk, supported OS and architecture, **host-wide** or **app-scoped**;
- how many servers it is installed on.

The catalog is read from a directory on the Center and verified against the keys the operator trusts. **Reload
catalog…** re-reads it (2FA). See [Install options](/docs/install-options).

## 2. Install a plugin

Open a plugin and click **Install**. The wizard steps are **Targets → Version & options → Preflight → Full plan →
Approval → Run → Verification**.

1. **Targets**: choose the servers.
2. **Version & options**: only the choices the manifest allows.
3. **Preflight**: each server is checked. A blocking finding blocks the whole plan:

   | Finding              | Meaning                                             |
   | -------------------- | --------------------------------------------------- |
   | `UNSUPPORTED_OS`     | Wrong distribution, version or architecture         |
   | `ADAPTER_MISSING`    | The agent does not have this adapter                |
   | `PORT_IN_USE`        | Another process already uses the plugin's port      |
   | `PACKAGE_CONFLICT`   | A conflicting package or plugin is installed        |
   | `UNTRUSTED_SOURCE`   | The package would come from a non-Ubuntu repository |
   | `DISK_LOW`           | Less than 1 GiB free                                |
   | `DEPENDENCY_MISSING` | Install the required plugin first                   |
   | `ALREADY_INSTALLED`  | That version is already there                       |

   Warnings such as `PUBLIC_BIND` or `SERVICE_EXISTS` must be acknowledged before the plan can run.

4. **Full plan**: the exact actions per server. Host-wide runtime changes also list the applications that may be
   affected.
5. **Approval**: production servers and high-risk plugins need another person to **Approve…** the plan with 2FA.
   You cannot approve your own plan.
6. **Run**: confirm, with 2FA on production. Watch each server's operation and then its verification checks.

| Result                   | What happened                                                                                |
| ------------------------ | -------------------------------------------------------------------------------------------- |
| installed                | Verification passed                                                                          |
| rolled back              | Verification failed; pPanel removed only what it had just installed, the server is as it was |
| verification failed      | Installed, but a check failed; see the checks                                                |
| manual recovery required | The rollback failed too; follow the listed steps on the server                               |

A plan expires after 1 hour, or as soon as the catalog entry or the server's installation state changes
(`PLAN_STALE`). Create a new one.

Installed plugins can be verified, restarted, updated or uninstalled from the plugin page or the server's
**Software** tab. A stopped service or a removed package shows as drift.

## 3. Runtimes

**Runtimes** in the sidebar (and a server's **Runtimes** tab) lists what each server has: PHP versions with their
FPM pools and extensions, Node.js (system and app-scoped versions), Python, and Docker Engine and Compose.

- **Host-wide** runtimes (system Node.js, PHP-FPM) affect every app on the server.
- **App-scoped** Node.js versions live side by side under `/opt/ppanel/runtimes/node/` and never change the
  server's `node`.

Under **Runtime bindings**, record which runtime each application uses. A binding is metadata for deploys and
impact lists; it never changes the host. A runtime that an app is bound to cannot be uninstalled
(`RUNTIME_IN_USE`).

## 4. Databases

Install the **PostgreSQL** plugin first. It listens only on localhost or the server's private address, never
publicly. Then open **Databases** (or the server's **Databases** tab):

- **+ Create database**: name it, optionally link an application and the environment variable that should hold the
  password. pPanel creates the database and an owner role limited to it (never `SUPERUSER` or `CREATEDB`). The
  password is generated, stored encrypted, and never shown; a linked app receives it as a secret.
- **Rotate…** changes the password and updates the linked app's secret.
- **Drop…** deletes the database (type its name to confirm). Its backup policy is disabled.
- **Backup policy…** creates a backup policy for this database. Test restores always go to an isolated scratch
  database; restoring a managed database in place from this screen is not possible.

On production, create, rotate and drop need 2FA and another person's approval on the **Databases** page.

> **Warning** A database without a backup policy is gone once dropped.

## Common errors

| Error                       | Meaning and fix                                                     |
| --------------------------- | ------------------------------------------------------------------- |
| 422 `PLUGIN_UNTRUSTED`      | The manifest is not signed by a trusted key; it cannot be installed |
| 422 `PLUGIN_UNSUPPORTED`    | The entry is listed only                                            |
| 422 `INVALID_OPTION`        | An option value is not allowed by the manifest                      |
| 422 `PREFLIGHT_FAILED`      | A target is blocked; see its findings                               |
| 422 `RISK_NOT_ACKNOWLEDGED` | Acknowledge the listed warnings                                     |
| 409 `APPROVAL_REQUIRED`     | Production or high-risk plan: get it approved first                 |
| 409 `PLAN_STALE`            | The plan is older than 1 h or something changed; create a new plan  |
| 409 `RUNTIME_IN_USE`        | An application is bound to this runtime; change the binding first   |
| 409 `DATABASE_IN_USE`       | Drop the managed databases before uninstalling PostgreSQL           |
| 409 `AGENT_OUTDATED`        | Upgrade the agent                                                   |

## Limitations

- Lab-verified on Ubuntu 24.04 containers with systemd, not on real VMs.
- Only built-in, verified adapters can be installed; third-party catalogs are not supported.
- A rollback removes only packages the install just added; anything else is reported as manual recovery.
- A production Center trusts only catalog keys the operator adds. Without a trusted key every entry shows as
  untrusted.
- Database backups use the Docker helper path, so the server needs Docker Engine (installable with the
  `docker-engine` plugin).

## API

Paths are relative to `/api/v1`.

```http
GET  /plugins
POST /plugins/:id/plans                    { "serverIds": ["…"], "action": "install", "versionId": "16", "options": {} }
GET  /plugin-plans/:id
POST /plugin-plans/:id/approve             X-Step-Up: <token>   { "planHash": "…" }
POST /plugin-plans/:id/execute             X-Step-Up (production)   { "planHash": "…", "acknowledgedWarnings": [] }
GET  /servers/:id/runtimes
POST /applications/:id/runtime-binding     { "runtime": "node", "version": "22.23.5", "scope": "app" }
POST /database-instances/:id/databases     { "name": "shop", "applicationId": "…", "envKey": "DATABASE_PASSWORD" }
POST /managed-databases/:id/rotate
POST /managed-databases/:id/drop           { "confirm": "shop" }
POST /managed-databases/:id/backup-policy  { "repositoryId": "…", "schedule": { "cron": "0 3 * * *", "timezone": "UTC" } }
POST /database-operations/:id/approve      X-Step-Up: <token>
```
