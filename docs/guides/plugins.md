# Plugins, runtimes and databases

Covers P12: the software catalog, installing and removing plugins, runtimes and PostgreSQL databases. Spec:
[PLUGIN_SPEC.md](../PLUGIN_SPEC.md); adapters: [RUNTIME_ADAPTERS.md](../RUNTIME_ADAPTERS.md).

**Ground rule:** pPanel installs only signed catalog entries through adapters built into the agent. It never runs
downloaded scripts.

## 1. Catalog

**Plugins & Software** lists every entry by category. Each card shows:

- support: **verified** can be installed; **unsupported** is listed only;
- trust: a manifest with a bad or unknown signature shows **untrusted** and can't be installed;
- risk, supported OS and architecture, and whether it is host-wide or app-scoped;
- how many servers it is installed on.

## 2. Install

1. **Targets**: choose servers.
2. **Version and options**: only the choices the manifest allows.
3. **Preflight**: each server is checked. A red finding stops that server:

   | Finding              | Meaning                                             |
   | -------------------- | --------------------------------------------------- |
   | `UNSUPPORTED_OS`     | wrong distribution, version or architecture         |
   | `PORT_IN_USE`        | another process already uses the plugin's port      |
   | `PACKAGE_CONFLICT`   | a conflicting package or plugin is installed        |
   | `UNTRUSTED_SOURCE`   | the package would come from a non-Ubuntu repository |
   | `DISK_LOW`           | less than 1 GiB free                                |
   | `DEPENDENCY_MISSING` | install the required plugin first                   |
   | `ALREADY_INSTALLED`  | that version is already there                       |

4. **Plan**: the exact actions per server. Host-wide runtime changes also list the applications that may be
   affected.
5. **Approval**: production servers and high-risk plugins need another person's approval with 2FA. You can't
   approve your own plan.
6. **Run**: watch each server's operation, then its verification checks.

| Result                       | What happened                                                                                    |
| ---------------------------- | ------------------------------------------------------------------------------------------------ |
| **Installed**                | verification passed                                                                              |
| **Rolled back**              | verification failed; pPanel removed only what it had just installed, and the server is as it was |
| **Manual recovery required** | the rollback failed too; follow the listed steps on the server                                   |

Installed plugins can be verified, restarted, updated or uninstalled from the plugin page or **Server →
Software**. A stopped service or a removed package shows as drift.

## 3. Runtimes

**Runtimes** and **Server → Runtimes** list the runtimes found on each server:

- PHP versions with their FPM pools and extensions;
- Node.js, split into the system version and app-scoped versions;
- Python;
- Docker Engine and Compose.

- **Host-wide** runtimes (system Node.js, PHP-FPM) affect every app on the server.
- **App-scoped** Node.js versions live side by side under `/opt/ppanel/runtimes/node/` and don't change the
  server's `node`.

Bind an application to a runtime under **Runtime bindings** on the **Runtimes** page (pick the server) or on
**Server → Runtimes**: **Change…** on the application's row offers the Node.js versions found on that server
(system or app-scoped) and its PHP versions (host-wide only). It needs `apps.deploy`
(`POST /applications/:id/runtime-binding { runtime, version, scope }`). A binding is metadata for the next
deploy and for impact lists; it never changes the host. A runtime that an app uses can't be removed
(`RUNTIME_IN_USE`).

## 4. Databases

Install the **PostgreSQL** plugin. It listens only on localhost or the server's private address, never publicly.
Then, under **Databases**:

- **Create database**: name it. pPanel creates the database and a role limited to it. The password is generated
  and stored encrypted, and pPanel never shows it. Applications use it through a secret reference in their
  settings.
- **Rotate** changes the password. **Drop** deletes the database; production needs approval and 2FA.
- **Backup policy** creates a Backups policy for this database. Test restores always go to an isolated scratch
  target first.

## Limitations

- Lab-verified on Ubuntu 24.04 containers with systemd, not on real VMs (BLOCKED until a VM is provided).
- Production catalog signing waits on the maintainer's catalog key. Until then, a Center without trusted keys
  shows every entry as untrusted.
