---
title: Import existing Nginx
description: Scan a hand-managed Nginx host read-only, import its sites, and take ownership one tier at a time without touching the host.
section: Using pPanel
order: 20
---

You can bring an existing Nginx host under pPanel without changing anything on it. A read-only scan finds the
sites, you import them into the inventory, and then you take ownership one step at a time. Until you adopt a site,
the files on the host stay the source of truth.

The flow is **read-only scan → import (Discover or Observe) → Adopt → Managed**, with drift detection on every
scan. To change config once a site is adopted, see [Nginx changes and TLS](/docs/nginx-changes).

## Who can do what

| Step                                 | Permission                              | Built-in roles            |
| ------------------------------------ | --------------------------------------- | ------------------------- |
| Run a scan, read findings            | `nginx.read`                            | all four                  |
| Import findings                      | `servers.operate`                       | Platform Owner, Ops Admin |
| Discovered ↔ Observed, any step down | `servers.operate`                       | Platform Owner, Ops Admin |
| Move up to Adopted or Managed        | `nginx.write` (+ step-up in production) | Platform Owner, Ops Admin |
| Acknowledge drift                    | `nginx.write`                           | Platform Owner, Ops Admin |

The server must be enrolled and online.

## 1. Run a read-only scan

1. Open **Discovery & Import** in the sidebar (or a server's **Applications** tab).
2. Click **Run read-only scan**, choose the **Server** and the **Sources** (Nginx, Docker, systemd, PHP-FPM,
   listening ports).
3. Click **Start read-only scan**.

The scan goes from running to completed and shows counts: Nginx servers, upstreams, duplicates, items needing
manual review, PHP-FPM pools, listeners and containers, plus each config file with its SHA-256.

> **Note** A scan only reads. It writes no file, reloads no service and changes no ownership. If the agent is
> offline, the job waits and the scan ends as expired if the agent does not come back in time.

## 2. Review the findings

Click **View results**. The scan has three tabs: **Findings**, **Config files** and **Drift**.

Each finding shows where it came from (file, line, include chain), its `listen`, domains, a confidence level and
its links (upstream, `fastcgi_pass`, root). Some findings are flagged for **manual review**, with reasons such as an
unsupported directive (for example `if`) or a duplicate `server_name`. The scanner never invents a runtime,
repository or owner; unknown links stay empty.

## 3. Import into the inventory

1. On **Findings**, select the Nginx server blocks you want.
2. Choose an **Import mode**.
3. Click **Import {n} as Observe** (the default) or **Import {n} as Discover**.

| Mode       | Effect                                                             |
| ---------- | ------------------------------------------------------------------ |
| Discovered | Recorded in the inventory only                                     |
| Observed   | Inventory plus health and metrics visibility; no config is written |

You see **{n} application(s) in inventory** and a reminder that no file changed and no service reloaded.
Importing again is safe: it updates the last scan and never changes ownership. Manual-review reasons stay on the
application.

## 4. Take ownership, one tier at a time

1. Open the application from **Applications**.
2. On the **Ownership** card, click **Move to {mode} ↑** (or **Back to {mode} ↓**).
3. Enter a **Reason (audited)**: who owns the site and why the tier changes.
4. If the app has manual-review reasons, read them and tick **I reviewed these reasons**.
5. On production, enter a fresh 2FA code for Adopted and Managed.
6. Click **Confirm {mode}**.

| Tier       | Effect                                                                                          |
| ---------- | ----------------------------------------------------------------------------------------------- |
| Discovered | Recorded in inventory only                                                                      |
| Observed   | Read-only visibility; pPanel never writes config                                                |
| Adopted    | pPanel may propose Nginx revisions; every apply needs validation and approval by another person |
| Managed    | pPanel manages the site's Nginx config with versioned, validated revisions                      |

Rules the Center enforces:

- One step at a time, up or down. Skipping a tier gives 422 `OWNERSHIP_STEP_INVALID`.
- Moving to Adopted with manual-review or conflict flags needs the acknowledgement, else 422
  `MANUAL_REVIEW_REQUIRED`.
- Unsupported directives block Managed (422 `UNSUPPORTED_CONFIG`). Keep the site Adopted, or rewrite those
  directives through a revision first.
- Moving down is always allowed with `servers.operate` and cancels open draft revisions.

> **Note** Ownership changes never touch the host. Every change is listed on the application's **Ownership
> history** tab, with the name of the person who made it.

## 5. Drift

Every scan compares each file's SHA-256 with the previous scan and with what pPanel last applied. A change that no
pPanel revision explains is **drift**. The scan's **Drift** tab lists it as **External edit**, the application gets
the **Drift** flag, and open draft, valid or approved revisions that touch the file become **Drift blocked**.

While drift is flagged, creating or applying a revision returns 409 `DRIFT_REVIEW_REQUIRED`. To clear it:

1. Open the application's **Nginx** tab and look at **Current files on the host**.
2. Click **Acknowledge drift…** → **Accept current files as baseline**. This records the current checksums as the
   new baseline and is audited. Nothing on the host changes.
3. Blocked revisions stay blocked. Create a new revision from the current files.

If a checksum shows **unknown — rescan before acknowledging**, run a new scan first.

## Common errors

| Symptom                         | Meaning and fix                                                                      |
| ------------------------------- | ------------------------------------------------------------------------------------ |
| Scan failed, `RESULT_TRUNCATED` | The report was too large; nothing changed on the host. Pick fewer sources and rescan |
| Scan expired                    | The agent was offline for the whole job lifetime. Bring it back and rescan           |
| 403 on import or ownership      | Missing permission or outside your scope; recorded in audit as denied                |
| 422 `IMPORT_MODE_NOT_ALLOWED`   | Imports can only be Discovered or Observed                                           |
| 422 `MANUAL_REVIEW_REQUIRED`    | Read the reasons and tick **I reviewed these reasons**                               |
| 409 `VERSION_CONFLICT`          | Someone changed the application. Reload and retry                                    |

## Limitations

- Discovery covers Nginx, PHP-FPM pools, listening ports, Docker containers and systemd units. Applications are
  created from **Nginx server blocks** only.
- There is no fleet-wide drift view: drift is shown per scan and per application, and the Applications page shows
  a banner when any application has drift.

## API

Paths are relative to `/api/v1`.

```http
POST /servers/:id/discovery-scans          { "sources": ["nginx", "docker", "systemd", "php-fpm", "ports"] }
GET  /discovery-scans/:id
GET  /discovery-scans/:id/findings?kind=nginx_server&manual_review=true
POST /discovery-scans/:id/import           { "findingIds": ["…"], "mode": "observed" }
POST /applications/:id/ownership           If-Match: <version>   X-Step-Up: <token> (production, up to adopted/managed)
                                           { "toMode": "adopted", "reason": "web team owns shop.example.com", "acknowledgeReasons": true }
GET  /applications/:id/ownership-history
POST /applications/:id/drift/acknowledge
```
