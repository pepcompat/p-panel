---
title: Nginx changes and TLS
description: Change an adopted or managed site's Nginx config through a validated, approved revision that applies atomically and reverts itself on failure.
section: Using pPanel
order: 30
---

Every Nginx change in pPanel is a **revision**: **draft → `nginx -t` validation → approval (when required) →
atomic apply and reload → postchecks → automatic revert on any failure**. You never edit files on the host by
hand, and a failed change never leaves a broken config behind.

The application must be **Adopted** or **Managed** first (see [Import existing Nginx](/docs/nginx-import)).

## Who can do what

| Step                                | Permission         | Built-in roles            | Extra                       |
| ----------------------------------- | ------------------ | ------------------------- | --------------------------- |
| Read current files, list revisions  | `nginx.read`       | all four                  | —                           |
| Create, validate, cancel a revision | `nginx.write`      | Platform Owner, Ops Admin | app Adopted or Managed      |
| Approve                             | `approvals.decide` | Platform Owner, Ops Admin | 2FA always; not the creator |
| Apply, revert                       | `nginx.write`      | Platform Owner, Ops Admin | 2FA in production           |

Approval is required when the server is **production** or the application is **Adopted** (not yet Managed).
Set up 2FA first under **Settings → Security → Set up 2FA**.

## 1. Read the current files

Open the application → **Nginx** tab → **Current files on the host**. The agent reads the files live. Symlinked
files are edited through their real path. A file that did not come back in full is marked truncated and cannot be
edited here.

## 2. Create a revision draft

1. In **New revision draft**, edit a file.
2. Check the **Diff preview**.
3. Optionally add **Postchecks**: Host header, path, scheme and expected status, probed on the server after the
   reload.
4. Click **Create revision draft**.

A draft writes nothing to the host. You can edit the application's own Nginx files, or create new files under
`/etc/nginx/ppanel-managed/<applicationName>/`. Only one open revision per application is allowed (409
`REVISION_IN_PROGRESS`).

## 3. Validate

Click **Validate (nginx -t)**. The agent backs up the originals, writes the candidate, runs `nginx -t`, then always
restores the originals. Validation never reloads Nginx.

You see **Valid**, **Awaiting approval** (when approval is required) or **nginx -t failed** with the test output.
An invalid revision cannot be applied: fix the draft and create a new revision.

## 4. Approve (a second person)

Another person with `approvals.decide` opens the same revision on the application's **Nginx** tab, reviews the
diff, clicks **Approve plan {hash}** and enters a fresh 2FA code.

Revisions awaiting approval across the fleet are also listed in the [Approval Inbox](/docs/approvals) under
**Nginx revisions awaiting approval**, with a **Review** link to the application's Nginx tab.

- The approver cannot be the creator (`APPROVER_IS_CREATOR`).
- The approval covers one exact plan hash (`PLAN_HASH_MISMATCH` if the plan changed).
- It is single-use and expires 60 minutes after approval (`APPROVAL_EXPIRED`).
- A second approval of the same unexpired plan returns 409 `APPROVAL_ALREADY_EXISTS`.

## 5. Apply

Click **Apply + reload** and confirm (2FA on production). The agent:

1. re-checks every file's checksum against the plan;
2. backs up the originals and writes the new files atomically;
3. runs `nginx -t` and reloads Nginx;
4. waits 2 s and runs the postchecks against `127.0.0.1` with your Host headers.

You see **Applied**: files written, Nginx reloaded, postchecks passed. pPanel records the new checksums, so the next
scan does not report its own change as drift.

## 6. Revert

On an applied revision, click **Revert** (2FA on production). The agent checks the files still match what was
applied, restores the backup taken at apply time, runs `nginx -t` and reloads. The status becomes **Reverted**.
The host keeps backups of the last 20 revisions.

## What happens when something fails

| Result                                | Host state                                                     | What to do                                                                                        |
| ------------------------------------- | -------------------------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| `NGINX_TEST_FAILED`                   | Originals restored, no reload                                  | Fix the draft, create a new revision                                                              |
| `RELOAD_FAILED_REVERTED`              | Originals restored and reloaded                                | Check the reload error, for example a port in use                                                 |
| `POSTCHECK_FAILED_REVERTED`           | Originals restored and reloaded                                | Fix the config or the postcheck                                                                   |
| `DRIFT_DETECTED` (**Drift blocked**)  | Nothing written                                                | Acknowledge drift, then a new revision                                                            |
| `PATH_NOT_ALLOWED`                    | Nothing written                                                | Use an allowed path under `/etc/nginx/`, no symlinks                                              |
| `TTL_EXPIRED`, `AGENT_INTERRUPTED`, … | Not applied (an interrupted apply is rolled back by the agent) | The revision goes back to **Awaiting approval** or **Valid**: approve again if needed, then apply |
| `REVERT_FAILED_MANUAL_RECOVERY`       | Automatic restore or reload failed                             | Fix by hand on the host; see [Troubleshooting](/docs/troubleshooting)                             |
| `BACKUP_NOT_FOUND` (revert)           | Nothing changed                                                | The backup was pruned; create a new revision                                                      |

If the agent dies in the middle of an apply, it finds its journal at the next start, restores the backup and
reloads before it accepts new jobs.

## TLS

- **Existing Nginx sites** keep their own TLS directives. Change `ssl_certificate` lines like any other config,
  through a revision. Postchecks support `https` (loopback, certificate not verified, SNI = Host header).
- **Managed container routes** support **HTTP only** or an **existing certificate on the server** (paths under
  `/etc/ssl/` or `/etc/letsencrypt/live/`, checked by `nginx -t`).
- **Let's Encrypt (ACME)** is not available in this release. The deploy wizard shows it as disabled. pPanel does
  not issue or renew certificates.

> **Warning** pPanel shows no certificate expiry for Nginx sites. Monitor expiry with your own tooling.

## Limitations

- No TLS status or certificate-expiry view.
- No automatic certificate issuance (ACME is blocked: it needs public DNS for verification).
- Discovered and Observed applications are read-only: adopt them first.
- Approvals are given on the application's Nginx tab; the Approval Inbox only links to it.

## API

Paths are relative to `/api/v1`.

```http
GET  /applications/:id/nginx/files                (202 { jobId } → poll with ?jobId=)
POST /applications/:id/nginx/revisions
     { "files": [{ "path": "/etc/nginx/sites-available/shop.conf", "content": "…" }],
       "postchecks": [{ "hostHeader": "shop.example.com", "path": "/", "scheme": "http", "expectStatus": [200] }] }
POST /nginx-revisions/:id/validate
POST /auth/step-up                                 { "code": "123456" } → { stepUpToken }
POST /nginx-revisions/:id/approve                  X-Step-Up: <token>   { "planHash": "<current planHash>" }
POST /nginx-revisions/:id/apply                    X-Step-Up: <token> (production)
POST /nginx-revisions/:id/revert                   X-Step-Up: <token> (production)
GET  /nginx-revisions?status=awaiting_approval     (fleet-wide, scoped to servers you can read)
```
