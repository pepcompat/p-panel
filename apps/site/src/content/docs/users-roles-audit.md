---
title: Users, roles and audit
description: Grant people least-privilege roles scoped to environments or servers, protect accounts with 2FA, and find every change in the audit log.
section: Using pPanel
order: 150
---

Access in pPanel is granted through **role bindings**: a built-in role, scoped globally, to an environment or to a
single server. The Center checks every request against those bindings; the UI only enables buttons the Center
allows. Every change, including refused ones, is written to the **audit log**.

## Roles and permissions

| Role             | Permissions                                            |
| ---------------- | ------------------------------------------------------ |
| Platform Owner   | all permissions                                        |
| Ops Admin        | all permissions except `users.manage`                  |
| Deployer         | `fleet.read`, `apps.read`, `apps.deploy`, `nginx.read` |
| Viewer / Auditor | `fleet.read`, `apps.read`, `nginx.read`, `audit.read`  |

| Permission           | Allows                                                                        |
| -------------------- | ----------------------------------------------------------------------------- |
| `fleet.read`         | See servers, metrics, logs, backups, firewall and network state               |
| `servers.enroll`     | Create enrollment tokens                                                      |
| `servers.operate`    | Edit servers, import discoveries, run diagnostics, acknowledge incidents      |
| `servers.revoke`     | Revoke agents                                                                 |
| `apps.read`          | See applications, deployments and their logs                                  |
| `apps.deploy`        | Create apps, set secrets, deploy, roll back                                   |
| `nginx.read`         | Read Nginx files, revisions and discovery results                             |
| `nginx.write`        | Create, validate, apply and revert Nginx revisions; adopt sites               |
| `backups.create`     | Backup policies, runs and verification                                        |
| `backups.restore`    | Plan and run restores                                                         |
| `policies.manage`    | Alert rules, channels, integrations, groups, repositories, firewall, gateways |
| `audit.read`         | Read the audit log                                                            |
| `users.manage`       | Manage users and role bindings                                                |
| `approvals.decide`   | Approve or reject other people's production changes                           |
| `ssh.connect`        | Request SSH access and open terminals                                         |
| `credentials.manage` | Manage SSH keys, endpoints and host keys                                      |
| `plugins.install`    | Plan and run plugin installs                                                  |
| `db.manage`          | Create, rotate and drop managed databases                                     |
| `ai.admin`           | Administer AI clients and their automation policies                           |

### Scopes

A binding applies to a scope: **Global** covers everything, **Environment** covers every server in that
environment, and **Server** covers one server and its applications. Some objects are global by nature (for example
SSH keys, firewall policies, AI clients, notification channels), so managing them needs a **global** binding.
Objects outside your scope answer 404, as if they did not exist.

> **Tip** Give each person the smallest role and scope that fits. For example, a developer who deploys only to
> UAT gets **Deployer** scoped to the `uat` environment.

## Manage role bindings

You need `users.manage` (Platform Owner) on a global binding, and a fresh 2FA code for every change.

1. Open **Settings → Users & roles**. Each user shows their **Role bindings**, whether **2FA** is enabled and the
   **Last sign-in**.
2. To grant access, click **+ Role binding** on the user, choose the **Role**, the **Scope** and the
   **Scope target** (environment name or server ID), enter a 2FA code and click **Add binding**.
3. To remove access, click the binding's remove control, confirm and enter a 2FA code. You see **Role binding
   removed**; the change is in the audit log.

The last Platform Owner binding cannot be removed (409 `LAST_OWNER`).

### Add a user

The owner account is created at first boot (see [First login](/docs/first-login)). Add everyone else from the UI.
You need `users.manage` (Platform Owner) on a global binding and a fresh 2FA code.

1. Open **Settings → Users & roles** and click **+ Add user**.
2. Enter the **Display name**, the **Email** and an **Initial password** of at least 12 characters (at most 256).
3. Optionally choose an **Initial role**, its **Scope** and **Scope target**. Leave **No role yet** to add
   bindings later; until then the user has no permissions.
4. Enter a 2FA code and click **Create user**. The new user appears in the list with the binding you chose.

Share the initial password with the person over a secure channel. They will be asked to set up two-factor
authentication when they first sign in.

If the email is already used you see **A user with this email already exists** (409). If the 2FA code is refused,
enter a fresh code and try again.

## Two-factor authentication

Open **Settings → Security** → **Set up 2FA**, scan the QR code with an authenticator app, enter a code and store
the recovery codes shown once. Each recovery code works once.

Without 2FA you cannot approve anything or perform privileged production actions. With it, those actions ask for a
fresh code (step-up), valid 5 minutes. See [Approvals and step-up 2FA](/docs/approvals).

## The audit log

Every mutating request writes an audit event with the actor, action, target, result and request ID, including
requests that were **denied**. Secrets, tokens and terminal input or output are never recorded.

1. Open **Settings → Audit log** (needs `audit.read` on a global binding).
2. Filter by **Action starts with** (for example `deployments.` or `ssh.`), **Actor ID**, **Target ID** or
   **Since**, then **Apply filters**.

Each row shows **Time**, **Actor**, **Action**, **Target**, **Result** (success, denied, failure) and **Request ID**.
Actors and targets are shown by name (users, servers and agents, AI clients, applications, policies and more); a
type without a name lookup shows its ID.

A server's **Events & Audit** tab shows the events for that server.

> **Note** AI actions appear with the AI client as the actor, together with the tool that was called. See
> [AI clients and MCP](/docs/ai-mcp).

Use the request ID to correlate an event with the Center's logs: every API response carries it as `X-Request-ID`
and in `meta.requestId`.

## Common errors

| Error                  | Meaning and fix                                                           |
| ---------------------- | ------------------------------------------------------------------------- |
| 403 `STEP_UP_REQUIRED` | Adding users or changing bindings needs a fresh 2FA code every time       |
| 403 `MFA_REQUIRED`     | Set up 2FA under **Settings → Security** first                            |
| 403 on any page        | Your bindings lack the permission named on the page; ask a Platform Owner |
| 409 `LAST_OWNER`       | Keep at least one Platform Owner                                          |
| 409 `CONFLICT`         | A user with this email already exists                                     |

## Limitations

- No user deactivation or password reset, in the UI or the API; there is no route to change a user's status.
- Custom roles are not supported; only the four built-in roles.

## API

Paths are relative to `/api/v1`.

```http
GET    /auth/me
GET    /users
POST   /users                         X-Step-Up: <token>   { "email", "displayName", "password", "bindings"? }
POST   /users/:id/role-bindings       X-Step-Up: <token>   { "roleKey": "viewer", "scopeType": "global" }
DELETE /role-bindings/:id             X-Step-Up: <token>
GET    /audit-events?action=deployments.&created_at[gte]=2026-12-01T00:00:00Z&result=denied
```
