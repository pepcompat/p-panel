---
title: Servers and fleet
description: See every enrolled server, organise them by environment, group and tag, edit their labels and connection policy, and revoke an agent.
section: Using pPanel
order: 10
---

The **Servers** page is the fleet view. Each enrolled server shows its environment, group, addresses, how its
agent connects to the Center, its health and its latest metrics. From a server you reach everything pPanel does
on that host: applications, network, terminal, firewall, software, backups and audit.

To add a server, see [Enroll servers](/docs/enroll-servers).

## Who can do what

| Task                                        | Permission        | Built-in roles            |
| ------------------------------------------- | ----------------- | ------------------------- |
| See servers, cards, metrics                 | `fleet.read`      | all four                  |
| Edit name, environment, tags, group, policy | `servers.operate` | Platform Owner, Ops Admin |
| Create, rename, delete server groups        | `policies.manage` | Platform Owner, Ops Admin |
| Revoke an agent                             | `servers.revoke`  | Platform Owner, Ops Admin |

Permissions can be scoped to an environment or a single server (see
[Users, roles and audit](/docs/users-roles-audit)). You only see servers inside your scope; a server outside it
answers 404, as if it did not exist.

## The Servers page

Open **Servers** in the sidebar. Servers are grouped by environment (Production first). Switch between **Cards**
and **Table**, filter by **Environment**, **Tag** or **Connection policy**, or type in **Filter by name, tag or
IP**.

Each card shows:

- environment and group;
- public and private IPv4 (a verified private address is marked);
- the connection policy, the active management path and a health dot per path;
- region and VPC, with where that information came from. "VPC unknown" means no provider or inventory record
  exists yet. pPanel never guesses a VPC.

### Server status

| Status    | Meaning                                                            |
| --------- | ------------------------------------------------------------------ |
| Enrolling | The token was used and the agent is completing enrollment          |
| Online    | Heartbeats (every 15 s) are fresh                                  |
| Degraded  | Online, but CPU, memory or disk is at 95 % or more                 |
| Stale     | No heartbeat for more than 45 s                                    |
| Offline   | No heartbeat for more than 120 s                                   |
| Revoked   | The agent certificate was revoked; the server is no longer managed |

Metrics of stale or offline servers are shown as last-known values, never as zero. Workloads on a server keep
running whatever its status in pPanel.

### Server detail

Click a server to open it. The tabs are **Overview**, **Applications**, **Network**, **Terminal**,
**Firewall**, **Software**, **Runtimes**, **Databases**, **Monitoring**, **Logs**, **Backups**,
**Events & Audit** and **Settings**. **Overview** shows capacity, the agent version, its certificate (serial and
expiry), capabilities, OS and the actions the Center allows you on this server.

## Edit a server's labels

1. Open the server → **Settings** → **Identity & labels**.
2. Change **Name**, **Environment** or **Tags**.
3. Click **Save changes**. You see **Server updated**.

The environment (`production`, `uat`, `development`) drives the approval and step-up rules everywhere else in
pPanel. It is a label for policy, not a network boundary.

> **Warning** Moving a server out of Production removes the second-person approval from its future changes.
> Treat the environment field as a security setting.

If someone else saved the server since you opened it, the save fails with 409 `VERSION_CONFLICT`. Reload the
page and make your change again.

## Server groups

Groups collect servers for filtering, firewall policy assignment and AI client limits.

1. Go to **Servers → Groups** (`/servers/groups`).
2. Click **New group**, enter a name, an optional description and an optional environment, then
   **Create group**.
3. Open the group and use **Add a server** to assign servers. A server belongs to at most one group.

A group that still has servers cannot be deleted (409 `GROUP_NOT_EMPTY`); move its servers out first.

## Connection policy

The connection policy decides which management path the agent uses to reach the Center: the private path (VPC
address) or the public one. Change it on the server's **Network** tab under **Preferred management connection**,
then **Save connection policy**.

| Policy            | Agent dials          | Notes                                                        |
| ----------------- | -------------------- | ------------------------------------------------------------ |
| Auto              | private, then public | public only when no private endpoint is advertised           |
| Private preferred | private, then public | falls back to public when private is down                    |
| Private-only      | private only         | fails closed: the server goes offline rather than use public |
| Public preferred  | public, then private |                                                              |
| Public-only       | public only          |                                                              |

On a production server the change needs a fresh 2FA code (step-up). **Private-only** is accepted only if the agent
reported a healthy private probe in the last 5 minutes, otherwise you get 422 `PRIVATE_PATH_UNVERIFIED`. See
[Network and Gateway](/docs/network-gateway) for paths, diagnostics and VPC inventory.

Changing the policy only changes how the agent connects. pPanel never edits netplan, interfaces, routes or public
IPs.

## Revoke an agent

Revoke a server when it is retired or compromised.

1. Open the server → **Settings** → **Revoke agent…**.
2. Type the server name to confirm.
3. On a production server, enter a fresh 2FA code.
4. Click **Revoke agent**.

You see **Agent revoked · recorded in audit**. The certificate is revoked at once, the agent is refused on its
next call, outstanding jobs are cancelled and the server shows **Revoked**. Workloads on the host keep running. To
manage the host again, enroll it with a new token.

> **Note** Revoking needs step-up 2FA on production, but not a second person.

## Agent certificates and versions

Agent certificates are short-lived (7 days by default) and renew automatically at two thirds of their lifetime.
**Rotate certificate…** in **Settings** is shown but disabled: there is no manual rotation. If a host was off for
longer than the certificate lifetime, its certificate has expired; re-enroll it.

Each Center supports agents of its own minor version and the previous one. An older agent keeps running its
workloads and read-only jobs, but new changes are refused with 409 `AGENT_OUTDATED` until you upgrade it. See
[Upgrade and roll back](/docs/upgrade-rollback).

## Common errors

| Error                            | Meaning and fix                                                           |
| -------------------------------- | ------------------------------------------------------------------------- |
| 409 `VERSION_CONFLICT`           | Someone saved the server first. Reload and retry                          |
| 409 `GROUP_NOT_EMPTY`            | Remove the servers from the group before deleting it                      |
| 422 `PRIVATE_PATH_UNVERIFIED`    | No healthy private probe in 5 min. Check the private endpoint, then retry |
| 403 `STEP_UP_REQUIRED`           | Production change without a fresh 2FA code. Confirm with 2FA              |
| 409 `AGENT_OUTDATED`             | The agent is older than the Center supports. Upgrade the agent            |
| 401 `AGENT_CERT_REVOKED` (agent) | The certificate was revoked or expired. Re-enroll the server              |

## Limitations

- There is no manual certificate rotation; renewal is automatic.
- There is no "run any command" action, by design. Use the [SSH terminal](/docs/ssh-terminal).

## API

Paths are relative to `/api/v1`.

```http
GET    /servers?environment=production&group_id=<uuid>&tags[contains]=web
GET    /servers/:id
PATCH  /servers/:id            If-Match: <version>   { "name", "environment", "tags", "groupId", "connectionPolicy" }
POST   /servers/:id/revoke     X-Step-Up: <token>    (production)
GET    /server-groups          POST /server-groups { "name", "description", "environment" }
PATCH  /server-groups/:id      DELETE /server-groups/:id
```
