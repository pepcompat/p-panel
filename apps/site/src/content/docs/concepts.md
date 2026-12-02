---
title: Concepts
description: The terms pPanel uses in the UI and in these docs, from Center and agent to step-up and approvals.
section: Getting started
order: 30
---

This page explains the words you will meet in the UI and across the docs.

## Center

The Center is the control plane: web UI, API, PostgreSQL database and a Caddy reverse proxy, run with
Docker Compose on one host (default install directory `/opt/ppanel`). It holds users, roles, servers,
jobs, approvals, audit events and encrypted secrets. Only one Center process runs; there is no high
availability.

## Agent and agent gateway

The agent (`ppanel-agent`) runs on every managed server as a hardened systemd service. It:

- enrolls once over HTTPS (port 443) with a one-time token, generating its private key locally;
- then talks to the **agent gateway** on port 4443 of the Center with mutual TLS, long-polling for jobs
  and sending heartbeats every 15 seconds;
- never listens on a port of its own.

The Center runs an internal certificate authority. Agent certificates are valid for 7 days and renew
automatically. Revoking a server revokes its certificate at once.

## pPanel Gateway (optional)

Not to be confused with the agent gateway. A pPanel Gateway is an enrolled server running Nginx that
pPanel can use as a shared ingress for some of your domains. Each domain uses one routing mode:

- **Direct** (default): clients reach the server's own Nginx.
- **Gateway**: clients reach the Gateway, which forwards to the backends.
- **Hybrid**: a mix, used during a migration.

A Gateway is a single instance. If it goes down, every domain routed through it is down; Direct domains
are unaffected.

## Server status

| Status    | Meaning                                                              |
| --------- | -------------------------------------------------------------------- |
| Enrolling | enrollment has started and the agent has not reported yet            |
| Online    | heartbeats are fresh                                                 |
| Stale     | no heartbeat for more than 45 seconds; actions are disabled          |
| Offline   | no heartbeat for more than 120 seconds; last-known metrics are shown |
| Revoked   | the certificate was revoked; re-enroll the server to manage it again |

An agent older than the Center's minimum supported version is flagged **outdated**: it keeps working and
serving, but receives no new changing jobs until you upgrade it.

## Environments, groups and tags

Every server has an environment: **Production**, **UAT** or **Development**. Environments drive the
safety rules: production changes ask for a fresh 2FA code and often a second approver. Environments are
labels for grouping and policy, not a network or firewall boundary. Groups and tags help you filter.

## Jobs

Everything that touches a server is a **typed job**: inventory, discovery scan, Nginx validate or apply,
container start, backup run, and so on. A job has an expiry and a lease. A changing job whose lease
expires is marked `expired` and is never re-sent. pPanel prefers stopping to guessing: when it cannot
prove a host is in a known state it reports **Manual recovery required** with the steps to take.

## Nginx ownership modes

Existing sites go through **Discover → Observe → Adopt → Managed**. Discovery is read-only. A site stays in
Observe until you explicitly adopt it, and changes are made as revisions that are validated with
`nginx -t`, approved, applied and automatically reverted if the post-check fails.

## Roles and scopes

Built-in roles:

| Role           | Can do                                                          |
| -------------- | --------------------------------------------------------------- |
| Platform Owner | everything                                                      |
| Ops Admin      | everything except managing users and approving its own requests |
| Deployer       | read the fleet and applications, deploy, read Nginx             |
| Viewer         | read the fleet, applications, Nginx and the audit log           |

A role is granted through a **role binding** with a scope: global, an environment, a project or a single
server. Permission checks happen on the server side, on every request.

## Step-up and approvals

- **Step-up**: a fresh 2FA code, valid for 5 minutes, that the UI asks for before privileged actions such
  as production changes, revoking a server or changing users and roles.
- **Approval**: a second person with the approve permission confirms the exact plan (bound to a plan hash)
  with their own 2FA code. Approvals are single use and expire. The requester cannot approve their own
  request, and AI clients can never approve.

The **Approvals** page collects everything that is waiting.

## Master key

`PPANEL_MASTER_KEY` is generated at install and stored in `/opt/ppanel/.env`. It encrypts the CA private
key, TOTP secrets, application and channel secrets, backup repository passwords, SSH keys, provider
tokens, database credentials and the OAuth signing keys. It is never part of any backup. Lose it and every
encrypted value is gone, so escrow it offline. See [Install the Center](/docs/install-center).

## MCP server

An optional Center component that lets AI clients use pPanel tools over the Model Context Protocol. AI
clients authenticate with OAuth 2.1, their rights are limited to what their owner can do, and production
work still needs a human approval. See [AI and MCP](/docs/ai-mcp).

## Related pages

- [Introduction](/docs/introduction)
- [Security](/docs/security)
- [Approvals](/docs/approvals)
