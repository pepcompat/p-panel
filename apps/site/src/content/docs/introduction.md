---
title: Introduction
description: What pPanel is, how its parts fit together, and the status of the current release.
section: Getting started
order: 10
---

pPanel is a self-hosted control panel for a fleet of Linux servers. You install one **Center** on a host
you control, then add each server by installing a small **agent** on it. From the Center's web UI (or its
API) you can see the fleet, import and change existing Nginx sites safely, deploy containers, read logs,
watch metrics and alerts, run backups and restores, open a browser SSH terminal, manage firewall policies
and plugins, and, optionally, let AI clients work through an MCP server under the same permissions and
approvals as people.

## How it fits together

| Part                     | Where it runs                  | What it does                                                                                            |
| ------------------------ | ------------------------------ | ------------------------------------------------------------------------------------------------------- |
| Center                   | one Linux host, Docker Compose | web UI, API (`/api/v1`), PostgreSQL, Caddy TLS proxy on port 443, agent gateway on port 4443            |
| Agent (`ppanel-agent`)   | every managed server, systemd  | connects **outbound** to the Center over mutual TLS and runs typed jobs; it opens no port on the server |
| MCP server (optional)    | on the Center, next to the API | lets AI clients use pPanel through OAuth 2.1 at `https://<your-domain>/mcp`                             |
| Prometheus + Loki (opt.) | on the Center, Compose profile | metric history and central log search                                                                   |

Your applications never route through the Center. If the Center goes down, servers keep serving; you only
lose management until it is back.

## Design principles

- **Outbound only.** Managed servers need no inbound port for pPanel. The agent dials the Center.
- **Typed operations, no remote shell.** The agent runs a fixed list of job types (inventory, Nginx
  validate/apply, container deploy, backup, and so on). There is no "run this command" API.
- **Safe import.** Existing Nginx sites are discovered read-only. pPanel changes nothing until you adopt a
  site and approve a change.
- **People approve.** Production changes need a fresh 2FA code, and many need a second person. AI clients
  can request, never approve.
- **Everything is audited.** Every change writes an audit event with actor, target, result and request ID.

## Release status

The current release is **0.9.0-rc.3**, a release candidate. It is certified in a lab: every test suite
passes on Ubuntu 24.04 systemd containers and container test nodes. Some things still need real machines or
outside accounts and have not been verified yet, such as installs on real VMs, public ACME certificates for
managed sites, the GitHub App integration and DigitalOcean. Releases so far are checksummed but not signed,
and there is no high availability. Read [Known limitations](/docs/known-limitations) before you put pPanel in
front of production servers.

## Where to go next

- [Quick start](/docs/quick-start): from nothing to a first server online in about ten minutes.
- [Concepts](/docs/concepts): the vocabulary used across the docs and the UI.
- [Requirements](/docs/requirements): what the Center host and managed servers need.
- [Install the Center](/docs/install-center): the full install guide, including master-key escrow.
