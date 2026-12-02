# pPanel release notes

## 0.9.0-rc.3 — download URL fix and one-line installer (2026-12-02)

- **Fixed:** release download URLs named `github.com/pepcompat/ppanel`, which does not exist (404). The repository is
  `github.com/pepcompat/p-panel`. Affected: the agent install command shown by Servers → Enroll, the default
  download base in `install-agent.sh`, the systemd unit and image `source` labels, and `INSTALL.md`. The lab never
  hit it because it installs from a local mirror. A unit test now guards these files.
- **If you installed 0.9.0-rc.1 or rc.2:** set
  `PPANEL_AGENT_DOWNLOAD_BASE=https://github.com/pepcompat/p-panel/releases/download/v<version>/` in
  `/opt/ppanel/.env`, or upgrade the Center to 0.9.0-rc.3. Agents that are already installed are not affected.
- **New: one-line Center install.** `get-ppanel.sh` is published with every release:
  `curl -fsSLO https://github.com/pepcompat/p-panel/releases/download/v0.9.0-rc.3/get-ppanel.sh && sudo bash get-ppanel.sh --domain panel.example.com --install-docker`.
  It verifies the checksum (and the signature on signed releases) before running `install.sh`. See
  `INSTALL.md` §5.
- No other change from 0.9.0-rc.2: no migration, and the agent code is unchanged.

## 0.9.0-rc.2 — gap closure (2026-12-02)

Small additive release on top of 0.9.0-rc.1. No database migration, and no agent change: 0.9.0-rc.1 agents are fully
supported. The certification of 0.9.0-rc.1 (`CERTIFICATION.md`) still applies; this release adds the changes below
with their own tests.

- **Approval Inbox lists Nginx revisions awaiting approval across the fleet** through the new
  `GET /api/v1/nginx-revisions` (scoped to the servers you can read; previously limited to 50 applications).
- **Container apps show the serving container's state** (running / restarting / stopped / unknown), its health and
  when the agent last reported it.
- **Container configuration can be edited in the UI** (Settings tab: domains, port, health check, resources, env,
  secret keys, volumes, TLS). Changes apply on the next deployment; a concurrent edit is detected (`If-Match`).
- **Backup repositories can be created in the UI**, and per-server repository access can be added or rotated.
- **Backup policies show when the last run was verified.**
- **Audit log, ownership history and proposed changes show names** instead of IDs.

## 0.9.0-rc.1 — release candidate with P9–P13 (2026-12-01)

Second release candidate. It adds private networking, the SSH terminal, firewall policies, plugins and managed
PostgreSQL, and the MCP server for AI clients, and it is the first build certified end to end on one commit
(`CERTIFICATION.md`). Read [`KNOWN_LIMITATIONS.md`](KNOWN_LIMITATIONS.md) first: real VMs, real DigitalOcean,
ACME, the GitHub App, production signing keys and real Claude Code/Codex are still BLOCKED, and HA is not provided.

### New

- **Private networking and Gateway (P9):** private-path agent connections through a forwarder with
  `private_preferred` / `private_only` policies, DigitalOcean read-only provider integration, per-domain
  Direct/Hybrid/Gateway routing plans with shadow tests and approval. Guide: [`guides/`](guides/README.md).
- **SSH terminal (P10):** browser terminal through the Center SSH gateway only; managed keys synced by the agent
  (`restrict,pty`), host-key pinning, time-boxed grants, step-up for every session and approval for production.
  [`SSH_SECURITY.md`](SSH_SECURITY.md), [`guides/ssh-terminal.md`](guides/ssh-terminal.md).
- **Firewall (P11):** structured shared policies for nftables/UFW, a lockout validator for the SSH and Center
  paths, a host watchdog that reverts a change that loses the connection, canary rollouts with approval, and a
  DigitalOcean cloud-firewall adapter. [`FIREWALL_POLICY.md`](FIREWALL_POLICY.md).
- **Plugins and runtimes (P12):** an ed25519-signed catalog (data only) over built-in adapters (fail2ban, Docker
  Engine, Node.js, PHP-FPM, PostgreSQL), preflight, rollback of newly installed packages, and managed PostgreSQL
  databases with P6 backups and scratch restores. [`PLUGIN_SPEC.md`](PLUGIN_SPEC.md),
  [`RUNTIME_ADAPTERS.md`](RUNTIME_ADAPTERS.md).
- **MCP server for AI clients (P13):** `ppanel-mcp` with OAuth 2.1 (client credentials, PKCE, rotating refresh,
  per-tool token exchange), rights = scopes ∩ client environments ∩ owner rights, an approval engine where only
  humans approve, and AI deploys to UAT with production behind approval. [`MCP_CLIENT_SETUP.md`](MCP_CLIENT_SETUP.md),
  [`AI_APPROVAL_POLICY.md`](AI_APPROVAL_POLICY.md).
- **Approval Inbox** for deploy, restore, firewall, plugin, database and AI approvals.

### Install, upgrade and release (P14)

- `install.sh --with-mcp` (or `PPANEL_ENABLE_MCP=1`) adds the MCP service; Caddy routes `/mcp*` and the OAuth
  well-known documents. `upgrade.sh` / `rollback.sh` carry the MCP image. Release images: api, web, mcp.
- SLO targets and lab measurements: [`SLO.md`](SLO.md).
- Feature cross-reference: [`FEATURE_MATRIX.md`](FEATURE_MATRIX.md).

### Security and fixes

- **User and role administration now needs step-up 2FA** (create user, add or remove a role binding;
  SEC-P14-01).
- `minAgentVersion` is now `<major>.<minor-1>.0-0`, so N-1 pre-release agents (0.8.0-rc.1) are not flagged outdated
  after the upgrade (P14-B-01).
- SSH keys are generated with `node:crypto` (ssh2's generator produced a malformed ed25519 key about 1 in 250).
- Firewall rollouts stop a target with `BACKEND_CHANGED` if its firewall backend changed after planning.
- Theme script moved into `<body>` (fixes an intermittent React hydration error).
- New certification checks: artifact secret scanner, cross-module secret leakage test, high-risk mutation
  inventory sweep (22 routes), hard-coded string and Thai coverage tests.

### Upgrade notes

- Supported path: 0.8.0-rc.1 → 0.9.0-rc.1 (Center first, then agents; 0.8.0-rc.1 agents stay N-1). Migrations
  P9–P13 are expand-only; each has a `ROLLBACK.md`. See [`UPGRADE_RUNBOOK.md`](UPGRADE_RUNBOOK.md) and
  [`COMPATIBILITY.md`](COMPATIBILITY.md).
- User admins need 2FA enrolled to add users or change role bindings.
- The agent's systemd unit grants no firewall capabilities by default; see [`FIREWALL_POLICY.md`](FIREWALL_POLICY.md)
  before enabling firewall management.

## 0.8.0-rc.1 — MVP-B release candidate (2026-11-24)

First installable release candidate of pPanel, a self-hosted control panel for a fleet of Linux servers.
It completes the core milestones P0–P8. Read [`KNOWN_LIMITATIONS.md`](KNOWN_LIMITATIONS.md) before
installing: real-VM install tests, ACME/HTTPS and the GitHub App are still BLOCKED on external inputs.

### Install and upgrade (P8)

- Center install with Docker Compose: `infra/release/install.sh` (Postgres, API, web, Caddy TLS proxy,
  optional Prometheus + Loki), pinned images, generated secrets, master-key escrow prompt. See
  [`INSTALL.md`](INSTALL.md).
- Agent install: `install-agent.sh` verifies `SHA256SUMS` (and the ed25519 signature when a public key is
  given), installs a hardened systemd unit and enrolls. The enrollment screen now shows this command.
- Upgrade and rollback: `upgrade.sh` takes a pre-upgrade database dump, migrates and verifies;
  `rollback.sh` restores the dump and the previous images. See [`UPGRADE_RUNBOOK.md`](UPGRADE_RUNBOOK.md),
  [`MIGRATION_RUNBOOK.md`](MIGRATION_RUNBOOK.md) and [`COMPATIBILITY.md`](COMPATIBILITY.md).
- `GET /api/v1/version` and `GET /api/v1/health` (public). Agents older than `minAgentVersion` get
  `AGENT_OUTDATED` for mutating jobs and keep serving.
- Release workflow on `v*` tags: multi-arch images to GHCR, agent binaries, checksums, optional signing.
- CI now builds the production images and runs Playwright user journeys against the real API.
- Operator guides for every flow in [`guides/`](guides/README.md); acceptance matrix in
  [`ACCEPTANCE.md`](ACCEPTANCE.md).

### Security, resilience and performance (P7)

- Security test suite (114 tests) and fixes for SSRF (incl. IPv6 and registry), webhook delivery scope,
  CSP/HSTS, malformed input, per-IP login rate limit. Report: [`SECURITY_TEST_REPORT.md`](SECURITY_TEST_REPORT.md).
- Agent hardening from 20 fuzzers: symlink-safe file access, Docker API allowlist, process-group kill,
  git environment allowlist, redaction fixes.
- Resilience fixes from chaos testing: no lost or deduplicated log lines, nginx apply recovery after an
  agent crash, interrupted jobs reported, atomic approvals, webhook commits coalesced ("latest wins"),
  orphan candidate cleanup, 503 on database outage, gateway certificate renewal. Reports:
  [`RESILIENCE_REPORT.md`](RESILIENCE_REPORT.md), [`PERFORMANCE_REPORT.md`](PERFORMANCE_REPORT.md).

### Features (P0–P6)

- Server enrollment over outbound mTLS, Production/UAT/Development groups, public/private addresses.
- Legacy Nginx discovery and import (Discover → Observe → Adopt → Managed), revisions with validate,
  second-person approval with step-up 2FA, apply with postchecks and automatic revert, drift detection.
- Container deployments with secrets, preflight, approval, rollback; Git builds on build nodes; Compose
  applications; signed webhook auto-deploy.
- Metrics, central logs with redaction, alert rules, incidents, email/Telegram/webhook notifications.
- Backups with append-only restic, verification levels, restore wizard with dry-run and approval,
  Center disaster recovery runbook.
- RBAC with scoped role bindings, audit log, English UI with Thai option.

### Upgrade notes

- Upgrade order: Center first, then agents. Supported path: 0.7.0 → 0.8.0-rc.1.
- `server_offline` alert rules with `forSec` below 90 are raised to 90 by migration
  `20261128100000_p7_resilience`.
