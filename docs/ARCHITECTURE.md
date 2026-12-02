# pPanel — Architecture

Status: v1 baseline (2026-11-17), updated for 0.9.0-rc.4. Source: brief §2, §13–15; ADRs in `docs/adr/`.

## 1. Principles

1. **Center failure and agent disconnection must not stop existing workloads.** The agent only acts on
   explicit, unexpired task grants; it never stops/reconfigures workloads on disconnect.
2. **Legacy import never mutates production by default** (Discover → Observe → Adopt → Managed).
3. **Typed operations only** — no generic shell through API, agent or MCP (ADR-0005).
4. One set of guarded Center application services drives **both** the web UI and the MCP adapter.

## 2. Components

```text
Browser ──HTTPS :443──> apps/web (Next.js, :3100)       AI client (Claude Code / Codex / SDK)
   │                                                        │ Streamable HTTP + OAuth bearer (aud = MCP)
   │                                                        ▼
   │                                        apps/mcp (:4200) — adapter only: no DB, no host access;
   │                                          RFC 8693 exchange → 60 s Center token bound to one tool
   └──────HTTPS :443 (same origin /api/v1)─────────┐        │
                                                  ▼        ▼
                         apps/api (NestJS modular monolith, :4000, /api/v1)
                           ├─ auth/RBAC/step-up, OAuth 2.1 AS for MCP clients, audit
                           ├─ servers, enrollment, jobs (typed, leased, idempotent)
                           ├─ discovery + nginx revisions, deploy (container/compose/builds), webhooks
                           ├─ observability (metrics/logs/alerts), backups/restores
                           ├─ network (paths, VPC inventory, gateways), ssh gateway (WebSocket ↔ sshd)
                           ├─ firewall (policies, rollouts, watchdog verification), plugins/runtimes/databases
                           ├─ approvals (one engine), MCP admin + invocation audit
                           ├─ agent gateway: https :4443, mTLS (published directly, not via Caddy)
                           └─ PostgreSQL 16 (Prisma) — durable state, job leases, audit
apps/agent (Go, one per managed host) ──outbound mTLS long-poll──> :4443
   └─ typed handlers only (no shell): inventory, discovery, nginx, containers, builds, backups,
      network.diagnose, http.probe, ssh.keys.sync, firewall.* (+ host watchdog), plugin.* (built-in
      adapters, transient systemd units), db.postgres.*
packages/shared-contracts — Zod schemas/types shared by API, web, MCP (incl. the firewall validator)
optional Gateway (P9) — an enrolled server running Nginx with pPanel-rendered routes; keeps serving
  without the Center, but is a single ingress for gateway-routed domains (no HA claimed)
```

Notes on the diagram:

- In the release (`infra/release/compose.yml`) only Caddy (80/443) and the agent gateway (4443) are published;
  the API (:4000), web (:3100) and MCP server (:4200) are reached through Caddy, PostgreSQL only on
  `127.0.0.1`. There is **no Redis**: rate limits, log byte budgets and provider sync state are kept in memory
  in the single API process. Redis exists only in the development compose (`infra/compose/dev.yml`).
- The release runs **one** gateway listener (:4443). A private management path is advertised with
  `PPANEL_PRIVATE_GATEWAY_URL` and reaches the same listener over the private network (`NETWORK_TOPOLOGY.md` §4).
  A second listener (for example `private=…:4444`) through `PPANEL_GATEWAY_LISTENERS` is a lab/dev option; the
  release compose does not pass that variable.
- The MCP server runs only with the compose profile `mcp` (`install.sh --with-mcp`).

## 3. Repository layout (as built)

| Path                                    | Contents                                                           |
| --------------------------------------- | ------------------------------------------------------------------ |
| `apps/api`                              | NestJS Center API, Prisma schema/migrations, agent gateways        |
| `apps/web`                              | Next.js dashboard (EN default, TH)                                 |
| `apps/mcp`                              | MCP server (official SDK), OAuth resource server                   |
| `apps/agent`                            | Go agent, `cmd/ppanel-agent`, packaging (systemd unit + drop-ins)  |
| `packages/shared-contracts`             | shared Zod contracts, permissions, validators, high-risk inventory |
| `catalog/`, `scripts/catalog/`          | plugin manifests (data only) and the ed25519 signer                |
| `infra/release/`                        | production compose, Caddy, install/upgrade/rollback/backup scripts |
| `infra/compose/`, `infra/lab/`          | dev stack and disposable lab nodes (containers, not VMs)           |
| `infra/backup/`, `infra/observability/` | backup helper image, Prometheus/Loki config                        |
| `scripts/lab/`, `scripts/chaos/`        | phase lab E2Es, certification run, chaos scenarios                 |
| `tests/security/`, `tests/load/`        | security suite (authz matrix, leakage, …), load ramp               |
| `docs/`                                 | contracts per phase, runbooks, reports, ADRs                       |

## 4. Key flows

**Enrollment:** operator `POST /enrollments` → one-time token (shown once) plus the `install-agent.sh`
command → agent generates key + CSR locally → `POST /api/v1/agent/enroll` over HTTPS (in production through
Caddy on 443, like the rest of `/api`) → Center marks token used + creates server + issues 7-day cert in one
transaction → agent switches to mTLS on `:4443`.

**Heartbeat & tasks:** agent `POST /agent/v1/heartbeat` every 15 s; `GET /agent/v1/tasks?waitSec=25`
long-poll; `ack` with lease token; `result` idempotent per jobId. Status: `stale` > 45 s, `offline` > 120 s;
metrics of stale servers returned flagged, never zeroed.

**Jobs:** API creates job (Postgres, idempotency key, `expiresAt`, `desiredVersion`) → gateway leases to
agent → agent validates type/params/expiry/serverId → executes typed handler → result. Mutating jobs whose
lease expires become `expired`, never re-delivered (ADR-0003).

**Legacy nginx:** `discovery.scan` runs `nginx -T` read-only → findings with provenance/confidence →
Observe default → explicit Adopt/Managed → changes only via targeted managed includes with
snapshot, `nginx -t`, approved reload, postcheck, revert (ADR-0004).

## 5. State machines

Per brief §2.4 (server, legacy app, deploy job, backup, restore) and `API_CONTRACTS.md` §5 (job:
`queued → leased → running → succeeded|failed|expired|cancelled`).

## 6. Cross-cutting

- API envelope + error format: COMPATTANA standard (ADR-0007).
- Correlation: `X-Request-ID` generated/echoed by API, propagated into job `correlationId` and agent logs.
- Logging: structured JSON `{level,message,timestamp,requestId}`; secrets/PII redacted.
- Time: ISO-8601 UTC everywhere; UI localises.
- i18n: `en` default, `th` optional (P14-02).

## 7. Deployment topologies

See `NETWORK_TOPOLOGY.md`. Development: everything on the Mac; lab nodes are containers.
Production (P8, done): a single-host Center via docker compose in `/opt/ppanel`, installed with `get-ppanel.sh`
(download, verify, unpack) or the bundle's `install.sh`, upgraded with `upgrade.sh` and rolled back with
`rollback.sh`; agents run as a systemd service installed by `install-agent.sh`. See `INSTALL.md` and
`UPGRADE_RUNBOOK.md`.
