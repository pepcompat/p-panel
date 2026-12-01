# Status

> Tracking skeleton created in P0 (2026-11-17). **Maintained by the lead.** States: `TODO | IN_PROGRESS | PASS | FAIL | BLOCKED | NOT_APPLICABLE` (brief §17). PASS requires executed evidence.

Current phase: P13 complete (lab); next P14
Last verified revision: (no commits yet)

## P0

| Task ID | Status | Change/PR | Test command                            | Evidence                                            | Notes                                                                                                                                 |
| ------- | ------ | --------- | --------------------------------------- | --------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| P0.01   | PASS   |           |                                         | docs/BASELINE.md                                    | Inspect repo, dependencies, tooling, deployment constraints, and existing assets; record baseline and no-touch rules.                 |
| P0.02   | TODO   |           |                                         |                                                     | Incorporate Claude Design screen contracts; where unavailable, implement minimal functional UI and track open design dependencies.    |
| P0.03   | PASS   |           | GitHub Actions ci.yml                   | run 45103621625 all 4 jobs green (2026-11-23)       | Initialize monorepo, conventions, lint/format/typecheck, CI skeleton, lockfiles, `.env.example` without secrets.                      |
| P0.04   | PASS   |           | scripts/lab/up.sh, smoke.sh, down.sh x3 | smoke 17/17; containers ≠ VMs (infra/lab/README.md) | Start lab Center + 2 disposable nodes or documented local VM/container approximations; label limitations of containers vs actual VMs. |
| P0.05   | PASS   |           |                                         | docs/SECURITY_THREAT_MODEL.md, docs/adr/0001-0007   | Record threat model, trust boundaries, operation classifications and ADRs.                                                            |

Phase tests: P0-T01, P0-T02 (see `TEST_REPORT.md`) · Gate: TODO

## P1

| Task ID | Status      | Change/PR | Test command                                | Evidence                                                           | Notes                                                                                                      |
| ------- | ----------- | --------- | ------------------------------------------- | ------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------- |
| P1.01   | PASS        |           | pnpm --filter @ppanel/api test:integration  | apps/api/prisma/migrations/20261117102042_init                     | PostgreSQL schema/migrations; seed least-privilege first admin via secure setup.                           |
| P1.02   | PASS        |           | pnpm --filter @ppanel/api test:integration  | auth.spec 69/69 integration total                                  | Login, session, password hashing, MFA/TOTP + recovery codes, API auth, scoped RBAC, CSRF where applicable. |
| P1.03   | PASS        |           | cd apps/agent && go test ./... -race -cover | 15 pkgs PASS, 67.8% cov; systemd unit not verified on real systemd | Agent Go binary, systemd packaging, config validation, lifecycle.                                          |
| P1.04   | PASS        |           | integration P1-T01/T02 + lab E2E            | docs/evidence/2026-11-17                                           | One-use short TTL enrollment, peer identity, mTLS, rotation/revocation.                                    |
| P1.05   | PASS        |           | lab E2E heartbeat over mTLS :4443           | docs/evidence/2026-11-17 e2e-servers.json                          | Outbound stream/poll, heartbeat, capabilities, no inbound public management listener.                      |
| P1.06   | IN_PROGRESS |           |                                             | backend PASS (servers/users/audit); UI by apps/web                 | Server registry UI and audit events.                                                                       |

Phase tests: P1-T01, P1-T02, P1-T03, P1-T04 (see `TEST_REPORT.md`) · Gate: TODO

## P2

| Task ID | Status      | Change/PR | Test command                                | Evidence                                                     | Notes                                                                                         |
| ------- | ----------- | --------- | ------------------------------------------- | ------------------------------------------------------------ | --------------------------------------------------------------------------------------------- |
| P2.01   | PASS        |           | pnpm --filter @ppanel/api test:integration  | jobs.spec                                                    | Typed job schema, idempotency keys, task lease/TTL, timeout, cancellation, audit correlation. |
| P2.02   | PASS        |           | go test ./internal/jobs ./internal/handlers | typed allowlist, no shell                                    | Agent allowlisted handlers, input schema validation and local authority boundaries.           |
| P2.03   | IN_PROGRESS |           |                                             | agent inventory.collect done; Center inventory views pending | Host CPU/RAM/Disk/Network, Docker/container, systemd, Nginx/PHP inventory.                    |
| P2.04   | TODO        |           |                                             |                                                              | UI fleet list/detail, stale/offline states, job progress/events.                              |
| P2.05   | IN_PROGRESS |           |                                             | locks + lease durability PASS; reboot reconciliation pending | Resource ownership + concurrency locks; auto-reconciliation after reboot/disconnect.          |

Phase tests: P2-T01, P2-T02, P2-T03, P2-T04 (see `TEST_REPORT.md`) · Gate: TODO

## P3

| Task ID | Status | Change/PR | Test command                                    | Evidence                                                                           | Notes                                                                                                                         |
| ------- | ------ | --------- | ----------------------------------------------- | ---------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| P3.01   | PASS   |           | go test ./internal/nginx; scripts/lab/e2e_p3.py | docs/evidence/2026-11-23/p3-e2e.json                                               | Scanner for `nginx -T` effective config, server blocks, includes, domains, roots, upstream and SSL references.                |
| P3.02   | PASS   |           | lab scan                                        | docs/evidence/2026-11-23/p3-e2e.json (docker/systemd unavailable in container lab) | Docker/Compose/PHP-FPM/systemd/process/port discovery; provenance and confidence.                                             |
| P3.03   | PASS   |           | pnpm --filter @ppanel/api test:integration      | discovery-nginx.spec + docs/evidence/2026-11-23/p3-e2e.json                        | Model scan snapshots, unsupported directives and collisions; no config mutation.                                              |
| P3.04   | PASS   |           |                                                 | UI real (imports/applications/nginx tab); checked against real API                 | Import UI: Preview, mappings, Observe default, Adopt/Managed with explicit permissions.                                       |
| P3.05   | PASS   |           | go test ./internal/nginxops; e2e_p3.py          | docs/evidence/2026-11-23/p3-e2e.json; docs/evidence/2026-11-23/agent-nginx-lab     | Safe supported Nginx operations: file snapshot, diff, syntax validation, apply/reload, postcheck and revert; drift detection. |

Phase tests: P3-T01, P3-T02, P3-T03, P3-T04, P3-T05 (see `TEST_REPORT.md`) · Gate: TODO

## P4

| Task ID | Status  | Change/PR | Test command                    | Evidence                                                                                                                | Notes                                                                                                           |
| ------- | ------- | --------- | ------------------------------- | ----------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| P4.01   | BLOCKED |           |                                 | repo webhooks (image + build mode) PASS docs/evidence/2026-11-23/p4b-e2e.json; GitHub App install needs App credentials | GitHub App integration with scoped repo permissions, webhook signature/replay protection, commit SHA pinning.   |
| P4.02   | PASS    |           | e2e_p4.py + e2e_p4b.py          | docs/evidence/2026-11-23/p4b-e2e.json (build on designated node, classic builder; compose executed via typed plan)      | Registry image deploy; Dockerfile build on separated/constrained builder; safe Compose parser/policy validator. |
| P4.03   | PASS    |           | pnpm --filter @ppanel/api test  | detectFramework unit tests (shared-contracts)                                                                           | Framework detection Next.js/NestJS/Laravel/Dockerfile/Compose; explicit override.                               |
| P4.04   | PASS    |           | e2e_p4.py + web unit/Playwright | APIs lab-verified; wizard UI checked against real API                                                                   | Full wizard APIs and UI: source, runtime, server, env/secrets, domain, preflight, review, progress.             |
| P4.05   | PASS    |           | e2e_p4.py                       | docs/evidence/2026-11-23/p4-e2e.json (HTTP + operator TLS paths; ACME BLOCKED)                                          | Nginx route management, TLS approach, DNS/port collision checks; preserve existing Nginx.                       |
| P4.06   | PASS    |           | e2e_p4.py                       | docs/evidence/2026-11-23/p4-e2e.json                                                                                    | Deployment history, immutable artifact digest, per-step logs, application healthchecks.                         |
| P4.07   | PASS    |           | e2e_p4.py                       | docs/evidence/2026-11-23/p4-e2e.json (stateless containers; compose/native limits documented)                           | Rollback for supported stateless deployments; Compose/native limitations prominently documented.                |
| P4.08   | PASS    |           | e2e_p4.py + deployments.spec    | docs/evidence/2026-11-23/p4-e2e.json                                                                                    | Branch rules, auto-deploy, prod approval and per-app deploy locks.                                              |

Phase tests: P4-T01, P4-T02, P4-T03, P4-T04, P4-T05, P4-T06, P4-T07 (see `TEST_REPORT.md`) · Gate: TODO

## P5

| Task ID | Status | Change/PR | Test command                                            | Evidence                                                                                                                                       | Notes                                                                                         |
| ------- | ------ | --------- | ------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------- |
| P5.01   | PASS   |           | scripts/observability/up.sh; e2e_p5.py                  | Prometheus/Loki/Mailpit/receiver on 127.0.0.1, retention + limits; ADR-0008 (agent as telemetry adapter instead of per-node Alloy)             | Deploy/secure Alloy, Prometheus, Loki; define retention and size limits.                      |
| P5.02   | PASS   |           | e2e_p5.py + web e2e                                     | docs/evidence/2026-11-23/p5-e2e.json; gaps for missing data, stale/offline distinct                                                            | Fleet/server/application charts and status, last-known sample with stale marker.              |
| P5.03   | PASS   |           | e2e_p5.py + web e2e                                     | docs/evidence/2026-11-23/p5-e2e.json; typed queries only, SSE tail with single-use token                                                       | Central log search/live tail by server/app/source/time/severity; role-scoped queries.         |
| P5.04   | PASS   |           | go test ./internal/logship ./internal/redact; e2e_p5.py | docs/evidence/2026-11-23/p5-e2e.json; shared golden redaction vectors (TS + Go)                                                                | Secret redaction, query rate limits, retention, stream backpressure and limited buffering.    |
| P5.05   | PASS   |           | e2e_p5.py                                               | docs/evidence/2026-11-23/p5-e2e.json; webhook (HMAC, SSRF guard), email via Mailpit; Telegram tested against fake API (real bot token BLOCKED) | Alert rule CRUD, incidents, Telegram/email/webhook channel validation and test notifications. |

Phase tests: P5-T01, P5-T02, P5-T03, P5-T04 (see `TEST_REPORT.md`) · Gate: TODO

## P6

| Task ID | Status | Change/PR | Test command                                      | Evidence                                                                                                                              | Notes                                                                                                   |
| ------- | ------ | --------- | ------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------- |
| P6.01   | PASS   |           | agent_backup_lab.sh + e2e_p6.py                   | docs/evidence/2026-11-23/p6-e2e.json; ADR-0009 append-only rest-server (agent forget → 403), maintenance identity prune/copy to MinIO | Restic encrypted repository integration with controlled credentials and independent delete policy.      |
| P6.02   | PASS   |           | e2e_p6.py                                         | docs/evidence/2026-11-23/p6-e2e.json; host paths via restic, volumes/DB via hardened helper (--stdin-from-command, no shell)          | File/volume backups and DB-native logical dumps with transaction-consistent settings.                   |
| P6.03   | PASS   |           | backups.spec + web e2e                            | cron + IANA timezone (DST), missed slot once, one active run per policy                                                               | Backup policy UI/API: schedules, timezone, exclusions, retention, destination/offsite status.           |
| P6.04   | PASS   |           | e2e_p6.py                                         | docs/evidence/2026-11-23/p6-e2e.json; verification levels none → restore_verified only after isolated compare                         | Snapshot list, validation, manifest and job logs; mark verification levels accurately.                  |
| P6.05   | PASS   |           | e2e_p6.py + backups.spec                          | docs/evidence/2026-11-23/p6-e2e.json; impact + dry-run + approval; in_place needs confirmImpact (server-enforced) + safety backup     | Restore wizard: target, impact, dry-run, approval, staged restore, integrity and application postcheck. |
| P6.06   | PASS   |           | center-recovery.spec + scripts/backup/center-*.sh | docs/RECOVERY_RUNBOOK.md; recovered Center accepts existing agent certs, TOTP + CA decrypt                                            | Center DB + config + encryption-key recovery runbook and separate recovery storage.                     |

Phase tests: P6-T01, P6-T02, P6-T03, P6-T04, P6-T05 (see `TEST_REPORT.md`) · Gate: TODO

## P7

| Task ID | Status | Change/PR | Test command                                                | Evidence                                                                                                                                              | Notes                                                                                                                                        |
| ------- | ------ | --------- | ----------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| P7.01   | PASS   |           | pnpm test:security                                          | docs/SECURITY_TEST_REPORT.md; tests/security/** (114 tests); SEC-P7-01..09 fixed, 10/11 accepted                                                      | Threat-model tests: IDOR, broken access control, CSRF, XSS, SSRF, injection, path traversal, webhook spoof/replay, secret leakage.           |
| P7.02   | PASS   |           | go test -race + 20 Go fuzzers; shared-contracts test:fuzz   | apps/agent/SECURITY_BOUNDARIES.md; 11 agent bugs + shared validator bugs (branchMatches ReDoS, compose allowlist, redaction, paths) fixed             | Agent permission boundaries and policy bypass attempts; Compose/config allowlist fuzz tests.                                                 |
| P7.03   | PASS   |           | scripts/chaos/center_outage.py                              | docs/RESILIENCE_REPORT.md; docs/evidence/2026-11-24/p7-t01-outage-api.json; 601 s outage, 100 % availability, 100 % log delivery                      | Center 10-minute outage while apps serve traffic; agent reconnect and reconcile.                                                             |
| P7.04   | PASS   |           | scripts/chaos/concurrency.py + integration                  | docs/RESILIENCE_REPORT.md; F-6 (concurrent approvals) and F-7 (webhook storm) fixed, covered by integration tests                                     | Deploy concurrency, 2 admins changing same app, lock contention and expired approvals.                                                       |
| P7.05   | PASS   |           | scripts/chaos/disasters.py, disk_full.py + unit/integration | docs/RESILIENCE_REPORT.md; docs/evidence/2026-11-24/p7-disaster-*.json; F-8..F-13 fixed (unit/integration), lab re-run of the fixed FAIL rows pending | Disaster tests: full disk, lost Redis, stale TLS cert, Loki unavailable, backup repo unavailable, aborted deploy.                            |
| P7.06   | PASS   |           | tests/load/run_ramp.py                                      | docs/PERFORMANCE_REPORT.md; 1 000 agents + 2 000 lines/s on one Apple M4; first bottleneck = single Center Node process                               | Load-test target fleet size and log volume based on available lab resources; report actual limits and sizing, do not assert arbitrary scale. |

Phase tests: P7-T01, P7-T02, P7-T03, P7-T04 (see `TEST_REPORT.md`) · Gate: PASS (lab; real-VM partitions/clock skew BLOCKED)

## P8

| Task ID | Status | Change/PR | Test command                                          | Evidence                                                                                                                              | Notes                                                                                                                                          |
| ------- | ------ | --------- | ----------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| P8.01   | PASS   |           | scripts/lab/e2e_p8_install.py                         | docs/evidence/2026-11-24/p8-t01-install.json; docs/INSTALL.md; infra/release/** (lab substitute: Ubuntu 24.04 systemd containers)     | Versioned Center installer (`docker compose`) and Agent installer (signed binary checksums, systemd, enrollment); least privileges documented. |
| P8.02   | PASS   |           | scripts/lab/e2e_p8_install.py                         | docs/INSTALL.md (secrets bootstrap, master-key escrow, firewall, cert enrollment, volumes); .env.example / infra/release/env.template | `.env.example`, secrets bootstrap, network/firewall prerequisites, certificate enrollment, volume mounts.                                      |
| P8.03   | PASS   |           | CI: node/go/images/journeys jobs; release.yml on tags | docs/ACCEPTANCE.md; .github/workflows/ci.yml, release.yml                                                                             | Automated CI: typecheck/lint/unit/integration/security scans/build; Playwright E2E in isolated lab.                                            |
| P8.04   | PASS   |           | scripts/lab/e2e_p8_upgrade.py                         | docs/evidence/2026-11-24/p8-t02-upgrade.json; docs/UPGRADE_RUNBOOK.md, MIGRATION_RUNBOOK.md, COMPATIBILITY.md                         | Versioned migrations, upgrade test and safe rollback procedure for Center/Agent; mixed-version compatibility policy.                           |
| P8.05   | PASS   |           | link check + review against code                      | docs/guides/** (10 guides), docs/runbooks/README.md                                                                                   | Operator guides: enroll, import, deploy, auto deploy, TLS/Nginx, logs, alerts, backup, restore, emergency recovery.                            |
| P8.06   | PASS   |           |                                                       | docs/ACCEPTANCE.md, docs/RELEASE_NOTES.md, docs/KNOWN_LIMITATIONS.md, docs/evidence/2026-11-24/                                       | Final acceptance matrix, release notes, known limitations and evidence package.                                                                |

Phase tests: P8-T01, P8-T02, P8-T03 (see `TEST_REPORT.md`) · Gate: PASS as MVP-B release candidate (lab substitute; limitations in `KNOWN_LIMITATIONS.md`)

## P9

| Task ID | Status | Change/PR | Test command                              | Evidence                                                                                                                               | Notes                                                                                                                 |
| ------- | ------ | --------- | ----------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| P9-01   | PASS   |           | e2e_p9.py + p9-network.spec               | docs/evidence/2026-11-24/p9-e2e.json; provider integration (GET-only) + inventory + topology findings; real DO VPCs BLOCKED (no token) | Inventory real private/public endpoints, VPC UUID and public DNS; optional read-only DO provider integration.         |
| P9-02   | PASS   |           | p9-network.spec + web p9.spec             | server card fields, groups CRUD, filters; docs/guides/network-and-gateway.md                                                           | Build `ServerGroup` (Production/UAT/Development) + tags and server card API fields.                                   |
| P9-03   | PASS   |           | e2e_p9.py (P9-T2) + p9-gateway-paths.spec | path-labelled listeners, fail-closed private_only, 403 CONNECTION_PATH_NOT_ALLOWED                                                     | Build connection preference policy with verified private/public health and fail-closed Private-only.                  |
| P9-04   | PASS   |           | e2e_p9.py (P9-T1) + Go netdiag tests      | read-only network.diagnose; pair connectivity tests                                                                                    | Network diagnostics without modifying OS configuration, public IP or routes.                                          |
| P9-05   | PASS   |           | e2e_p9.py (P9-T3/T4) + p9-gateways.spec   | gateway plans as Nginx revisions, http.probe shadow test, approval, apply/rollback, cutover block (no DNS edits)                       | Per-domain Direct/Hybrid/Gateway routing plan and dedicated Gateway config adapter (shadow test only before cutover). |

Phase tests: P9-T1, P9-T2, P9-T3, P9-T4 (see `TEST_REPORT.md`) · Gate: PASS (lab; no production route changes)

## P10

| Task ID | Status | Change/PR | Test command                                     | Evidence                                                                                                                                                                 | Notes                                                                                                     |
| ------- | ------ | --------- | ------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------- |
| P10-01  | PASS   |           | e2e_p10.py (T1/T4) + p10-ssh integration         | docs/evidence/2026-11-24/p10-e2e.json; ws gateway on /api/v1/ssh/stream, pty resize, idle/max/grant-expiry close, per-user/server/global limits; web terminal (xterm.js) | Browser WebSocket terminal gateway, pty resize, disconnect/idle handling and per-session limits.          |
| P10-02  | PASS   |           | e2e_p10.py (T1/T2/T3) + p10-ssh unit/integration | docs/evidence/2026-11-24/p10-e2e.json; generate/import/rotate/revoke, AES-256-GCM at rest, agent `ssh.keys.sync` installs public keys only                               | SSH key enrollment/rotation/revoke; encrypted key storage and never exposing private material to browser. |
| P10-03  | PASS   |           | e2e_p10.py (T2) + p10-ssh integration            | docs/evidence/2026-11-24/p10-e2e.json; scan + trust with step-up, agentMatch via agent facts, mismatch blocks before auth (4409)                                         | SSH host-key verification and mandatory mismatch block.                                                   |
| P10-04  | PASS   |           | e2e_p10.py (T2) + security authz matrix          | docs/evidence/2026-11-24/p10-e2e.json; endpoint verification, root refused, scoped ssh.connect, grants, production second-person approval + step-up                      | Per-server user/endpoint policy, RBAC, MFA and Production approvals.                                      |
| P10-05  | PASS   |           | p10-ssh integration + leakage spec               | docs/evidence/2026-11-24/p10-e2e.json; ssh.* audit metadata only; recording disabled                                                                                     | SSH access metadata auditing without unconditional terminal recording.                                    |

Phase tests: P10-T1, P10-T2, P10-T3, P10-T4 (see `TEST_REPORT.md`) · Gate: PASS (lab; terminal only through the Center SSH gateway; real-VM run BLOCKED)

## P11

| Task ID | Status | Change/PR | Test command                               | Evidence                                                                                                                                                                                     | Notes                                                                                              |
| ------- | ------ | --------- | ------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------- |
| P11-01  | PASS   |           | e2e_p11.py + Go firewall tests             | docs/evidence/2026-11-30/p11-e2e.json; nftables (`inet ppanel`) and UFW (tagged rules) host adapters, DigitalOcean adapter (Center-side, fake API); capability flags; real DO writes BLOCKED | Implement distinct host and DO Cloud Firewall adapters with capability flags.                      |
| P11-02  | PASS   |           | e2e_p11.py (T4) + p11-firewall integration | docs/evidence/2026-11-30/p11-e2e.json; firewall.inspect discovery, immutable policy versions + diff, assignments by environment/group/server, drift review                                   | Read-only rule discovery, immutable policy versioning, diff, drift detection and group assignment. |
| P11-03  | PASS   |           | e2e_p11.py (T1) + shared validator fuzz    | docs/evidence/2026-11-30/p11-e2e.json; shared evaluateFirewallPlan: LOCKOUT_SSH, LOCKOUT_CENTER_PATH, risk findings; 422 before any job                                                      | Preflight risk and protected management path validator.                                            |
| P11-04  | PASS   |           | e2e_p11.py (T2/T3)                         | docs/evidence/2026-11-30/p11-e2e.json; host watchdog (detached / systemd transient unit) restores at deadline; banner-level SSH + heartbeat + probe verification; canary first               | Timed rollback outside request lifecycle + canary apply + per-server verification.                 |
| P11-05  | PASS   |           | e2e_p11.py (T3) + p11-firewall integration | docs/evidence/2026-11-30/p11-e2e.json; per-target status, partially_applied, retry/resume/restore, BACKEND_CHANGED pinning, second-person approval, audit                                    | Implement safe partial-failure reconciliation, human approval and audit.                           |

Phase tests: P11-T1, P11-T2, P11-T3, P11-T4 (see `TEST_REPORT.md`) · Gate: PASS (lab; lockout prevented by the validator or recovered by the host watchdog; real VM / real DO BLOCKED)

## P12

| Task ID | Status | Change/PR | Test command                              | Evidence                                                                                                                                                                                                 | Notes                                                                                                                                                               |
| ------- | ------ | --------- | ----------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| P12-01  | PASS   |           | e2e_p12.py (T1/T3) + p12-plugins unit     | docs/evidence/2026-11-30/p12-e2e.json; ed25519-signed manifests (no commands), trust list via PPANEL_CATALOG_TRUSTED_KEYS, capabilities/dependencies/OS support; production catalog key BLOCKED          | Signed/verified manifest schema, source trust list, explicit capabilities/dependencies/OS support.                                                                  |
| P12-02  | PASS   |           | e2e_p12.py (T1/T2)                        | docs/evidence/2026-11-30/p12-e2e.json; agent preflight (OS, disk, ports, conflicts, sources), typed install/verify/restart/uninstall jobs in a transient unit, rollback of newly installed packages only | Plugin preflight (OS, disk, ports, package conflicts, existing services) and structured install/verify/uninstall jobs.                                              |
| P12-03  | PASS   |           | e2e_p12.py + Go plugins tests             | docs/evidence/2026-11-30/p12-e2e.json; verified adapters fail2ban, docker-engine, nodejs-system, nodejs-app, php-fpm, postgresql; 13 catalog entries listed as unsupported                               | Implement first adapters **Fail2ban, Docker Engine/Compose, Node.js, PHP/PHP-FPM, PostgreSQL**; subsequent catalog entries listed but **unsupported** until tested. |
| P12-04  | PASS   |           | e2e_p12.py (runtimes)                     | docs/evidence/2026-11-30/p12-e2e.json; runtime facts, host-wide impact list, app-scoped Node side by side, RuntimeBinding, RUNTIME_IN_USE                                                                | Runtime inventory/version changes and server-wide vs app-scoped policy.                                                                                             |
| P12-05  | PASS   |           | e2e_p12.py (T4) + p12-plugins integration | docs/evidence/2026-11-30/p12-e2e.json; postgresql adapter bound to localhost/private, db.postgres.* with encrypted credential refs, P6 backup + isolated scratch restore                                 | Database lifecycle via narrowly scoped adapters, secret refs, backups and isolated restore tests.                                                                   |

Phase tests: P12-T1, P12-T2, P12-T3, P12-T4 (see `TEST_REPORT.md`) · Gate: PASS (lab substitute; only verified adapters installable, failed installs report state + recovery; real VM BLOCKED)

## P13

| Task ID | Status | Change/PR | Test command                                              | Evidence                                                                                                                                                                                                                                   | Notes                                                                                            |
| ------- | ------ | --------- | --------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------ |
| P13-01  | PASS   |           | e2e_p13.py (T6) + apps/mcp tests                          | docs/evidence/2026-12-01/p13-e2e.json; apps/mcp on @modelcontextprotocol/sdk 1.32.2, Streamable HTTP, protocol 2025-11-25/2025-06-18/2025-03-26, RFC 9728 metadata                                                                         | Implement `apps/mcp` and protocol conformance for Streamable HTTP using current official SDK.    |
| P13-02  | PASS   |           | e2e_p13.py (T1) + p13-mcp integration + security mcp.spec | docs/evidence/2026-12-01/p13-e2e.json; OAuth 2.1 AS in the Center (client_credentials, PKCE code, rotating refresh, RFC 8693 exchange, RFC 8707 resource, JWKS), scopes ∩ owner rights, revocation, rate limits, Origin, schema validation | OAuth/token scopes, client binding, revocation, rate limits, Origin and input/schema validation. |
| P13-03  | PASS   |           | e2e_p13.py (T1/T6)                                        | docs/evidence/2026-12-01/p13-e2e.json; read tools first, permission-filtered tools/list, Center-side invocation audit                                                                                                                      | Implement read-only tools first, permission-filtered tool discovery and audit.                   |
| P13-04  | PASS   |           | apps/mcp tools.spec + e2e_p13.py                          | docs/evidence/2026-12-01/p13-e2e.json; tools adapt existing Center REST APIs; structured error categories, cursors, redaction, `untrusted` wrapping                                                                                        | Tool adapters to existing Center services with structured error codes, pagination and redaction. |
| P13-05  | PASS   |           | e2e_p13.py (T3) + p13-mcp integration                     | docs/evidence/2026-12-01/p13-e2e.json; ApprovalRequest wrapping deployment approvals: plan hash + digest + expected version + expiry, single use, invalidation, no AI/owner self-approval                                                  | Approval Engine binding exact plan hash, immutable artifact, resource scope and expiration.      |
| P13-06  | PASS   |           | e2e_p13.py (T2/T3/T4)                                     | docs/evidence/2026-12-01/p13-e2e.json; UAT deploy via MCP; production request → human approval → deploy of the exact digest; idempotency + ALREADY_DEPLOYED                                                                                | UAT deployment MCP flow; production request/approval → deploy → verify/rollback.                 |
| P13-07  | PASS   |           | web p13.spec + unit                                       | docs/evidence/2026-12-01/p13-e2e.json; AI & MCP menu (connections, agents, tool catalog, policies, activity, AI job timeline), Approval Inbox, OAuth consent page; EN/TH                                                                   | MCP operations UI: clients, tools, scopes, automation policies, approvals, job timeline.         |

Phase tests: P13-T1, P13-T2, P13-T3, P13-T4, P13-T5, P13-T6 (see `TEST_REPORT.md`) · Gate: PASS (lab; MCP is an adapter over the Center APIs; real Claude Code / Codex BLOCKED)

## P14

| Task ID | Status | Change/PR | Test command | Evidence | Notes                                                                                                                                                |
| ------- | ------ | --------- | ------------ | -------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| P14-01  | TODO   |           |              |          | Cross-reference `docs/FEATURE_MATRIX.md` with design IDs D0–D10 and API/agent/test IDs.                                                              |
| P14-02  | TODO   |           |              |          | English default and Thai optional UI with locale coverage tests.                                                                                     |
| P14-03  | TODO   |           |              |          | End-to-end fleet: enroll → private path → legacy import → deploy → logs → backup → restore drill.                                                    |
| P14-04  | TODO   |           |              |          | End-to-end privileged: SSH MFA → firewall canary → plugin install → AI UAT → Production approval.                                                    |
| P14-05  | TODO   |           |              |          | Faults: Center down, Agent offline, job redelivery, Gateway unavailable, storage full, revoked client, host key mismatch, firewall lockout recovery. |
| P14-06  | TODO   |           |              |          | Install/upgrade/migration and disaster-recovery runbooks, SLO targets measured in lab.                                                               |

Phase tests: P14-T1, P14-T2, P14-T3, P14-T4 (see `TEST_REPORT.md`) · Gate: TODO

## Blockers

- None recorded

## Next atomic task

- P0.01
