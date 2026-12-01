# P14 contract — integrated security, UX parity and production certification

Brief §P14 + §17 + §18. P14 adds no new product area. It proves the whole system works end to end on **one
commit**, closes the release gaps, and writes the certification. Every workstream codes against this file;
changes go through the lead.
**Gate (brief): a deployable release only after every mandatory security, migration and restore acceptance test
passes. Exceptions need an explicit sign-off and are never hidden.** PASS needs executed evidence (command, time,
commit, target, artifact). BLOCKED needs the missing prerequisite, the affected scope and the exact next action.
Lab only.

## 1. Release target

- Version `0.9.0-rc.1` (the first candidate with P9–P13). Bump with `scripts/release/set-version.sh`.
- The certification run happens on the final commit; evidence goes under `docs/evidence/<date>/certification/`.
- Pushing a release tag needs the user's explicit OK (outward-facing); the lead asks at the end.

## 2. Workstream A — integrated lab E2E (P14-03, P14-04, P14-05, P14-T1, P14-T2)

New scripts. Each chains real Center APIs on one Center instance and **reuses** the phase helpers and lab
profiles; no new product code.

- `scripts/lab/e2e_p14_fleet.py` (P14-03):
  1. enroll a node over the **private path** (P9 forwarder; `private_preferred`);
  2. legacy Nginx discovery + import as Observe (P3);
  3. a managed container deploy to UAT, then production with approval (P4);
  4. the app's logs searchable and a metric visible (P5; observability stack up);
  5. backup policy → run → `restore_test` verified (P6).
- `scripts/lab/e2e_p14_privileged.py` (P14-04):
  1. SSH: key, host key, grant, terminal with step-up (P10, `lab-node-s`);
  2. a shared firewall policy rolled out with a canary on `lab-node-f1/f2`, with approval (P11);
  3. a plugin install with approval (fail2ban on `lab-node-p1`, P12);
  4. an AI client deploying to UAT over MCP, then requesting production → human approval → deploy (P13).
- `scripts/lab/e2e_p14_faults.py` (P14-05, T1, T2). Every fault is asserted; it is never just "ran":

  | Fault               | Expected                                                                                                |
  | ------------------- | ------------------------------------------------------------------------------------------------------- |
  | Center down         | managed sites keep serving, directly and via the Gateway; the agents queue and reconnect                |
  | Agent offline       | server goes stale → offline; workloads keep running; an alert fires                                     |
  | Job redelivery      | no double execution (P2/P7 idempotency)                                                                 |
  | Gateway unavailable | gateway-routed domains fail, the direct origin keeps serving; recorded as an outage (T2); no HA claimed |
  | Storage full        | the preflight refuses with `DISK_LOW` and nothing is half-applied                                       |
  | Revoked MCP client  | 401 on the next call; queued jobs cancelled                                                             |
  | Host-key mismatch   | SSH refused with 4409                                                                                   |
  | Firewall lockout    | blocked by the validator; on a simulated disconnect, restored by the watchdog                           |

  The script may reuse `scripts/chaos/*.py` where they fit.

- `scripts/lab/certify.sh`: runs every phase lab E2E plus the three P14 scripts **sequentially** on the current
  commit:
  - phase E2Es: p3, p4, p4b, p5, p6, p8 install/upgrade, p9, p10, p11, p12, p13;
  - the lab journeys;
  - the chaos subset.

  It brings each lab profile up and down as it goes, so the Docker VM disk stays under ~85% (`docker builder prune`
  between profiles if needed, never volumes). It writes one JSON per suite plus `certification/summary.json`
  (suite, steps, pass/fail/blocked, commit, duration) and stops on nothing: every suite runs and reports.
  Known local-only issue: the restic EIO on macOS `/var/folders` bind mounts (center-recovery). The script records
  it as an environment note, and CI (Linux) is the evidence for that test.

- Ownership: `scripts/lab/**` (new files, plus fixes to existing phase scripts when they break), `scripts/chaos/**`,
  `infra/lab/**`, `infra/compose/lab.yml`, `docs/evidence/**`.

## 3. Workstream B — release, upgrade, runbooks and SLOs (P14-06)

- **MCP in the release:** `infra/release`:
  - `compose.yml` gains an `mcp` service behind compose profile `mcp`;
  - `install.sh` gets `--with-mcp` (or `PPANEL_ENABLE_MCP=1`) and generates `PPANEL_MCP_SERVICE_SECRET`;
  - the API env gets `PPANEL_MCP_RESOURCE_URL=https://<domain>/mcp`;
  - `upgrade.sh` and `rollback.sh` handle the MCP image ref and ID like api/web;
  - `env.template` gains the new variables.
- **Caddy routes:**
  - `/mcp*` and `/.well-known/oauth-protected-resource*` → `mcp:4200`;
  - `/.well-known/oauth-authorization-server*` → `api:4000`;
  - everything else stays as it is.
- **Lab check:** `scripts/lab/e2e_p8_install.py` and `e2e_p8_upgrade.py` are updated or extended on the P8 Ubuntu
  systemd substitute:
  - a fresh install of `0.9.0-rc.1` with MCP passes its smoke test (including MCP metadata and a
    client_credentials `tools/list`);
  - an upgrade from `0.8.0-rc.1` to `0.9.0-rc.1` applies the P9–P13 migrations and keeps data;
  - a rollback to `0.8.0-rc.1` restores the pre-upgrade snapshot.
- **Runbooks** updated for P9–P13 and MCP: `INSTALL.md`, `UPGRADE_RUNBOOK.md`, `MIGRATION_RUNBOOK.md` (P9–P13
  migrations and their rollback notes), `RECOVERY_RUNBOOK.md` (MCP signing keys and service secret, catalog trust
  keys, SSH credentials and DB credentials all under the master key), `DEPLOYMENT_RUNBOOK.md`.
- **SLOs:** `docs/SLO.md` lists the targets, and `scripts/perf/slo.py` measures them in the lab and writes
  `docs/evidence/<date>/certification/slo.json`. Measured:
  - API p95 for key reads;
  - heartbeat freshness;
  - job dispatch latency;
  - UAT deploy duration;
  - backup duration and `restore_test` RTO;
  - MCP `tools/call` p95;
  - Center restart to fleet reconnected.

  Targets are realistic for one Center; the report says lab only.

- Ownership: `infra/release/**`, `scripts/release/**`, `scripts/perf/**`, `scripts/lab/e2e_p8_*.py`,
  `infra/lab/ubuntu/**`, `apps/mcp/Dockerfile`, `docs/INSTALL.md`, `docs/*RUNBOOK*.md`, `docs/SLO.md`,
  `docs/RELEASE_CONTRACT.md`, `docs/COMPATIBILITY.md`, `VERSION` + set-version outputs.

## 4. Workstream C — security sweep, locale coverage, UX parity, feature matrix (P14-01, P14-02, T3, T4)

- **T3, no secrets anywhere:**
  - `scripts/security/scan-artifacts.py` scans every artifact the certification run produces for secret material:
    evidence JSON, Center/MCP/agent logs, Playwright traces, API response captures. It looks for:
    - PEM private keys and OpenSSH key bodies;
    - JWTs;
    - `ppmcs_` / `ppmss_` / `ppe_` / refresh-token prefixes;
    - DB-password, TOTP and restic canaries;
    - AWS/GitHub-style tokens.

    Any hit fails the run. Fixtures and allowlists are explicit.

  - The security suite gains a cross-module leakage test: one world creates SSH credentials, MCP clients, a
    managed DB, a provider token and a catalog key, then calls every GET route, every MCP read tool and the log
    queries, and asserts no secret value appears anywhere.
- **T4, high-risk production mutations:** a single inventory in `packages/shared-contracts` (`HIGH_RISK_MUTATIONS`)
  lists route, risk, approval requirement, audit action and reconciliation state:
  - deploy, rollback;
  - nginx apply;
  - restore;
  - firewall rollout, cloud write;
  - plugin install/uninstall;
  - DB create/drop/rotate;
  - SSH production grant;
  - gateway plan apply;
  - MCP client create/revoke;
  - connection policy `private_only`.

  A security test sweeps it, and for each production mutation proves:
  - it is refused without approval (or step-up, where step-up is the rule);
  - it writes an audit row;
  - it exposes a reconciliation/final state (never a fake success).

- **P14-02, locales:**
  - EN stays the default and TH optional; every key exists in both (the existing test).
  - A test or ESLint rule fails on hard-coded user-visible strings in `apps/web/src/components/**` JSX, with an
    explicit allowlist (brand names, units, code).
  - A Playwright pass renders every top-level route and the server tabs in TH and asserts no missing-key marker and
    no untranslated English UI label (command output and logs excluded).
- **UX parity:** fix the known gaps that are cheap and visible, and list the rest honestly in
  `docs/KNOWN_LIMITATIONS.md`. Known gaps:
  - the server card's Public badge on private-only nodes;
  - display labels missing in older views (actor/target names, `container.runtimeState`);
  - the fleet-wide Nginx revision approvals list (now that the Approval Inbox exists, fold them in);
  - P6 dry-run listing and latest-verification fields;
  - the mock Playwright suite's timing flakes under full parallel load (stabilise or serialise the flaky specs).
- **P14-01:** `docs/FEATURE_MATRIX.md` cross-references every feature with:
  - design IDs D0–D10;
  - API route / MCP tool;
  - agent capability;
  - test IDs and evidence path;
  - a status taken from `TEST_REPORT.md`, never a guessed PASS.
- Ownership: `apps/web/**`, `apps/api/**` (small fixes only, coordinated through the lead),
  `packages/shared-contracts/**` (the inventory), `tests/security/**`, `scripts/security/**`,
  `docs/FEATURE_MATRIX.md`, `docs/SECURITY_TEST_REPORT.md` (P14 section).

## 5. Lead

This file, `docs/CERTIFICATION.md` (the final verdict), `docs/IMPLEMENTATION_STATUS.md`, `docs/TEST_REPORT.md`,
`docs/KNOWN_LIMITATIONS.md`, `docs/RELEASE_NOTES.md`, `docs/RISKS.md`, `docs/DECISIONS.md`,
`docs/ARCHITECTURE.md` and `docs/NETWORK_TOPOLOGY.md` (Gateway-is-a-single-point note, T2).

`CERTIFICATION.md` lists every acceptance test from P0–P14 with:

- PASS (lab), PASS (lab substitute) or BLOCKED;
- the evidence path;
- for BLOCKED, the prerequisite and the next action.

It records the explicit exceptions that need the user's sign-off: real VMs, real DigitalOcean, the production
catalog and release signing keys, ACME/public DNS, the GitHub App, real Claude Code/Codex, and HA.

## 6. As built (2026-12-01)

- Certified commit `8276200`; verdict and exceptions in `docs/CERTIFICATION.md`.
- `certify.sh` runs 21 suites (the contract's list plus `chaos-setup-fleet` and p8 install/upgrade as two suites).
  `--only` accepts a suite inside a group (`--only chaos-no-replay` also brings up the chaos fleet). The journeys
  evidence uses its own schema (one entry per Playwright test), which `_certify.py` reads.
- The disk guard prunes the build cache only. A suite that still meets ≥ 90% reports it as an environment problem:
  J05 and the node preflights return DISK_LOW and are BLOCKED, never a product FAIL. p8-upgrade needs about 5 GB free
  on top of the base lab.
- Workstream findings fixed in P14:
  - P14-B-01: N-1 pre-release agents were flagged outdated.
  - SEC-P14-01: user and role administration had no step-up.
  - The P11–P13 migrations had no ROLLBACK.md.
  - Fixed test defects: the chaos no-replay restart check, the journeys evidence parser and the P9 mock suite timeout.
- Accepted: SEC-P14-02, SEC-P14-03.
- API gaps, listed in `KNOWN_LIMITATIONS.md` instead of being built:
  - no fleet-wide Nginx approvals list;
  - no `container.runtimeState`;
  - no backup `lastRun.verifiedAt`;
  - some audit display names missing.
