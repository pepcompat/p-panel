# pPanel — Service level objectives (P14-06)

Targets for **one Center** (single API process, single PostgreSQL, single MCP replica; no HA — see
`docs/KNOWN_LIMITATIONS.md`) and the measured values from the lab. Script: `scripts/perf/slo.py`; evidence:
`docs/evidence/2026-12-01/certification/slo.json`.

> **LAB ONLY.** The measurements below come from the P8 Ubuntu substitute (`infra/lab/ubuntu`): the Center
> (`install.sh --with-mcp`, 0.9.0-rc.1) runs in a privileged Ubuntu 24.04 systemd container with its own
> Docker Engine, and two agents run in two more containers — all on one Docker Desktop VM on an Apple M4
> laptop. The numbers show the release works within the targets on that setup. They are not a capacity
> claim and not a measurement of production hardware; fleet-scale numbers are in `docs/PERFORMANCE_REPORT.md`
> (P7 load ramp, up to 2 000 fake agents). Re-measure on the production host before relying on them.

## 1. How it is measured

`python3 -I scripts/perf/slo.py --out docs/evidence/<date>/certification/slo.json` right after
`scripts/lab/e2e_p8_install.py --keep-creds` (fresh install, two agents, MCP enabled). Everything goes through
`docker exec`: HTTP requests start on `ppanel-lab-ubuntu-node-1` and go through the Center's TLS proxy
(`https://center.ppanel.lab`, verified CA), like a browser or AI client would; database timings use the
Center's PostgreSQL clock. No host port is used. Tokens reach curl through a config on stdin, never argv.

| SLO                       | Method                                                                                                                                                                                                            |
| ------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| API p95, key reads        | 100 sequential authenticated requests per route over one keep-alive TLS connection (50 for `/metrics/fleet`, which is rate limited at 60/min per user); curl `time_total`; the handshake request excluded         |
| Heartbeat freshness       | `now() − servers.last_heartbeat_at` for every agent, every 2 s for 60 s                                                                                                                                           |
| Job dispatch latency      | 20 sequential `inventory.collect` jobs over both agents: `jobs.leased_at − created_at` (dispatch) and `finished_at − created_at` (complete)                                                                       |
| UAT deploy duration       | container deploy to a `uat` server                                                                                                                                                                                |
| Backup + `restore_test`   | Center DB: `backup-center.sh dump`, then restore of that dump into a scratch database + row-count/schema check (RTO of the Center DB); the upgrade test's `rollback.sh` time is attached as the full restore path |
| MCP `tools/call` p95      | 40 sequential `tools/call w3_servers_list` in one MCP session (client_credentials token) through the proxy; each call does its own token exchange with the Center                                                 |
| Center restart → fleet up | `docker compose restart api`; API healthy through the proxy; every agent has a heartbeat newer than the restart                                                                                                   |

## 2. Targets and lab measurements (2026-12-01, 0.9.0-rc.1)

<!-- measured values: docs/evidence/2026-12-01/certification/slo.json (ranAt 2026-12-01T04:43:31Z, commit 60db030, dirty tree) -->

| SLO                                             | Target (one Center)           | Measured (lab)                                                               | Verdict |
| ----------------------------------------------- | ----------------------------- | ---------------------------------------------------------------------------- | ------- |
| API p95, key reads (each route)                 | ≤ 300 ms                      | worst route p95 55.4 ms; all routes p50 6.8 / p95 24.4 / p99 52.4 ms (n=544) | MET     |
| Heartbeat freshness (p95 age; interval 15 s)    | ≤ 30 s (stale at 45 s)        | p95 15.0 s, max 15.7 s (n=60)                                                | MET     |
| Job dispatch (created → leased, p95)            | ≤ 2 s                         | p50 5.0 / p95 34.0 ms (n=20)                                                 | MET     |
| Job complete, `inventory.collect` (p95)         | ≤ 10 s                        | p50 80.0 / p95 333.0 ms, 20/20 succeeded                                     | MET     |
| UAT deploy duration (p95, cached image)         | ≤ 180 s                       | — (substitute nodes have no Docker Engine)                                   | BLOCKED |
| Center DB backup (`backup-center.sh dump`)      | ≤ 120 s                       | 1.11 s (55643 bytes gzip)                                                    | MET     |
| Center DB `restore_test` RTO (restore + verify) | ≤ 15 min                      | 5.28 s, verified True; full `rollback.sh` restore 19 s                       | MET     |
| Managed-host backup + `restore_test`            | backup ≤ 15 min, RTO ≤ 30 min | — (substitute nodes have no restic / rest-server)                            | BLOCKED |
| MCP `tools/call` p95 (read tool)                | ≤ 1 s                         | p50 104.1 / p95 215.4 / p99 253.6 ms (n=39)                                  | MET     |
| Center restart → fleet reconnected              | ≤ 120 s                       | API healthy 15.6 s, 2 agents reconnected 25.0 s                              | MET     |

Why these targets: a single Center serves interactive operators (sub-second reads), agents heartbeat every 15 s
and are `stale` after 45 s (so twice the interval is the freshness bound), jobs are pushed to a held long-poll
(seconds, not minutes), the agent reconnect back-off is bounded, and the MCP path adds one token exchange per
call on top of an API read. The backup/RTO targets are for a Center database of up to a few GB; the dump and
restore scale linearly with its size (`docs/RECOVERY_RUNBOOK.md` §5).

## 3. BLOCKED items and next actions

| SLO                                | Why it is blocked here                                                                   | Next action                                                                                                                           |
| ---------------------------------- | ---------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| UAT deploy duration                | the substitute's nodes run no Docker Engine (`infra/lab/ubuntu/README.md`), so no deploy | take the deploy timing from the P4 lab run in `scripts/lab/e2e_p14_fleet.py` step 3 (`lab-node-b` + `lab-dind`), then measure on a VM |
| Managed-host backup + restore_test | no restic / rest-server on the substitute nodes                                          | take backup and `restore_test` timings from `e2e_p14_fleet.py` step 5 (P6 lab: `lab-backup`, `lab-node-a/b`), then measure on a VM    |
| All SLOs on production hardware    | no VM / production host is available                                                     | run `scripts/perf/slo.py` against a real install (same script; it only needs the lab credentials file and `docker exec` access)       |

## 4. Using the SLOs

- They are **objectives**, not alerts. The bundled alert rules (`docs/RESILIENCE_REPORT.md`) cover the hard
  failures: server offline, job failures, backup failures.
- Breaching the heartbeat or restart objective with a healthy Center usually means network trouble on the
  agent path (`:4443`), not Center load; see `docs/NETWORK_TOPOLOGY.md`.
- The MCP objective excludes approvals: production deploys requested by an AI client wait for a human by design.
