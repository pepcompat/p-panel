# pPanel 0.9.0-rc.1 — certification (P14)

Contract: [`P14_CERTIFICATION_CONTRACT.md`](P14_CERTIFICATION_CONTRACT.md). Gate (brief §P14): a deployable release
only after every mandatory security, migration and restore acceptance test passes; exceptions need an explicit
sign-off and are never hidden.

## 1. Verdict

**Release candidate, certified in the lab, with listed exceptions.** On commit `8276200` every lab suite passed,
except one upgrade test that the lab disk could not hold (§2.2). No product defect is open. The release is **not**
certified for production until the user signs off the exceptions in §3. Each of them needs a real machine,
credentials or a design that the lab does not have.

| Item                 | Value                                                                                                                                     |
| -------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| Version              | `0.9.0-rc.1` (api, web, mcp, agent)                                                                                                       |
| Certified commit     | `8276200` (code). The docs and test-harness fixes from this certification follow in the next commit; that commit changes no product code. |
| Run                  | `scripts/lab/certify.sh --with-journeys`, 2026-12-01 08:01–09:26 UTC, then targeted reruns until 09:43 UTC                                |
| Target               | lab only: Docker Desktop on macOS (Apple silicon), container lab nodes, Ubuntu 24.04 systemd containers as the P8 substitute              |
| Lab steps            | full run 312 steps (308 pass, 2 fail) + reruns 25 steps (24 pass, 1 fail). Final: 20 of 21 suites PASS; p8-upgrade 7/8 (§2.2)             |
| Evidence             | [`evidence/2026-12-01/certification/`](evidence/2026-12-01/certification/) (`summary.json`, `rerun/`, `rerun-chaos/`)                     |
| Secret scan (P14-T3) | `scripts/security/scan-artifacts.py`: 0 findings in 331 artifact files (`secret-scan.json`); self-test 21 rules                           |

## 2. Certification run (commit 8276200)

### 2.1 Suites

| Suite                | Covers                                                        | Steps     | Result                | Evidence (under `evidence/2026-12-01/certification/`) |
| -------------------- | ------------------------------------------------------------- | --------- | --------------------- | ----------------------------------------------------- |
| p3                   | P3-T01..T05 legacy Nginx discovery, import, apply, revert     | 19/19     | PASS (lab)            | `p3-e2e.json`                                         |
| p4                   | P4-T02, T04, T06, T07 container deploy, approval, rollback    | 15/15     | PASS (lab)            | `p4-e2e.json`                                         |
| p4b                  | P4-T01 lab pipeline, P4-T03 Git builds and webhooks           | 15/15     | PASS (lab)            | `p4b-e2e.json`                                        |
| p5                   | P5-T01..T04 metrics, logs, redaction, alerts                  | 7/7       | PASS (lab)            | `p5-e2e.json`                                         |
| p6                   | P6-T01..T04 backup, verify, restore wizard, scratch restore   | 11/11     | PASS (lab)            | `p6-e2e.json`                                         |
| chaos-setup-fleet    | chaos fleet                                                   | 4/4       | PASS (lab)            | `chaos/p7-setup-fleet.json`                           |
| chaos-no-replay      | P7-T02 no replay of mutating jobs                             | 9/9 rerun | PASS (lab), §2.2      | `rerun-chaos/chaos/p7-t02-no-replay.json`             |
| chaos-nginx-failsafe | P7-T04                                                        | 6/6       | PASS (lab)            | `chaos/p7-t04-nginx-failsafe.json`                    |
| chaos-center-outage  | P7-T01 (2-minute API outage; P7 ran 10 min)                   | 11/11     | PASS (lab)            | `chaos/p7-t01-outage-api.json`                        |
| chaos-disk-full      | storage-full drill                                            | 8/8       | PASS (lab)            | `chaos/p7-disaster-disk-full.json`                    |
| p14-fleet            | P14-03 private path → import → deploy → logs → backup/restore | 10/10     | PASS (lab)            | `p14-fleet.json`                                      |
| p9                   | P9-T1..T4 private networking and Gateway                      | 18/18     | PASS (lab)            | `p9-e2e.json`                                         |
| p14-faults           | P14-05, **P14-T1**, **P14-T2**                                | 15/15     | PASS (lab)            | `p14-faults.json`                                     |
| p10                  | P10-T1..T4 SSH                                                | 23/23     | PASS (lab)            | `p10-e2e.json`                                        |
| p11                  | P11-T1..T4 firewall                                           | 17/17     | PASS (lab)            | `p11-e2e.json`                                        |
| p14-privileged       | P14-04 SSH MFA → firewall canary → plugin → AI UAT → prod     | 10/10     | PASS (lab)            | `p14-privileged.json`                                 |
| p12                  | P12-T1..T4 plugins, managed PostgreSQL                        | 32/32     | PASS (lab substitute) | `p12-e2e.json`                                        |
| p13                  | P13-T1..T6 MCP, OAuth, approvals                              | 40/40     | PASS (lab)            | `p13-e2e.json`                                        |
| p8-install           | P8-T01, P14-06 fresh 0.9.0-rc.1 install with MCP              | 32/32     | PASS (lab substitute) | `p8-t01-install.json`                                 |
| p8-upgrade           | P8-T02, P14-06 0.8.0-rc.1 → 0.9.0-rc.1 → rollback             | 7/8       | see §2.2              | `p8-t02-upgrade.json`, `rerun/p8-t02-upgrade.json`    |
| journeys             | P8-T03 J01, J02, J05, J11 (real UI, real API, lab agent)      | 4/4 rerun | PASS (lab), §2.2      | `rerun/p8-t03-journeys.json`                          |

### 2.2 What did not pass the first time, and why

- **chaos-no-replay, step D (test defect, fixed).** The agent is SIGKILLed while `container.restart` runs. The check
  compared the container's start time before and after the kill. Docker finishes a restart it has already accepted
  even if the client dies during the 10 s stop timeout, so the start time changed once. The lab node's Docker events
  show exactly one `restart`, the agent executed the job once, and the Center recorded `AGENT_INTERRUPTED`. The
  check now counts Docker `restart` events. The rerun passed 9/9 with `restartEvents: 1`.
- **journeys.** In the full run, J05 refused to deploy because the lab node's disk was at 90%. This is the DISK_LOW
  preflight working as designed: the lab nodes share the Docker VM disk. `certify.sh` also read the journeys
  evidence wrongly and reported NO_EVIDENCE; that parser is fixed. After the disk was freed, the rerun passed 4/4
  (J01, J02, J05, J11).
- **p8-upgrade (BLOCKED by lab disk on 8276200).** Loading the 0.8 and 0.9 images into the Ubuntu Center pushes the
  Docker VM disk from about 86% to 99%. `upgrade.sh` then correctly refuses to dump ("not enough free space … 223 MB
  < 278 MB") before it changes anything. The forced-failure step expects a different refusal, so it fails; the
  other 7 steps pass. This happened in the run and in the rerun.
  - The full upgrade → rollback test **passed 30/30** at 04:51 UTC on the release code: commit `60db030` plus the
    P14 working tree, with the P14-B-01 fix (`p8-upgrade.json`).
  - Between that run and `8276200` the only product change is step-up on user and role administration
    (SEC-P14-01), which the upgrade path does not use.
  - **Next action:** give Docker Desktop ≥ 40 GB of disk, then run
    `scripts/lab/certify.sh --only p8-upgrade --out docs/evidence/<date>/certification/rerun-p8`.
- **Center disaster recovery (P6-T05).** The integration test fails on macOS Docker Desktop (restic EIO on
  `/var/folders` bind mounts). It passes in CI on Linux, and CI is its evidence.

### 2.3 P14 acceptance

| Test   | Result                          | Evidence                                                                                                                                                                                                                                                                                                     |
| ------ | ------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| P14-T1 | PASS (lab)                      | `p14-faults.json`: with the Center stopped, the managed direct site, the Gateway route and the managed container keep serving; the agents queue and reconnect                                                                                                                                                |
| P14-T2 | PASS (lab)                      | `p14-faults.json`: with `lab-gateway` paused, the gateway-routed domain fails while both direct origins serve; it is recorded as an outage; HA is not claimed (`NETWORK_TOPOLOGY.md`, `KNOWN_LIMITATIONS.md`)                                                                                                |
| P14-T3 | PASS (lab)                      | `secret-scan.json`: 0 findings in 331 artifacts. `tests/security/leakage/cross-module-leakage.spec.ts`: SSH credentials, MCP clients, managed DB, provider token and catalog key absent from every GET route, MCP read tool and log query                                                                    |
| P14-T4 | PASS (lab)                      | `tests/security/high-risk/high-risk.spec.ts` over `HIGH_RISK_MUTATIONS` (22 routes): each is refused without approval or step-up, writes an audit row and exposes a final state. Findings SEC-P14-01 (fixed), SEC-P14-02 and SEC-P14-03 (accepted) in `SECURITY_TEST_REPORT.md`                              |
| P14-01 | PASS                            | `FEATURE_MATRIX.md` (66 features × design IDs × routes/tools × tests × evidence; statuses taken from `TEST_REPORT.md`)                                                                                                                                                                                       |
| P14-02 | PASS                            | `apps/web/tests/unit/i18n-hardcoded.test.ts`, `i18n-th-parity.test.ts`, `tests/e2e/p14-locale.spec.ts` (every top-level route and server tab in TH)                                                                                                                                                          |
| P14-03 | PASS (lab)                      | `p14-fleet.json`                                                                                                                                                                                                                                                                                             |
| P14-04 | PASS (lab)                      | `p14-privileged.json`                                                                                                                                                                                                                                                                                        |
| P14-05 | PASS (lab)                      | `p14-faults.json` (Center down, agent offline, redelivery, idempotency, Gateway down, storage full, revoked MCP client, host-key mismatch, firewall lockout and watchdog)                                                                                                                                    |
| P14-06 | PASS (lab substitute) with §2.2 | install 32/32 on `8276200`; upgrade + rollback 30/30 on the release code before the final commit; runbooks; SLOs in `slo.json` and `SLO.md` (6 met, 0 missed, UAT-deploy SLO BLOCKED because the substitute nodes have no Docker Engine; it is functionally covered by p4 and p14-fleet; backup SLO partial) |

## 3. Acceptance list P0–P14 and exceptions

Statuses come from [`TEST_REPORT.md`](TEST_REPORT.md) (executed evidence only). Every phase's lab E2E was re-run on
`8276200` (§2.1). Unit, integration, security and Playwright suites ran on the same tree (§4).

| Phase | Tests                  | Status                                                                                                |
| ----- | ---------------------- | ----------------------------------------------------------------------------------------------------- |
| P0    | P0-T01, T02            | PASS                                                                                                  |
| P1    | P1-T01..T04            | PASS; T04 container lab                                                                               |
| P2    | P2-T01..T04            | PASS; T03 lite                                                                                        |
| P3    | P3-T01..T05            | PASS (lab), re-run in certification                                                                   |
| P4    | P4-T01..T07            | PASS; **P4-T01 BLOCKED** (GitHub App + ACME); lab pipeline PASS; T03 PHP stand-in for Laravel         |
| P5    | P5-T01..T04            | PASS (lab), re-run                                                                                    |
| P6    | P6-T01..T05            | PASS (lab), re-run; T05 by integration test (CI), not a separate host                                 |
| P7    | P7-T01..T04            | PASS (lab), chaos subset re-run; real-VM partitions and clock skew BLOCKED                            |
| P8    | P8-T01..T03            | PASS (lab substitute); real VM BLOCKED; T02 on 8276200 BLOCKED by lab disk (§2.2)                     |
| P9    | P9-T1..T4              | PASS (lab), re-run; real DO BLOCKED                                                                   |
| P10   | P10-T1..T4             | PASS (lab), re-run                                                                                    |
| P11   | P11-T1..T4             | PASS (lab), re-run; real VM and real DO cloud firewall BLOCKED                                        |
| P12   | P12-T1..T4             | PASS (lab substitute), re-run                                                                         |
| P13   | P13-T1..T6             | PASS (lab), re-run; **P13-T6 BLOCKED** for real Claude Code / Codex (spec-compatible SDK client PASS) |
| P14   | P14-T1..T4, P14-01..06 | PASS (lab) / PASS (lab substitute), §2.3                                                              |
| E2E   | E2E-01..18 (brief §8)  | PASS, except E2E-02 PARTIAL (2 of 3 agents; VMs BLOCKED) and E2E-05 PARTIAL (HTTPS/ACME BLOCKED)      |

### Exceptions that need the user's sign-off before a production release

| #   | Exception                | Affected scope                                                      | Prerequisite                                                | Next action                                                                                  |
| --- | ------------------------ | ------------------------------------------------------------------- | ----------------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| X1  | Real VMs                 | P8-T01/T02, P10–P12 on real hosts, P7 partitions/clock skew, E2E-02 | 3 disposable Ubuntu 24.04 VMs                               | run `install.sh`, `install-agent.sh`, `e2e_p10..p12` and the P7 chaos scenarios against them |
| X2  | Real DigitalOcean        | P9 VPC verification, P11 cloud firewall                             | a DO token on a throwaway project                           | point the provider integration at it; run the P9-T1 and P11 cloud steps                      |
| X3  | Production signing keys  | release `SHA256SUMS.sig`, plugin catalog trust                      | `PPANEL_RELEASE_SIGNING_KEY` secret; an offline catalog key | add the secret, publish the public halves, re-run the release workflow                       |
| X4  | ACME / public DNS        | HTTPS for managed sites (P4-T01, E2E-05)                            | a public test domain                                        | run the P4 HTTPS step against it                                                             |
| X5  | GitHub App               | GitHub App source for builds (P4-T01)                               | GitHub App credentials                                      | install the app on a test repository; run the P4-T01 GitHub path                             |
| X6  | Real Claude Code / Codex | P13-T6 with the named products                                      | the operator's clients and accounts                         | follow `MCP_CLIENT_SETUP.md`; repeat the P13-T6 steps                                        |
| X7  | High availability        | Center, MCP server and Gateway are single instances (P14-T2)        | a failover ingress design (not built)                       | keep critical domains on Direct routing; HA is out of scope for 0.9                          |
| X8  | p8-upgrade on 8276200    | upgrade evidence on the exact final commit (§2.2)                   | ≥ 40 GB Docker VM disk                                      | `scripts/lab/certify.sh --only p8-upgrade`                                                   |

Accepted findings (no sign-off needed beyond this document): SEC-P14-02 (step-up, not a second person, for server
revoke and `private_only`), SEC-P14-03 (the SSH ticket mint is audited when the session opens). See
[`KNOWN_LIMITATIONS.md`](KNOWN_LIMITATIONS.md) for behaviour and UI gaps.

## 4. Suites on the certified tree

| Suite                                    | Result                                                                                                                    |
| ---------------------------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| `pnpm lint`, `pnpm typecheck`            | PASS                                                                                                                      |
| API unit                                 | 300/300                                                                                                                   |
| MCP unit                                 | 45/45                                                                                                                     |
| Web unit                                 | 292/292 (the P9 mock suite timeout raised to 20 s after a timeout under load)                                             |
| API integration (real Postgres)          | 256 passed, 4 skipped, 1 known local failure: P6-T05 center-recovery (restic EIO on macOS; passes on Linux CI)            |
| Security (`pnpm test:security`)          | 172/172                                                                                                                   |
| Go (`go vet`, `go test ./...`)           | PASS (`-race` runs in CI)                                                                                                 |
| Mock Playwright (`pnpm test:e2e`)        | 79/79 (the P9 groups spec asserted on panel text that the server picker already contained; fixed and passed 6/6 repeated) |
| Lab journeys (real UI + API + lab agent) | 4/4 (J01, J02, J05, J11), §2.2                                                                                            |
| gitleaks (`protect --staged`)            | no leaks                                                                                                                  |
| CI on the pushed commit                  | see the GitHub Actions run for the docs commit                                                                            |

## 5. Reproduce

```bash
make -C apps/agent build && cp apps/agent/bin/ppanel-agent-linux-* apps/agent/bin/SHA256SUMS .lab/agent-bin/
scripts/lab/certify.sh --with-journeys          # every suite, sequentially; summary.json in docs/evidence/<date>/certification/
python3 -I scripts/security/scan-artifacts.py --report docs/evidence/<date>/certification/secret-scan.json
```

The run takes about 90 minutes and needs about 10 GB free on the Docker VM disk, more for p8-upgrade (§2.2). It is
lab only: never point it at a real host.

## 6. 0.9.0-rc.2

0.9.0-rc.2 adds the gap closure in `RELEASE_NOTES.md`: additive API fields, one read route and UI forms over existing
routes, with no migration and no agent change. It was verified with lint, typecheck, unit (API 300, MCP 45, web
310), integration (263 passed; the known local P6-T05 EIO), security (172, including an authz probe for the new
route), mock Playwright and CI. The lab E2E suites were not re-run, because rc.2 changes neither the agent nor any
job path. The §1 verdict and the exceptions in §3 carry over unchanged.
