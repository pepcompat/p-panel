# P11 contract — federated firewall policies and safe changes

Brief §P11 + §13.1 item 3 + design §10.4 / D7-03, D7-04. Every P11 workstream codes against this file; changes go
through the lead. All routes under `/api/v1`, COMPATTANA envelopes, camelCase bodies, snake_case filter fields.
**Gate: management lockout is prevented (validator) or deterministically recovered (host-side timed rollback) in the
lab. Lab only — never touch a production host firewall or a real DigitalOcean Cloud Firewall.**

## 0. Principles

1. **Structured rules only.** Rules are a strict schema (§1). No raw `nft`/`ufw`/`iptables` text is ever accepted
   from users, plugins or AI; the agent renders commands itself from the schema with fixed templates.
2. **Preserve what exists.** pPanel owns only its own objects: the nftables table `inet ppanel`, UFW rules whose
   comment starts with `ppanel:`, and DigitalOcean firewalls explicitly put under management. Everything else is
   discovered, shown as `external` and never modified. A packet must pass both pPanel's rules and any existing ones.
3. **Validate before apply.** A pure validator (in `packages/shared-contracts`, so the web shows the same result)
   simulates the effective ruleset against the protected management paths. A blocking finding stops the plan
   before any job is queued.
4. **Recover without the Center.** Every host apply arms a watchdog process on the host that restores the previous
   pPanel ruleset at a deadline unless the Center confirms. It survives agent crashes and Center outages.
5. **Canary, approval, honest status.** Multi-target rollouts start with a canary; production targets need a second
   person's approval with step-up; a partially applied rollout is shown as such, never as green.

## 1. Rule schema (shared-contracts `firewall.ts`)

```ts
FirewallRule = {
  id: string;                 // stable within a version, ^[a-z0-9-]{1,40}$
  direction: 'in' | 'out';
  action: 'allow' | 'deny';
  protocol: 'tcp' | 'udp' | 'icmp' | 'any';
  ports?: string;             // '22' | '8000-8100' | '80,443' (≤ 10 items, 1–65535); only for tcp/udp
  sources?: Address[];        // in: who may connect (default ['any'])
  destinations?: Address[];   // out: where to (default ['any'])
  interface?: string;         // ^[a-zA-Z0-9_.-]{1,15}$  (host only)
  comment?: string;           // ≤ 64, ^[A-Za-z0-9 ._:-]*$
}
Address = { kind: 'any' } | { kind: 'cidr', value: string /* IPv4/IPv6 CIDR or IP */ }
        | { kind: 'server', serverId } | { kind: 'group', groupId } | { kind: 'center' }
PolicyDefaults = { inbound: 'accept' | 'drop'; outbound: 'accept' | 'drop' }
```

- ≤ 200 rules per version. `server`/`group` resolve to the servers' known private + public IPv4s (P9 data);
  `center` resolves to `PPANEL_CENTER_SOURCE_CIDRS` (comma list; the Center's egress addresses as servers see them).
  Unresolvable references → plan error `ADDRESS_UNRESOLVED`.
- **Mandatory baseline** (rendered first on host backends, not removable, shown as `origin: baseline`): accept
  `lo`, accept `ct state established,related`.
- Semantics: first match wins in this order — baseline, then policies by scope precedence **server > group >
  environment**, then assignment `priority` (lower first), then rule order; then the defaults of the
  highest-precedence policy that is assigned. This is also the simulation order.

## 2. Backends and capability flags (P11-01)

| Backend    | Where                                                                                                                          | Capabilities                                                                                                                                                                                                                                  |
| ---------- | ------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `nftables` | agent, table `inet ppanel` (input/output base chains, priority `filter - 1`, policy accept; defaults rendered as a final rule) | ingress, egress, deny, ranges, ipv6, interfaces, defaults, atomicApply (`nft -f` single transaction), timedRollback                                                                                                                           |
| `ufw`      | agent, rules tagged `ppanel:<ruleId>:<versionSha8>`                                                                            | ingress, egress, deny, ranges, ipv6, interfaces; **no** defaults (host defaults untouched → `CAPABILITY_UNSUPPORTED` if a policy sets non-accept defaults), atomicApply false (sequential, snapshot of `/etc/ufw/user*.rules`), timedRollback |
| `do_cloud` | Center → DigitalOcean API (provider integration, P9)                                                                           | ingress, egress, ranges, ipv6, **no deny**, no interfaces, no defaults (DO is allow-list; implicit deny), centerTimedRollback                                                                                                                 |

- Detection: agent facts + `firewall.inspect` report `{ nftables: { available, version }, ufw: { available, active,
version }, iptablesMode: 'nft'|'legacy'|null }`. Backend choice per server: `ufw` if UFW is active, else
  `nftables` if available, else none (`BACKEND_UNAVAILABLE`). Shown with capability badges.
- A rule needing a capability the target backend lacks → blocking `CAPABILITY_UNSUPPORTED` (no silent dropping).
- DO writes need the integration flag `firewallWrite: true`, set only through
  `POST /provider-integrations/:id/firewall-write { enabled }` (`policies.manage`, step-up, audited). Real DO writes
  are BLOCKED in this project (no token; never production); the lab uses `lab-do-fake`.

## 3. Data model (migration `20261201100000_p11_firewall`)

| Model (table)                                        | Fields                                                                                                                                                                                                                                           |
| ---------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `FirewallBackend` (`firewall_backends`)              | `id, kind ('nftables'\|'ufw'\|'do_cloud'), server_id?, provider_integration_id?, external_id? (DO firewall id), name, capabilities json, status ('ok'\|'unavailable'\|'error'), detected_at`                                                     |
| `FirewallPolicy` (`firewall_policies`)               | `id, name (unique), description, target_kind ('host'\|'cloud'), created_by, created_at, archived_at?`                                                                                                                                            |
| `FirewallPolicyVersion` (`firewall_policy_versions`) | `id, policy_id, version (int, unique per policy), rules json, defaults json, sha256, note, created_by, created_at` — **immutable**                                                                                                               |
| `FirewallAssignment` (`firewall_assignments`)        | `id, policy_id, scope_type ('environment'\|'group'\|'server'\|'cloud_firewall'), scope_id, priority (int, default 100), created_by, created_at`; unique `(policy_id, scope_type, scope_id)`                                                      |
| `FirewallObservation` (`firewall_observations`)      | `id, server_id?, backend_id, inspected_at, ppanel_sha256, ppanel_rules json, external json, raw_sha256, drift (bool), drift_reviewed_at?, drift_reviewed_by?` (latest per backend kept + history)                                                |
| `FirewallRollout` (`firewall_rollouts`)              | `id, policy_id, version_id, status, plan json, plan_hash, approval_required, approved_by?, approved_at?, canary_target_ids text[], batch_size, rollback_after_sec, acknowledged_risks text[], created_by, created_at, started_at?, finished_at?` |
| `FirewallRolloutTarget` (`firewall_rollout_targets`) | `id, rollout_id, backend_id, server_id?, stage ('canary'\|'batch'), position, status, apply_id?, previous_sha256?, applied_sha256?, previous_rules json?, verification json?, error_code?, error?, updated_at`                                   |

Rollout `status`: `blocked | awaiting_approval | ready | running | paused | partially_applied | completed | failed |
cancelled | restoring | restored`. Target `status`: `pending | applying | verifying | committed | rolled_back |
failed | skipped | restoring | restored`. A rollout is `completed` only when **every** target is `committed`.

## 4. Discovery, drift and policies (P11-02)

- Agent job `firewall.inspect` (read-only): `{ backends: {...}, ppanel: { present, rules: [normalized], sha256 },
external: { nftables: [{ family, table, chains: [{ name, hook, policy, ruleCount }] }], ufw: [{ number, rule,
normalized? }], iptablesSaveSha256 }, rawSha256 }`. Normalization of external rules is best-effort; anything not
  normalizable is kept as raw text (`normalized: null`).
- `GET /firewall/servers/:id` (`fleet.read`): backend + capabilities, latest observation (pPanel rules, external
  rules), desired effective rules (from assignments, current versions), diff desired↔observed, drift, last
  rollout target. `POST /firewall/servers/:id/inspect` (`policies.manage`) → 202 `{ jobId }`. The Center also
  inspects after every apply/rollback and on enrollment.
- **Drift**: observed `ppanel.sha256` ≠ last applied sha (someone edited pPanel's own table/rules) → `drift: true`,
  audit `firewall.drift.detected`. Changes to external rules are listed (diff vs previous observation) but are
  **not drift** and are never touched. While `drift && !drift_reviewed_at`, plans for that server get blocking
  `DRIFT_UNREVIEWED`. `POST /firewall/servers/:id/drift/review { note }` (`policies.manage`, step-up) records the
  review; the next apply then replaces pPanel's objects with the desired state. Agent `firewall.apply` also guards
  with `expectedPpanelSha256` (mismatch → `FIREWALL_DRIFT`, nothing changed).
- Policies: `GET/POST /firewall/policies`, `GET /firewall/policies/:id` (with versions + assignments),
  `POST /firewall/policies/:id/versions { rules, defaults, note }` (new immutable version, 201),
  `GET /firewall/policies/:id/versions/:version`, `GET /firewall/policies/:id/diff?from=&to=` (rule-level diff:
  added/removed/changed by rule id), `POST /firewall/policies/:id/archive`.
  Assignments: `POST /firewall/policies/:id/assignments { scopeType, scopeId, priority? }`,
  `DELETE /firewall/assignments/:id`. All writes `policies.manage`; reads `fleet.read`.

## 5. Preflight and protected management paths (P11-03)

Pure function `evaluateFirewallPlan({ effectiveRules, defaults, backend, capabilities, protectedFlows, context })`
in shared-contracts, used by the API and the web. Protected flows per server:

| Flow                                                                                                                                                                                                       | Check            | Finding if blocked               |
| ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------- | -------------------------------- |
| agent → Center gateway (each advertised endpoint the server's connection policy allows; dest = endpoint IPs from `PPANEL_CENTER_DEST_CIDRS` or the endpoint host if it is an IP; tcp port of the endpoint) | `out` simulation | `LOCKOUT_CENTER_PATH` (blocking) |
| Center SSH gateway → each P10 SSH endpoint (source = `center` CIDRs; if unset, source `any` must be allowed)                                                                                               | `in` simulation  | `LOCKOUT_SSH` (blocking)         |
| web ports 80/443 inbound from any, when the server has Nginx sites or applications                                                                                                                         | `in`             | `WEB_PORT_BLOCKED` (high)        |

Other findings: blocking — `CAPABILITY_UNSUPPORTED`, `DRIFT_UNREVIEWED`, `BACKEND_UNAVAILABLE`,
`ADDRESS_UNRESOLVED`; high — `DB_PORT_PUBLIC` (5432, 3306, 6379, 27017, 9200 allowed from any),
`DEFAULT_DENY_NO_ALLOW` (inbound drop with no inbound allow); medium — `RULE_SHADOWED`, `BROAD_SOURCE`
(non-web port open to any); low — `NO_CHANGE`. Result `{ risk: 'low'|'medium'|'high'|'critical', blocking:
boolean, findings: [{ code, severity, ruleId?, flow?, message }] }` (`critical` = any blocking finding).

- `POST /firewall/validate { policyId, versionId, serverIds? }` (`fleet.read`): dry-run plan, no rows, no jobs.
- High findings must be listed in `acknowledgedRisks` when starting a rollout (else 422 `RISK_NOT_ACKNOWLEDGED`).

## 6. Apply with timed rollback, canary, rollout (P11-04)

### Agent jobs (typed, allowlisted)

- `firewall.apply { applyId, backend: 'nftables'|'ufw', rules: [resolved rules: literal CIDRs only], defaults,
expectedPpanelSha256 | null, rollbackAfterSec (30–900), center: { probeUrl } }`:
  1. drift guard (`FIREWALL_DRIFT`); snapshot pPanel's current objects to `<stateDir>/firewall/<applyId>/`;
  2. start the **watchdog**: `ppanel-agent firewall-watchdog --state-dir … --apply-id …` as a detached process
     (own session, not a child that dies with the agent), deadline = now + `rollbackAfterSec`; it restores the
     snapshot at the deadline unless `<applyId>/confirmed` exists, then writes `<applyId>/outcome.json`;
  3. apply (nftables: one `nft -f` transaction replacing table `inet ppanel`; ufw: delete/insert tagged rules);
  4. post-apply probe: TLS + `/agent/v1/ping` to the Center over the active path (5 s). Failure → restore now,
     result `rolled_back` reason `POST_PROBE_FAILED`.
     Result `{ status: 'pending_confirm'|'rolled_back', appliedSha256, previousSha256, deadline, watchdogPid }`.
- `firewall.confirm { applyId }` → marker + stop watchdog → `{ status: 'committed' }` (or `rolled_back` if the
  watchdog already restored). `firewall.rollback { applyId }` → restore snapshot now → `{ status: 'rolled_back' }`.
  `firewall.restore { applyId, rules, defaults, rollbackAfterSec }` is just `firewall.apply` with the previous rules.
- The agent reports `firewall: { pending: [{ applyId, deadline }], outcomes: [{ applyId, status, reason, at }]
(last 10) }` in every heartbeat and checks watchdog outcomes at start-up, so the Center reconciles after a
  disconnect. Snapshots older than 7 days are removed.

### Center verification and confirm

After `pending_confirm`: require (a) the job result's probe ok, (b) a heartbeat received after the apply, (c) a
TCP connect from the Center to each SSH endpoint of the server (5 s). All pass before `deadline − 15 s` →
`firewall.confirm` → target `committed`. Any failure → `firewall.rollback` (best effort) → target `rolled_back`;
if the agent is unreachable the target waits in `verifying` until the heartbeat reports the watchdog outcome
(→ `rolled_back`) or 5 min after the deadline (→ `failed`, `error_code: OUTCOME_UNKNOWN`).

### Rollouts

- `POST /firewall/rollouts { policyId, versionId, canaryServerIds?, batchSize? (1–20, default 5),
rollbackAfterSec? (default 120) }` (`policies.manage`): targets = every backend the policy reaches through its
  assignments. Computes per target the effective rules, diff vs observation and preflight. **Any blocking finding →
  422 `MANAGEMENT_LOCKOUT` (or the finding's code) with per-target details; nothing is created except an audit
  row `firewall.plan.blocked`.** Else 201 with `status: awaiting_approval` (any production target) or `ready`.
  `plan_hash = sha256(versionSha + sorted per-target effective-rule shas + preflight)`.
- Canary: when there is more than one target, the first stage is a canary of one target (default: first
  non-production target, else first production target; or the given `canaryServerIds`). The canary must reach
  `committed` before any other target starts.
- `POST /firewall/rollouts/:id/approve` (`approvals.decide`, step-up, approver ≠ creator → 403
  `SELF_APPROVAL_FORBIDDEN`, plan-hash compare-and-set, single use; a plan whose inputs changed since (new
  observation sha, assignment change) → 409 `PLAN_STALE`, create a new rollout).
- `POST /firewall/rollouts/:id/start { acknowledgedRisks? }` (`policies.manage`, step-up when production):
  durable Center worker (state in DB; resumes after Center restart) runs canary → batches, one target at a time
  within a batch, **stops on the first failed/rolled-back target** → `partially_applied` (some committed) or
  `failed` (none).
- `POST …/resume` (continue `pending` targets), `POST …/retry` (re-run `failed`/`rolled_back` targets),
  `POST …/restore` (re-apply each committed target's `previous_rules` with the same timed safety →
  `restored`), `POST …/cancel` (no new targets). All `policies.manage`; step-up for production.
- `GET /firewall/rollouts?status=&policy_id=`, `GET /firewall/rollouts/:id` (targets with stage, status,
  verification, error, server name, environment, display labels).

### DigitalOcean Cloud Firewall (Center-side)

- `GET /firewall/cloud` (`fleet.read`): DO firewalls from integrations (`GET /v2/firewalls`, paginated), with
  droplet ids mapped to servers; read-only unless `firewallWrite`.
- Cloud rollout target = a `do_cloud` backend. Apply = `PUT /v2/firewalls/:id` with the rendered rules (droplets
  and tags preserved as read); **Center-side timed rollback**: a `firewall_rollout_targets` row with a deadline,
  checked by the rollout worker sweeper (not the request); verification = heartbeats from every affected server
  continue + SSH TCP probes; failure or deadline without verification → `PUT` previous rules.
- `lab-do-fake` adds `GET /v2/firewalls`, `GET/PUT /v2/firewalls/:id` (PUT only with the write token).

## 7. Reconciliation, approval and audit (P11-05)

- Partial failure: per-target status is authoritative; the rollout row never shows `completed` with a
  non-committed target. UI offers Resume / Retry / Restore per §6.
- Audit (metadata only): `firewall.policy.create|version|archive`, `firewall.assignment.add|remove`,
  `firewall.plan.blocked`, `firewall.rollout.create|approve|start|resume|retry|restore|cancel`,
  `firewall.apply.committed|rolled_back|failed`, `firewall.drift.detected|reviewed`, `firewall.cloud.write_enabled`.
- Errors: `MANAGEMENT_LOCKOUT`, `CAPABILITY_UNSUPPORTED`, `DRIFT_UNREVIEWED`, `BACKEND_UNAVAILABLE`,
  `ADDRESS_UNRESOLVED`, `RISK_NOT_ACKNOWLEDGED`, `PLAN_STALE`, `SELF_APPROVAL_FORBIDDEN`, `FIREWALL_DRIFT`
  (agent), `POST_PROBE_FAILED` (agent), `OUTCOME_UNKNOWN`, `CLOUD_WRITE_DISABLED`.

## 8. Lab (P11-T1..T4)

- Profile `p11`: `lab-node-f1` (nftables backend) and `lab-node-f2` (UFW active — if UFW cannot run in a
  container on this kernel, f2 also uses nftables and the UFW adapter stays unit-tested; record which), both from
  the node image with `WITH_SSHD=1 WITH_FIREWALL=1` (nftables, ufw), caps `NET_ADMIN, NET_RAW` + the sshd caps,
  on `labnet`, sshd published on `127.0.0.1:52231` / `:52232`. node-a/b/s untouched; `scripts/lab/up.sh` unchanged.
  `scripts/lab/p11-fw.sh up|down|cut <node>|restore <node>|status` (`cut` = `docker network disconnect` from
  labnet = simulated loss of connectivity).
- Center for the E2E: `PPANEL_CENTER_SOURCE_CIDRS=<labnet gateway>/32`, `PPANEL_SSH_LAB_ENDPOINTS` for both
  sshd ports, rollback windows 30–45 s.
- `scripts/lab/e2e_p11.py` (stdlib only):
  - **T1** a version that drops inbound SSH from the Center (or default-deny with no SSH allow) → 422
    `MANAGEMENT_LOCKOUT` with `LOCKOUT_SSH`, no job queued, the node's ruleset unchanged; same for an egress deny to
    the Center gateway (`LOCKOUT_CENTER_PATH`).
  - **T2** valid apply on f1, then `p11-fw.sh cut node-f1` right after `pending_confirm` → no confirm → the watchdog
    restores the previous table at the deadline (checked with `nft` inside the node) → `restore` → the agent
    reports outcome `rolled_back` → target `rolled_back`. Second variant: kill the agent right after apply → the
    watchdog still restores.
  - **T3** production shared policy on f1+f2 → `awaiting_approval`; start before approval refused;
    self-approval 403; second person approves with step-up → canary (one node) committed before the other starts
    → `completed`; per-target verification recorded. A failing second target (e.g. agent stopped) →
    `partially_applied`, then `retry` succeeds.
  - **T4** external rules added by hand (`nft add table inet external …`, a UFW rule without the tag) are reported
    as external and still present after an apply; an edit inside `inet ppanel` → drift → rollout 422
    `DRIFT_UNREVIEWED` until reviewed; then the apply replaces only pPanel's table.
  - DO: cloud firewall listed from the fake; write refused until `firewallWrite`; apply + Center-side rollback on
    simulated verification failure.
  - Evidence `docs/evidence/<date>/p11-*.json`.

## 9. Ownership

| Workstream  | Owns                                                                                                                                                |
| ----------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| Agent + lab | `apps/agent/**`, `infra/lab/**`, `infra/compose/lab.yml`, `scripts/lab/p11-fw.sh`, `scripts/lab/e2e_p11.py`, `docs/AGENT_PROTOCOL.md` (P11 section) |
| API         | `apps/api/**`, `packages/shared-contracts/**` (incl. the validator), `tests/security/**` (P11 cases), `docs/API_CONTRACTS.md` (P11 section)         |
| Web         | `apps/web/**` (Firewall page, server firewall tab, policy editor, safety wizard, rollout view, mocks, EN/TH)                                        |
| Lead        | this file, `docs/FIREWALL_POLICY.md`, `docs/guides/firewall.md`, `docs/IMPLEMENTATION_STATUS.md`, `docs/TEST_REPORT.md`                             |

## 10. As built (deviations agreed by the lead)

- **Backend pinning:** each rollout target pins the backend kind it was planned for (`desired.backendKind`).
  `start` refuses a plan whose backend changed with `PLAN_STALE`. If the server's backend changes after start
  (e.g. UFW disabled mid-rollout, then a retry), the target fails with **`BACKEND_CHANGED`** and nothing is sent to
  the host, so rules are never redirected to a backend nobody planned for. (Found by the lab E2E.)
- **SSH verification** requires the `SSH-2.0-` banner within 5 s, not only a TCP connect (Docker's port publish
  accepts connects even when the node drops the traffic).
- **Fleet list:** `GET /firewall/servers` (paginated `FirewallServerSummary`) for the Servers tab and server cards.
- **Cloud:** `GET /firewall/cloud` returns the last-synced state (firewalls are read by the existing
  `POST /provider-integrations/:id/sync`); creating a cloud rollout while write is off is refused at creation with
  409 `CLOUD_WRITE_DISABLED`.
- Status `blocked` is never stored (a blocked plan creates no row); `paused` is unused; targets run one at a time
  (`batchSize` is recorded).
- Additional codes: `FIREWALL_STATE_INVALID` (409), `BACKEND_CHANGED`; agent codes `FIREWALL_APPLY_UNKNOWN`,
  `FIREWALL_APPLY_PENDING` (one pending apply per host), `FIREWALL_ALREADY_COMMITTED`, `FIREWALL_UFW_CONFLICT`,
  `FIREWALL_DISABLED`. Capability flag `implicitDeny` for `do_cloud`.
- **Watchdog modes:** under systemd the watchdog is a transient unit (`systemd-run`, outside the agent's cgroup, so
  an agent restart doesn't kill it); otherwise a detached `setsid` process. The result carries `watchdogMode`.
  Only the detached mode is lab-verified. The shipped unit grants no capabilities; firewall management needs the
  example drop-in `apps/agent/packaging/ppanel-agent-firewall.conf.example` (`CAP_NET_ADMIN`, `CAP_NET_RAW`,
  `ReadWritePaths=/etc/ufw`).
- UFW: pPanel's tagged rules are placed ahead of the operator's; a rule UFW skips because a foreign rule has the
  same tuple fails the apply with `FIREWALL_UFW_CONFLICT` and restores. Inspect sha is opaque (canonical normalized
  state) and only compared with other agent-reported shas.
