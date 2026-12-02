---
title: Firewall policies
description: Write shared firewall policies for nftables, UFW and DigitalOcean Cloud Firewalls, and roll them out with a lockout check, a canary and a timed automatic rollback.
section: Using pPanel
order: 120
---

pPanel manages host firewalls (nftables or UFW) and DigitalOcean Cloud Firewalls from shared, versioned
policies. Every rollout is checked for lockout first, starts with one canary server, and each server keeps the
change only if the Center confirms it can still reach it. Otherwise the server restores its previous rules by
itself.

> **Note** pPanel changes only its own firewall objects. Rules that already exist on a host are listed as
> external rules: they are never touched and keep applying.

## Who can do what

| Task                                                      | Permission                                                  | Built-in roles            |
| --------------------------------------------------------- | ----------------------------------------------------------- | ------------------------- |
| See firewall state, policies, rollouts, plans             | `fleet.read`                                                | all four                  |
| Create policies, versions, assignments, rollouts          | `policies.manage` on a global binding                       | Platform Owner, Ops Admin |
| Inspect a server, start, resume, retry, restore a rollout | `policies.manage` covering every target (2FA on production) | Platform Owner, Ops Admin |
| Review drift                                              | `policies.manage` on the server + 2FA                       | Platform Owner, Ops Admin |
| Approve a production rollout                              | `approvals.decide` covering every target + 2FA              | Platform Owner, Ops Admin |
| Enable DigitalOcean firewall writes                       | `policies.manage` on a global binding + 2FA                 | Platform Owner, Ops Admin |

## Before you start

- The agent's systemd unit grants no firewall capabilities by default. Install the firewall drop-in shipped with
  the agent (it adds `CAP_NET_ADMIN`, `CAP_NET_RAW` and write access to `/etc/ufw`) on servers you want to manage.
- Set `PPANEL_CENTER_SOURCE_CIDRS` and `PPANEL_CENTER_DEST_CIDRS` on the Center: the Center's addresses as your
  servers see them. The lockout check uses them to protect the Center and SSH paths. See
  [Install options](/docs/install-options).

## 1. See what a server has

Open **Firewall Policies** → **Servers**, or a server's **Firewall** tab. You see:

- the backend (nftables or UFW) and what it can express;
- the rules by origin: **baseline** (always on), **policy** (from pPanel) and **external** (already on the host);
- desired versus observed rules, and the last apply.

**Inspect now** reads the host again.

## 2. Write a policy

1. **Firewall Policies** → **Policies** → **+ New policy**. Choose what it **Applies to**: **Host firewall** or
   **DigitalOcean Cloud Firewall**. Click **Create policy**.
2. Click **+ New version** and add rules with **+ Add rule**: direction, allow or deny, **Protocol**, **Ports**,
   **Sources (who may connect)** and **Destinations (where to)**, an optional **Interface** and **Comment**. An
   address can be a CIDR, a server, a group or the Center.
3. Set the **Inbound default** and **Outbound default** (accept or drop; host nftables only, UFW cannot render a
   non-accept default).
4. Click **Save version**. Versions are immutable; **Version diff** compares any two.
5. Under **Assignments**, click **Assign** and choose the **Scope** (environment, group or server), the **Target**
   and a **Priority**. A server assignment beats a group, a group beats an environment, and a lower priority
   number goes first.

No raw `nft`, `ufw` or `iptables` text is accepted anywhere.

## 3. Roll it out

Go to **Firewall Policies** → **Rollouts** → **+ New rollout**. The steps are **Select → Diff → Impact &
reachability → Canary & approval → Apply (timed rollback) → Verify → Commit / restore**.

1. **Select** the policy and version, then **Validate and show diff**.
2. **Diff**: per server, what changes in pPanel's rules. External rules are listed as preserved.
3. **Impact & reachability**: the lockout check. A blocking finding stops the rollout, with no override:
   - `LOCKOUT_SSH`: the plan would cut the Center's path to the server's SSH endpoint;
   - `LOCKOUT_CENTER_PATH`: the plan would cut the agent's path to the Center.

   High-risk findings (for example a database port open to everyone) must be acknowledged: tick **I understand the
   {code} risk and want to continue**.

4. **Canary & approval**: pick the **Canary target** (it must be committed before any other server starts), the
   **Batch size** and the **Rollback window (seconds)** (default 120). If any target is production, click
   **Create and request approval**; another person approves the rollout with 2FA. Otherwise click
   **Create rollout**.
5. Open the rollout and click **Start rollout** (2FA on production; you confirm the acknowledgements again).
6. **Apply with timed rollback**: each server keeps the change only if the Center confirms it within the window.
   If the server loses its connection, it restores the previous rules by itself.
7. **Verify**: per server you see the checks (probe to the Center, a fresh heartbeat, the SSH banner reachable) and
   the result.

If a server fails, the rollout stops and shows **partially applied**:

- **Retry failed** runs the failed servers again;
- **Resume** continues with the servers that have not started;
- **Restore** puts the previous rules back on the servers that committed;
- **Cancel rollout** stops it; servers not yet started are skipped.

## 4. Drift

If someone edits pPanel's own rules on a host, the server shows **Drift** and new rollouts for it are blocked
(`DRIFT_UNREVIEWED`). Open the server, check the observed rules, then **Review drift**, add a note and confirm with
2FA (**Record review**). The next apply then replaces those rules. Changes to external rules are listed but never
count as drift.

## 5. DigitalOcean Cloud Firewalls

**Firewall Policies** → **DigitalOcean** lists the cloud firewalls your provider integrations can see (synced with
the provider, see [Network and Gateway](/docs/network-gateway)), with their droplets mapped to servers. They are
**read only** until you click **Enable firewall writes…** for that integration and confirm with 2FA.

Cloud firewalls allow only (no deny rules) and have no interfaces or defaults; rules that need those are refused
(`CAPABILITY_UNSUPPORTED`). Assign cloud policies to a cloud firewall. If verification fails, the Center puts the
previous rules back.

## Common errors

| Symptom                              | Meaning and fix                                                                          |
| ------------------------------------ | ---------------------------------------------------------------------------------------- |
| 422 `MANAGEMENT_LOCKOUT`             | The plan would cut the Center or SSH path. Change the rules                              |
| 422 `DRIFT_UNREVIEWED`               | pPanel's rules were edited on the host. Review the drift first                           |
| 422 `CAPABILITY_UNSUPPORTED`         | The backend cannot express a rule (deny on DigitalOcean, defaults on UFW)                |
| 422 `ADDRESS_UNRESOLVED`             | A server, group or the Center has no known address. Fix inventory or Center CIDRs        |
| 422 `RISK_NOT_ACKNOWLEDGED`          | Tick the listed high-risk findings                                                       |
| 409 `PLAN_STALE`                     | Something changed since planning (assignment, version, host state). Create a new rollout |
| 409 `CLOUD_WRITE_DISABLED`           | Enable firewall writes for the integration first                                         |
| Target **rolled back**               | Verification failed or the host lost its connection; the previous rules are back         |
| Target **failed**, `OUTCOME_UNKNOWN` | The server has not reported back. Check it, then **Retry failed** or **Restore**         |
| `BACKEND_CHANGED`                    | The server's firewall backend changed after planning; nothing was sent. Plan again       |
| `FIREWALL_UFW_CONFLICT`              | A foreign UFW rule has the same tuple; the apply was restored                            |

## Limitations

- Verified in a lab only: containers stand in for VMs, and a simulated DigitalOcean API for real cloud firewalls.
- Writes to real DigitalOcean Cloud Firewalls have not been tested.
- Of the two host watchdog modes, only the detached-process mode is lab-verified.
- Rollouts run one server at a time.

## API

Paths are relative to `/api/v1`.

```http
GET  /firewall/servers/:id
POST /firewall/servers/:id/inspect
POST /firewall/policies                    { "name": "web-baseline", "targetKind": "host" }
POST /firewall/policies/:id/versions       { "rules": [ … ], "defaults": { … } }
POST /firewall/policies/:id/assignments    { "scopeType": "environment", "scopeId": "production", "priority": 100 }
POST /firewall/validate                    { "policyId": "…", "versionId": "…" }
POST /firewall/rollouts                    { "policyId": "…", "versionId": "…", "rollbackAfterSec": 120 }
POST /firewall/rollouts/:id/approve        X-Step-Up: <token>   { "planHash": "…" }
POST /firewall/rollouts/:id/start          X-Step-Up (production)   { "acknowledgedRisks": ["DB_PORT_PUBLIC"] }
POST /firewall/rollouts/:id/retry | resume | restore | cancel
POST /firewall/servers/:id/drift/review    X-Step-Up: <token>   { "note": "hotfix by ops, replaced on next apply" }
POST /provider-integrations/:id/firewall-write   X-Step-Up: <token>   { "enabled": true }
```
