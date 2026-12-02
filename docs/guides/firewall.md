# Firewall policies

Covers P11: host firewalls (nftables, UFW), DigitalOcean Cloud Firewalls, shared policies and safe rollouts.
Model and safety rules: [FIREWALL_POLICY.md](../FIREWALL_POLICY.md); contract:
[P11_FIREWALL_CONTRACT.md](../P11_FIREWALL_CONTRACT.md).

**Ground rule:** pPanel changes only its own firewall objects. Existing rules stay as they are and keep applying.

## 1. See what a server has

**Firewall Policies → Servers** (or **Server → Firewall**) shows:

- the backend (nftables or UFW) and its capability badges;
- the rules by origin: `baseline` (always on), `policy` (from pPanel) and `external` (already on the host, never
  touched);
- desired vs observed rules, and the last apply.

**Inspect now** re-reads the host.

## 2. Write a policy

1. **Firewall Policies → Policies → + New policy**: choose host or cloud.
2. Add rules with the rule editor (direction, allow/deny, protocol, ports, sources/destinations, optional
   interface and comment). Addresses can be a CIDR, a server, a group, or the Center.
3. Set the defaults (inbound/outbound accept or drop; host nftables only).
4. **Save version.** Versions are immutable, and **Diff** compares any two.
5. **Assign** the policy to an environment, a group or a server, with a priority. Server beats group, group beats
   environment, and a lower priority number goes first.

## 3. Roll it out (safety wizard)

1. **Select** the policy version.
2. **Diff**: per server, what changes in pPanel's rules. External rules are listed as preserved.
3. **Impact**: the lockout check. A red finding blocks the rollout:
   - `LOCKOUT_SSH`: the Center couldn't reach the server's SSH endpoint.
   - `LOCKOUT_CENTER_PATH`: the agent couldn't reach the Center.

   Orange findings (for example a public database port) must be ticked to acknowledge.

4. **Canary and approval**: one server goes first. If any target is production, another person must approve with
   2FA; you can't approve your own rollout.
5. **Apply with timed rollback**: each server keeps the change only if the Center confirms within the window
   (default 120 s). If the server loses its connection, it restores the previous rules by itself.
6. **Verify and commit**: per server, you see the checks (agent reconnected, heartbeat, SSH reachable) and the
   result.

If a server fails, the rollout stops and shows **partially applied**:

- **Retry** re-runs the failed servers.
- **Resume** continues with the servers that haven't started.
- **Restore** puts the previous rules back on the servers that committed.

## 4. Drift

If someone edits pPanel's own rules on a host, that server shows **Drift** and new rollouts for it are blocked.
Open the server, check the observed rules, and use **Review drift** (2FA) to allow the next apply to replace them.

## 5. DigitalOcean Cloud Firewalls

**Firewall Policies → DigitalOcean** lists the DigitalOcean firewalls your provider integrations (added under
**Network → Providers**) can see, with their droplets mapped to servers. They are read-only until **Enable
firewall writes…** → **Enable writes** (2FA) is turned on for that integration; **Disable writes** turns it off
again. Cloud
firewalls are allow-only (no deny rules) and have no interfaces or defaults; rules that need those are refused.
Changes are rolled back from the Center if verification fails.

## Failure modes

| Symptom                           | Meaning / action                                                                 |
| --------------------------------- | -------------------------------------------------------------------------------- |
| 422 `MANAGEMENT_LOCKOUT`          | the plan would cut the Center or SSH path; change the rules                      |
| 422 `DRIFT_UNREVIEWED`            | pPanel's rules were edited on the host; review the drift first                   |
| 422 `CAPABILITY_UNSUPPORTED`      | the backend can't express a rule (e.g. deny on DigitalOcean, defaults on UFW)    |
| 422 `RISK_NOT_ACKNOWLEDGED`       | tick the listed high-risk findings                                               |
| 409 `PLAN_STALE`                  | something changed since the plan was made; create a new rollout                  |
| target `rolled_back`              | verification failed or the host lost its connection; the previous rules are back |
| target `failed` `OUTCOME_UNKNOWN` | the server hasn't reported back; check it, then Retry or Restore                 |

## Limitations

- Lab-verified only. Docker containers with `NET_ADMIN` stand in for VMs, and a fake DigitalOcean API stands in
  for real cloud firewalls.
- Writes to real DigitalOcean Cloud Firewalls are BLOCKED until a token is provided. They are never made on
  production.
