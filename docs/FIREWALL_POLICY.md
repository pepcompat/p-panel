# Firewall policy model (P11)

How pPanel manages host firewalls (nftables, UFW) and DigitalOcean Cloud Firewalls without locking itself out.
Contract: [P11_FIREWALL_CONTRACT.md](P11_FIREWALL_CONTRACT.md). Operator guide: [guides/firewall.md](guides/firewall.md).

## What pPanel owns, and what it never touches

| Backend      | pPanel owns                                                                | Left alone                                                          |
| ------------ | -------------------------------------------------------------------------- | ------------------------------------------------------------------- |
| nftables     | the table `inet ppanel`                                                    | every other table and chain (Docker, distro, hand-written)          |
| UFW          | rules whose comment starts with `ppanel:`                                  | untagged rules and the UFW default policies                         |
| DigitalOcean | firewalls you explicitly put under management, and only with write enabled | every other cloud firewall; droplet and tag attachments as they are |

A packet has to pass pPanel's rules **and** whatever already exists. pPanel can add restrictions or explicit allows
in its own objects, but it cannot open a port another firewall blocks. Existing rules are shown as `external`.

## Rules are data, not commands

Policies use a fixed schema: direction, allow/deny, protocol, ports, addresses (CIDR, a server, a group, the
Center), an optional interface and a short comment. There is no field for raw `nft`, `ufw` or `iptables` text, from
people, plugins or AI. The agent renders host commands itself from fixed templates.

## Precedence

Baseline first (loopback and established/related traffic are always accepted on host backends), then policies by
scope (**server > group > environment**), then assignment priority, then rule order. The first matching rule wins;
otherwise the defaults of the highest-precedence policy apply. The validator simulates exactly this order.

## Lockout prevention

Before anything runs, the shared validator checks every target against its protected management paths:

- the agent's connection to the Center gateway, on each path its connection policy allows (`LOCKOUT_CENTER_PATH`);
- the Center SSH gateway reaching each SSH endpoint of the server (`LOCKOUT_SSH`);
- web ports 80/443 on servers with sites or applications (`WEB_PORT_BLOCKED`, high risk).

A blocking finding rejects the plan with 422 and nothing is queued. High-risk findings (also public database
ports, default-deny without allows) must be acknowledged by name before a rollout starts.

## Recovery when prevention is not enough

Every host apply arms a **watchdog on the host**: a separate process that restores the previous pPanel rules at a
deadline (default 120 s) unless the Center confirms. The Center confirms only after it has verified:

1. the agent reached the Center again right after the apply;
2. a fresh heartbeat arrived;
3. the Center can open a TCP connection to every SSH endpoint of the server.

The watchdog does not depend on the agent or the Center staying up. If connectivity is lost, the host recovers on
its own, and the agent reports the outcome when it reconnects. DigitalOcean changes use the same idea from the
Center side: the previous rules are put back if verification fails or the deadline passes.

## Rollouts

- Multi-target rollouts start with one **canary**, which must commit before anything else starts.
- Production targets need a **second person's approval with step-up**, bound to the plan hash. A plan whose inputs
  changed must be re-created.
- The rollout stops at the first failed or rolled-back target. Status is per target. The rollout is `completed`
  only when every target committed; otherwise it is `partially_applied` or `failed`, with Resume, Retry and
  Restore.

## Drift

If someone edits pPanel's own table or tagged rules, the server shows drift and new plans for it are blocked until
a person reviews the drift (step-up, audited). Changes to external rules are listed but are not drift and are
never overwritten.

## Not covered (known limits)

- Real host verification is lab-only: containers with `NET_ADMIN` on Docker Desktop's kernel stand in for VMs.
- Real DigitalOcean Cloud Firewall writes are BLOCKED (no token, never production); the fake DO API stands in.
- pPanel's allow rules cannot override another firewall's drop. That is by design (preserve existing rules).
- Egress lockout checks rely on `PPANEL_CENTER_DEST_CIDRS` or IP-literal gateway URLs. A hostname-only gateway URL
  is checked against `any`.
