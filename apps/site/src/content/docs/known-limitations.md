---
title: Known limitations
description: What 0.9.0-rc.6 does not do yet, what has only been verified in the lab, and behaviour to plan around.
section: Reference
order: 40
---

pPanel 0.9.0-rc.6 is a release candidate. Everything listed here is known and tracked; nothing is hidden
behind a pass mark. Read this page before you use pPanel with production servers.

## Release status

All test suites pass in a lab: Ubuntu 24.04 systemd containers stand in for real hosts, and container
nodes stand in for managed servers. The release is **not yet certified for production**. Several areas
need real machines, accounts or a design that the lab does not have:

| Area                                                    | Status today                                                                               |
| ------------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| Install, upgrade, SSH, firewall and plugins on real VMs | verified on systemd containers only                                                        |
| Network partitions, clock skew, disk quotas             | not tested                                                                                 |
| DigitalOcean (VPC verification, cloud firewall)         | tested against a simulated API; VPC membership is shown as reported, not verified          |
| Public ACME certificates for managed sites              | not available; the TLS step in the wizard is shown as blocked                              |
| GitHub App integration                                  | not available; auto-deploy works with signed generic or GitHub webhooks                    |
| Signed releases                                         | releases ship `SHA256SUMS` but no signature yet; verify checksums against the release page |
| Production plugin catalog key                           | no official catalog key is published; Centers trust only keys you add                      |
| Claude Code and Codex as MCP clients                    | tested with the official MCP SDK client (spec compatible), not with those products         |
| High availability                                       | not provided, see below                                                                    |

## No high availability

- One Center, one MCP server, one agent gateway. Running more than one Center process is not supported.
- Your sites keep serving while the Center is down; you lose management until it is back.
- A pPanel **Gateway** is a single ingress: if it is down, every domain routed through it is down. Domains
  on Direct routing are unaffected. Keep critical domains on Direct routing.

## Scale

- Lab measurement: about 1,000 agents and 2,000 log lines per second on one Center; at 2,000 agents
  requests started to queue.
- Log de-duplication data dominates database growth, about 266 MB per hour at 1,000 agents.
- The MCP server keeps rate limits and sessions in memory; restarting it drops open MCP sessions, and
  clients reconnect.

## Behaviour to plan around

- Since 0.9.0-rc.4, 2FA is required in production. A user without TOTP, including the owner right after
  the first login, can only set up 2FA or sign out until a code is confirmed; the API answers everything
  else with `403 MFA_ENROLLMENT_REQUIRED`. API scripts that sign in as a new user must enrol TOTP first
  ([First login](/docs/first-login)). Agents and AI clients (MCP) are not affected.
- Revoking a server and switching a server to **Private-only** need a fresh 2FA code, not a second person.
  Private-only also needs a healthy private-path check from the last 5 minutes.
- A firewall rollout that would cut the SSH or Center path is refused. A change that still loses the agent
  connection is reverted by a watchdog on the server.
- A failed plugin install rolls back only the packages it newly installed; anything else is reported as
  **Manual recovery required** with the steps. Only built-in adapters can be installed.
- "Latest wins" webhook coalescing applies to image-based auto-deploy only. Compose apps have no
  auto-deploy.
- Server-offline alert rules need a duration of at least 90 seconds.
- Agents older than the previous minor release keep serving but get no new changing jobs until upgraded.
- The agent's unit keeps home directories read-only. SSH key sync for users under `/home` needs a
  `ReadWritePaths=` drop-in.
- Minting an SSH session ticket is not audited on its own; the session is audited when the terminal opens.
- Without the `observability` profile there is no metric history or central log search.

## Not implemented yet

- Operator-triggered agent certificate rotation (**Rotate certificate…** is shown but disabled). Agents
  renew automatically.
- TLS status and expiry per Nginx site.
- Deactivating users and resetting passwords, in the UI or the API.
- Server groups in the UI. Use the API.
- Choosing a container image in the container configuration form. A new image is a new deployment, with
  its own checks and approval.
- Display names for every audit target type; less common types show the ID.
- Plugins from third-party catalogs.
- Automated master-key rotation (manual re-encryption only).
- The `fuzzy` filter operator and the `searchBy` / `searchType` query parameters ([API](/docs/api)).

## Known issues in 0.9.0-rc.6

- Center recovery is covered by an automated test, not yet by a run on a separate host. On an installed host
  the restore helper needs `PPANEL_SKIP_MIGRATION_STATUS=1` (it expects a source checkout for its final
  migration check), and `backup-center.sh` has no restore subcommand. See [Back up the Center](/docs/center-backup).
- **Private-only** needs a private agent gateway listener, which the standard install does not run; the Center
  refuses the policy there. Use **Private preferred** ([Network and Gateway](/docs/network-gateway)).
- With `--tls internal`, agents need `--ca-file` with Caddy's root CA; the enrollment command in the UI does
  not add it ([Enroll servers](/docs/enroll-servers)).
- Extra addresses from `--alt-host` always use Caddy's internal CA (browser warning), only the first IP works
  for browsers, and the MCP server answers only at the domain ([Install the Center](/docs/install-center)).

## Related pages

- [Introduction](/docs/introduction)
- [Troubleshooting](/docs/troubleshooting)
- [FAQ](/docs/faq)
