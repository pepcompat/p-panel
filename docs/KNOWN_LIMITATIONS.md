# Known limitations — pPanel 0.9.0-rc.6

This list is part of the P14 gate (`docs/CERTIFICATION.md`). Nothing here is hidden behind a PASS. "BLOCKED" means
the work needs something outside the lab (credentials, public DNS, real machines) and was not attempted.

## Blocked on external inputs

These need an explicit sign-off before a production release (`CERTIFICATION.md` §3).

| Item                                           | Needs                                                     | Effect today                                                                                                    |
| ---------------------------------------------- | --------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| Install, SSH, firewall and plugins on real VMs | disposable Ubuntu VMs                                     | P8, P10–P12 and P14 ran on Ubuntu 24.04 systemd containers and container lab nodes (reported as lab substitute) |
| DigitalOcean API (VPC verify, cloud firewall)  | a DO token on a throwaway project                         | P9/P11 ran against a fake DO API; VPC membership is shown as reported by the agent, not verified                |
| ACME / HTTPS for managed sites                 | public DNS pointing at a test server                      | TLS issuance is not available; the wizard shows it as BLOCKED                                                   |
| GitHub App integration                         | GitHub App credentials                                    | auto-deploy works with signed generic/GitHub webhooks only (P4-T01 BLOCKED, lab pipeline PASS)                  |
| Signed release artifacts                       | `PPANEL_RELEASE_SIGNING_KEY` repo secret                  | releases ship `SHA256SUMS`; the ed25519 signature is produced only once the secret exists                       |
| Production plugin catalog signing key          | an offline catalog key and its public half in the release | the lab uses a test catalog key; production Centers trust only keys the operator adds                           |
| Real Claude Code / Codex as MCP clients        | the operator's client and account                         | P13-T6 passed with the official MCP SDK client (spec-compatible); the named products were not run               |
| Network partitions, clock skew, quotas         | real VMs                                                  | not tested; the container lab cannot model them                                                                 |
| Center / Gateway high availability             | a failover ingress design (not built)                     | single Center, single Gateway; see "Behaviour" below                                                            |

## Scale and capacity (from `docs/PERFORMANCE_REPORT.md` and `docs/SLO.md`)

- One Center process. On an Apple M4 it handled **1 000 agents and 2 000 log lines/s** with heartbeat p95 37 ms; at
  2 000 agents every endpoint queued (p95 ≈ 2 s). Running more than one Center process is not supported.
- `log_batches` dedupe rows dominate database growth: about 266 MB/h at 1 000 agents.
- MCP rate limits, token-exchange caches and MCP sessions are held in memory by one MCP process; restarting it drops
  open MCP sessions (clients reconnect).
- SLOs in `docs/SLO.md` were measured in the lab only (one host, container nodes).

## Behaviour to be aware of

- **No high availability.** Managed sites keep serving while the Center is down (P7-T01, P14-T1), but the Center,
  the MCP server and the Gateway (:4443/:4444) are single instances. **A Gateway outage is an outage for every
  gateway-routed domain** (P14-T2); Direct-mode domains are unaffected. Keep critical domains on Direct routing.
- Connection policy `private_only` needs a private agent gateway listener. The standard install runs one listener,
  so since 0.9.0-rc.4 the Center refuses `private_only` there (422 `PRIVATE_PATH_UNVERIFIED`, reason
  `no_private_listener`); use `private_preferred`. Earlier releases accepted it and then refused every agent
  request.
- Agents enrolling into a Center installed with `--tls internal` must be given Caddy's root CA
  (`install-agent.sh --ca-file`, copy `/opt/ppanel/secrets/caddy-root.crt`); the enrollment command shown in the
  UI does not include it.
- Extra addresses from `install.sh --alt-host` (0.9.0-rc.6) always use Caddy's internal CA; only the first IP
  in `PPANEL_ALT_HOSTS` gets its certificate for SNI-less (IP) connections; the MCP server answers only at
  `PPANEL_DOMAIN`.
- Center restore on an installed host is a manual, untested procedure (`RECOVERY_RUNBOOK.md` §5): it needs
  `PPANEL_SKIP_MIGRATION_STATUS=1` for `center-restore.sh`, takes the database URL with its password on the
  command line, and `backup-center.sh` has no restore subcommand.
- Users cannot be deactivated and passwords cannot be reset, in the UI or the API.
- Server revoke and connection policy `private_only` need step-up 2FA, not a second person (SEC-P14-02, accepted).
  `private_only` also needs a healthy private probe from the last 5 minutes.
- A firewall rollout that would cut the SSH or Center path is refused (422). A change that still loses the agent
  connection is reverted by the host watchdog; only the detached-process watchdog mode is lab-verified.
- Plugin installs that fail roll back only the packages they newly installed; anything else is reported as
  `requires_manual_recovery` with the steps. Only built-in, verified adapters can be installed.
- Webhook "latest wins" coalescing applies to image-mode auto-deploy only. Compose apps have no auto-deploy.
- `server_offline` alert rules need `forSec >= 90`.
- Agents older than the Center's `minAgentVersion` (N-1 minor, pre-releases included) keep serving but receive no new
  mutating jobs (`AGENT_OUTDATED`) until upgraded.
- The agent's systemd unit keeps `ProtectHome=read-only`; SSH key sync for users under `/home` needs a
  `ReadWritePaths=` drop-in (`docs/SSH_SECURITY.md`).
- `POST /ssh/sessions` (ticket mint) writes no audit row of its own; the session is audited when the terminal opens
  (SEC-P14-03).

## Not implemented (shown in the UI as proposed or absent)

- Operator-triggered agent certificate rotation (agents renew automatically at 2/3 of the lifetime).
- TLS status/expiry per Nginx site.
- Container images are chosen per deployment, not in the container configuration form (by design: a new image is a
  new deployment with its own preflight and approval).
- Audit display names are resolved for common actor/target types (users, servers/agents, MCP clients,
  applications, policies, repositories, gateways, credentials, databases, channels, rules, groups, integrations);
  other target types show the ID.
- Plugins from third-party catalogs (catalog entries are data only; code comes from built-in adapters).

## Verification gaps

- Center disaster recovery (P6-T05) is covered by an integration test and the runbook, not by a run on a separate
  host. Locally it fails on macOS Docker Desktop (restic EIO on `/var/folders` bind mounts); CI on Linux passes.
- UI journeys J03, J04, J06–J10 and J12 are covered by mock-mode Playwright specs plus real-API lab scripts, not by
  UI runs against the real API.
- The dev seeder's users have no 2FA (development only). Production enforces TOTP enrolment since 0.9.0-rc.4
  (`PPANEL_REQUIRE_MFA`, default on in production): a user without TOTP can only set it up or sign out.
