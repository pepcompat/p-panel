---
title: Security
description: How pPanel protects the Center, agents and your servers, what you must do as an operator, and the risks that remain.
section: Reference
order: 20
---

pPanel controls servers with root-level access, so a compromise of the Center would be serious. This page
explains the controls built in, what you are responsible for, and the risks that remain.

## Trust boundaries

| Boundary               | Protection                                                                                                                                             |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Browser → Center       | HTTPS with HSTS, strict Content Security Policy, access token kept in memory, refresh token in an HttpOnly `SameSite=Strict` cookie plus a CSRF header |
| Agent enrollment       | one-time token (5 to 60 minutes, single use, stored only as a hash), rate limited; the Center sets the certificate identity itself                     |
| Agent ↔ agent gateway  | mutual TLS with an internal CA; 7-day certificates renewed automatically; serial and revocation checked on every request                               |
| Agent → host           | typed jobs only, validated on both sides; no generic shell                                                                                             |
| AI client → MCP server | OAuth 2.1 with audience checks, short-lived per-tool tokens, rights limited by the owner's rights; humans approve                                      |
| Webhooks → Center      | HMAC signatures, delivery de-duplication, branch allowlist                                                                                             |

Managed servers open **no** inbound port for pPanel.

## Accounts and access

- Passwords are hashed with argon2id. Sign-in is rate limited per IP and per IP and email.
- TOTP 2FA, with single-use recovery codes. Since 0.9.0-rc.4 every user must set up 2FA before using
  pPanel: until a TOTP code is confirmed, a session can only reach the 2FA setup and sign-out, and the API
  answers everything else with `403 MFA_ENROLLMENT_REQUIRED`. `PPANEL_REQUIRE_MFA` controls this (empty =
  enforced in production). 2FA codes are also asked again for approvals, privileged production actions,
  revoking servers and user or role administration.
- **Step-up**: privileged actions ask for a fresh code, valid for 5 minutes.
- **Role-based access** with scopes (global, environment, project, server), checked on the server for every
  request. Buttons in the UI follow the same permissions.
- **Second-person approval** for production Nginx changes, deployments and restores. Approvals are bound to
  the exact plan, single use and expire. You cannot approve your own request.
- **Audit log**: every change records actor, action, target, result and request ID.

## Secrets

- Application secrets, channel secrets, backup repository passwords, SSH private keys, provider tokens,
  managed-database credentials, TOTP secrets, the CA key and the OAuth signing keys are encrypted with
  AES-256-GCM under the master key.
- Secrets are never returned by the API (only `{ "ref": "…", "set": true }`) and are redacted from logs.
- Tokens, refresh tokens, MCP client secrets and enrollment tokens are stored only as hashes.
- The master key lives only in `/opt/ppanel/.env` (0600) and in your offline escrow.

## The Center stack

- API, web and MCP containers run read-only, with all Linux capabilities dropped and `no-new-privileges`.
- PostgreSQL is reachable on loopback only. Internal ports are never published. The MCP server has no
  outbound network access.
- Images are pinned by digest. Release files are verified by checksum (and signature, once releases are
  signed).
- The API and web containers never mount the Docker socket.

## The agent

The agent runs as root, because reloading Nginx, reading root-only Nginx includes and using the Docker
socket require it. Its systemd unit removes everything else:

- the file system is read-only except the agent's state directory and the Nginx paths it manages;
- home directories are read-only; private `/tmp` and devices;
- a small capability set, `NoNewPrivileges`, a system-call filter, 512 MB memory and 128 task limits;
- no listening socket.

It never creates privileged containers. Restarts are limited to the units you list in `ownedUnits`.

## Your responsibilities

1. **Escrow the master key offline**, separately from database backups
   ([Install the Center](/docs/install-center)).
2. **Restrict port 4443** to your managed servers ([Network and ports](/docs/network-and-ports)).
3. **Keep 2FA enforced** (leave `PPANEL_REQUIRE_MFA` empty) and use the smallest role and scope that works
   ([First login](/docs/first-login)).
4. **Keep at least two approvers** so production changes can be approved without sharing accounts.
5. **Back up the Center** and rehearse a recovery ([Center backup](/docs/center-backup)).
6. **Verify downloads.** Until releases are signed, compare `SHA256SUMS` with the release page over a
   trusted connection.
7. **Keep the Center host minimal**: no other services, patched OS, SSH by key only.
8. **Review the audit log** regularly, and revoke servers and users you no longer need.

## Remaining risks

| Risk                                                      | Why it remains                                                  | What helps                                                             |
| --------------------------------------------------------- | --------------------------------------------------------------- | ---------------------------------------------------------------------- |
| Center compromise means fleet control                     | the Center can send privileged jobs to every server             | typed jobs only, approvals, step-up, audit; a minimal, isolated Center |
| Docker socket access equals root                          | the agent needs it for container management                     | only enable Docker features on servers you trust pPanel with           |
| CA key protected by software encryption                   | no hardware security module in this version                     | master key escrowed offline, never backed up with the database         |
| Releases are not signed yet                               | the signing key is not configured for releases up to 0.9.0-rc.6 | verify checksums against the release page                              |
| Step-up tokens can be reused for 5 minutes                | within the same session, by design                              | sign out of shared machines                                            |
| Rate limits are per process, in memory                    | a single Center process                                         | put the Center behind your own network controls                        |
| Revoke and Private-only need step-up, not a second person | accepted design decision                                        | restrict the `servers.revoke` permission                               |

## Reporting a vulnerability

The project does not publish a formal security policy yet. Contact the maintainers privately through the
[GitHub repository](https://github.com/pepcompat/p-panel) rather than opening a public issue with exploit
details.

## Related pages

- [Concepts](/docs/concepts)
- [API](/docs/api)
- [Known limitations](/docs/known-limitations)
