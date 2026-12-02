---
title: Requirements
description: Hardware, operating system, software and network requirements for the Center and for managed servers.
section: Installation
order: 10
---

Check these before you install. The installers verify most of them and stop with a clear error if
something is missing.

## Center host

| Item       | Requirement                                                                                    |
| ---------- | ---------------------------------------------------------------------------------------------- |
| OS         | Linux, x86_64 (amd64) or arm64. Ubuntu 22.04 and 24.04 are the tested distributions.           |
| CPU        | 2 vCPU                                                                                         |
| Memory     | 2 GB minimum (checked), 4 GB recommended                                                       |
| Disk       | 20 GB free for images, database and logs                                                       |
| Docker     | Docker Engine 24 or newer, with the Compose v2 plugin 2.20 or newer (`docker compose version`) |
| Tools      | `openssl`, `curl`, `awk`, `sed`, `tar`, `sha256sum` (all present on Ubuntu)                    |
| Access     | root (or `sudo`)                                                                               |
| DNS        | a name for the UI and API, for example `panel.example.com`                                     |
| Free ports | 443 and 4443 (checked), and 80 if you use an ACME certificate                                  |

On Ubuntu 22.04 and 24.04, the one-line installer can install Docker for you with `--install-docker`
(packages `docker.io` and `docker-compose-v2` from the Ubuntu archive). On other distributions, install
Docker Engine and the Compose plugin yourself, following
[Docker's install guide](https://docs.docker.com/engine/install/).

### Public certificate or internal CA

- **ACME (Let's Encrypt or ZeroSSL)**: pass an email with `--tls`. The DNS name must resolve to the
  Center and ports 80 and 443 must be reachable from the internet.
- **Internal CA**: pass `--tls internal` for private networks. Browsers will not trust the certificate
  until you trust Caddy's root CA, and each agent needs `--ca-file` at enrollment.

## Managed servers

| Item     | Requirement                                                                                  |
| -------- | -------------------------------------------------------------------------------------------- |
| OS       | Linux, amd64 or arm64, with **systemd**                                                      |
| Tools    | `curl`, `sha256sum`, OpenSSL 3 (`openssl pkeyutl -rawin`, used to verify release signatures) |
| Access   | root (or `sudo`) to install                                                                  |
| Network  | outbound HTTPS to the Center on 443 and outbound TCP to the agent gateway on 4443            |
| Optional | Nginx and/or Docker Engine, only if you want pPanel to manage them                           |

The agent opens no listening port. It runs as root under a restricted systemd unit (read-only file system
except the paths it manages, limited capabilities, 512 MB memory cap). Access to the Docker socket is
equivalent to root on that host; treat servers with Docker as fully trusted by pPanel.

## Browser and authenticator

- A current desktop browser (the UI is in English, with a Thai option).
- A TOTP authenticator app. 2FA is required for approvals and privileged production actions.

## Optional components

| Component         | Extra need                                                                     |
| ----------------- | ------------------------------------------------------------------------------ |
| MCP server        | nothing extra on the host; AI clients reach `https://<domain>/mcp`             |
| Prometheus + Loki | more disk for metrics and logs (defaults: 15 days or 2 GB metrics, 168 h logs) |
| Email alerts      | an SMTP relay (`PPANEL_SMTP_URL`)                                              |
| Center backups    | a restic repository separate from your server backups                          |

## Capacity

In lab measurements one Center handled about 1,000 agents and 2,000 log lines per second. Beyond that,
requests started to queue. Running more than one Center process is not supported. See
[Known limitations](/docs/known-limitations).

## Related pages

- [Network and ports](/docs/network-and-ports)
- [Install the Center](/docs/install-center)
- [Enroll servers](/docs/enroll-servers)
