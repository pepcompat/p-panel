---
title: Troubleshooting
description: Symptoms, causes and fixes for installing the Center, signing in, enrolling servers, agents going offline and upgrades.
section: Reference
order: 30
---

Find your symptom below. When you ask for help, include the `requestId` from the error response or from
the UI, and the relevant log lines.

## Where to look

```bash
# Center
cd /opt/ppanel
sudo docker compose ps
sudo docker compose logs --since 30m api
sudo docker compose logs --since 30m proxy

# managed server
systemctl status ppanel-agent
journalctl -u ppanel-agent --since "1 hour ago"
```

Center logs are JSON lines with `level`, `message`, `timestamp` and `requestId`.

## Installing the Center

| Symptom                                                            | Cause and fix                                                                                                                            |
| ------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------- |
| `Docker Engine ≥ 24 and the Compose v2 plugin ≥ 2.20 are required` | Install Docker, or add `--install-docker` on Ubuntu 22.04/24.04.                                                                         |
| `--install-docker supports Ubuntu 22.04/24.04 only`                | Install Docker Engine and the Compose plugin yourself, then re-run without the flag.                                                     |
| `port 443 is already in use on this host` (or 4443)                | Another service holds the port. `sudo ss -tlnp 'sport = :443'` shows which.                                                              |
| `at least 2 GB RAM required`                                       | Use a host with more memory.                                                                                                             |
| `CHECKSUM MISMATCH … — do not install`                             | Corrupt or tampered download. Download again from the release page.                                                                      |
| `SIGNATURE VERIFICATION FAILED`                                    | Wrong public key or tampered file. Do not install. Check the key against the release.                                                    |
| `cannot pull … (offline? use --images-dir)`                        | No access to `ghcr.io`. Fix egress, or use an [offline install](/docs/install-options).                                                  |
| `TLS verification through the proxy failed`                        | ACME not finished. Check that DNS points at the host and port 80/443 are reachable from the internet. Watch `docker compose logs proxy`. |
| `stack did not become healthy`                                     | The installer prints the last API log lines. Look for configuration or database errors.                                                  |
| `Center reports an unexpected version`                             | An older stack is still answering. `sudo docker compose ps` and re-run the installer.                                                    |
| `pPanel X is installed in /opt/ppanel; use upgrade.sh`             | Another version is installed. See [Upgrade and rollback](/docs/upgrade-rollback).                                                        |

## Opening the UI and signing in

| Symptom                                                       | Cause and fix                                                                                                                |
| ------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| `https://<domain>/setup` shows 404                            | Fixed in 0.9.0-rc.4 (redirects to `/login`). On older releases open `https://<domain>/login`; it shows the setup form first. |
| Browser certificate warning                                   | `--tls internal` is in use. Trust `/opt/ppanel/secrets/caddy-root.crt`, or switch to ACME.                                   |
| Setup token rejected                                          | Re-copy it: `sudo grep '^PPANEL_SETUP_TOKEN=' /opt/ppanel/.env`. It only works before the owner exists.                      |
| 2FA codes rejected                                            | Clock drift. Sync time on your phone and on the Center host (NTP).                                                           |
| 429 when signing in                                           | Too many attempts. Wait a minute.                                                                                            |
| Signed out often                                              | Access tokens last 15 minutes and refresh automatically. Check that cookies are allowed for the domain.                      |
| Lost authenticator                                            | Use a recovery code. If none are left, another Platform Owner must help.                                                     |
| "You cannot approve or perform privileged production actions" | Enable 2FA in **Settings → Security → Set up 2FA**.                                                                          |

## Enrolling a server

| Symptom                                              | Cause and fix                                                                                                                                                                 |
| ---------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `download failed: …/install-agent.sh` (404)          | Pre-release without `--version`, or a Center on 0.9.0-rc.1/rc.2 with the old download URL. Use the command from the UI, add `--version`, or set `PPANEL_AGENT_DOWNLOAD_BASE`. |
| `enrollment failed` (401 `ENROLLMENT_TOKEN_INVALID`) | The token is used, expired or wrong. Create a new one.                                                                                                                        |
| `enrollment failed` with a TLS error                 | The Center uses `--tls internal`. Add `--ca-file caddy-root.crt`.                                                                                                             |
| `--center-url must be https://`                      | Use the `https://` address of the Center.                                                                                                                                     |
| `systemd is required`                                | The agent needs a systemd host.                                                                                                                                               |
| `ppanel-agent.service is not active`                 | Read the journal lines the script prints. Often the gateway is unreachable.                                                                                                   |
| Server stays **Enrolling**                           | Port 4443 blocked, or the gateway host name does not resolve from the server. `nc -vz <gateway-host> 4443`.                                                                   |
| 426 `AGENT_PROTOCOL_UNSUPPORTED`                     | Agent and Center are incompatible. Install the agent version of the Center.                                                                                                   |

## A server goes Stale or Offline

1. Check the agent: `systemctl status ppanel-agent`, then `journalctl -u ppanel-agent -n 100`.
2. Restart it: `sudo systemctl restart ppanel-agent`.
3. Check the path to the Center: `nc -vz <gateway-host> 4443`.

| Agent log shows                   | Fix                                                                                                                                            |
| --------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| 401 `AGENT_CERT_REVOKED`          | The certificate was revoked or expired (for example the server was off for more than 7 days). Re-enroll with a new token and `--force-enroll`. |
| `AGENT_STATE_WRITE_FAILED`        | `/var/lib/ppanel-agent` is full. Free space and restart the agent.                                                                             |
| 403 `CONNECTION_PATH_NOT_ALLOWED` | The server's connection policy forbids this path (for example Private-only over the public address).                                           |

Workloads keep running while a server is offline. Jobs queued meanwhile expire after their lifetime and are
never replayed; re-run them once the server is back.

## Actions refused

| Error                         | Meaning                                                                                                    |
| ----------------------------- | ---------------------------------------------------------------------------------------------------------- |
| 403 `STEP_UP_REQUIRED`        | Enter a fresh 2FA code; step-up lasts 5 minutes.                                                           |
| 403 `MFA_REQUIRED`            | Enable 2FA first.                                                                                          |
| 403 `MFA_ENROLLMENT_REQUIRED` | This user has no 2FA yet and the Center requires it. Sign in in the browser and finish 2FA setup.          |
| 409 `VERSION_CONFLICT`        | Someone saved first. Reload and apply your change again.                                                   |
| 409 `AGENT_OUTDATED`          | The agent is too old for changing jobs. Upgrade it.                                                        |
| 409 `APPROVAL_ALREADY_EXISTS` | The plan is already approved.                                                                              |
| 422 `VALIDATION_FAILED`       | `details` lists the fields to fix.                                                                         |
| 503 `SERVICE_UNAVAILABLE`     | The database is unreachable. Check `docker compose ps` and the `postgres` logs.                            |
| **Manual recovery required**  | pPanel stopped because it could not prove the host is in a safe state. Follow the steps shown on the item. |

## Metrics, logs and MCP

| Symptom                                                    | Cause and fix                                                                                                                      |
| ---------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| `METRICS_BACKEND_UNAVAILABLE` / `LOGS_BACKEND_UNAVAILABLE` | Prometheus and Loki are not running. Add `observability` to `COMPOSE_PROFILES` in `.env`, then `sudo docker compose up -d --wait`. |
| `/mcp` answers 502                                         | The MCP server is off or unhealthy. `sudo docker compose logs mcp`; enable with `install.sh --with-mcp`.                           |
| No email alerts                                            | Set `PPANEL_SMTP_URL` and `PPANEL_SMTP_FROM`, then `sudo docker compose up -d --wait`.                                             |

## Upgrades and rollbacks

See the error table in [Upgrade and rollback](/docs/upgrade-rollback). The most common ones:

- `cannot get image … nothing changed`: the old version is still running; fix registry access or use
  `--images-dir`.
- `database migration failed`: run the `rollback.sh` command the script printed.
- `PPANEL_MASTER_KEY differs …`: restore the escrowed key in `.env`.

## Related pages

- [Known limitations](/docs/known-limitations)
- [FAQ](/docs/faq)
- [Network and ports](/docs/network-and-ports)
