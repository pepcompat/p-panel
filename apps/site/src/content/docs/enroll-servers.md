---
title: Enroll servers
description: Add a Linux server with a one-time token, verify it comes online, upgrade or remove its agent.
section: Installation
order: 60
---

Enrolling installs the pPanel agent on a server and gives it its own certificate. The agent then connects
outbound to the Center; nothing is opened on the server.

## Prerequisites

- The permission to enroll servers (Platform Owner or Ops Admin).
- Root on the server, which runs Linux with systemd, amd64 or arm64 ([Requirements](/docs/requirements)).
- The server can reach the Center on 443 and the agent gateway on 4443
  ([Network and ports](/docs/network-and-ports)).

## 1. Create a one-time token

1. Go to **Servers** and select **+ Enroll server**.
2. Fill in:
   - **Server name**: lowercase letters, digits and dashes, at most 63 characters.
   - **Environment**: Production, UAT or Development. Production servers get stricter rules (step-up and
     approvals) for privileged actions.
   - **Tags** (optional): comma separated, for example `web, api`.
   - **Token lifetime**: 5, 10, 15 (default), 30 or 60 minutes.
3. Select **Create one-time token**.

The page shows the **Install command**, with the token embedded. It is shown only once: select
**Copy command** now. The Center keeps only a hash of the token, and each token enrolls exactly one server.

## 2. Run the install command on the server

Paste the command into a root shell on the server. For 0.9.0-rc.5 it looks like this:

```bash
curl -fsSLO https://github.com/pepcompat/p-panel/releases/download/v0.9.0-rc.5/install-agent.sh && sudo bash install-agent.sh --center-url https://panel.example.com --token <one-time token> --version 0.9.0-rc.5
```

If the Center was installed with `--tls internal`, the agent must trust Caddy's root CA. Copy
`/opt/ppanel/secrets/caddy-root.crt` from the Center to the server, then add `--ca-file caddy-root.crt`:

```bash
sudo bash install-agent.sh --center-url https://panel.example.com --token <one-time token> \
  --version 0.9.0-rc.5 --ca-file caddy-root.crt
```

`install-agent.sh`:

1. downloads `ppanel-agent-linux-<arch>` and `SHA256SUMS` (and `SHA256SUMS.sig` if present);
2. verifies the checksum, always, and the signature when the release is signed or you pass `--pubkey`;
3. installs `/usr/local/bin/ppanel-agent`, creates `/var/lib/ppanel-agent` (0700) and
   `/etc/ppanel-agent` with `config.yaml`;
4. enrolls once: the agent creates its private key locally (it never leaves the server) and receives a
   7-day certificate. The token is passed through the environment, not the command line;
5. installs and starts the hardened `ppanel-agent.service`.

### What you should see

The script ends with:

```text
[install-agent] ppanel-agent.service active (journalctl -u ppanel-agent -f)
```

In the UI the server appears under **Servers** as **Enrolling**, then **Online**. A server stays Online
while heartbeats (every 15 seconds) arrive; it turns Stale after 45 seconds without one and Offline after
120 seconds.

## install-agent.sh options

| Option                | Meaning                                                                         |
| --------------------- | ------------------------------------------------------------------------------- |
| `--center-url URL`    | Center base URL (`https://…`); required for the first install                   |
| `--token TOKEN`       | one-time enrollment token (`ppe_…`), or set `PPANEL_ENROLL_TOKEN`               |
| `--version V`         | release to install; without it the script uses the latest stable release        |
| `--from-dir DIR`      | offline: take the agent binary, `SHA256SUMS` and `SHA256SUMS.sig` from DIR      |
| `--download-base URL` | an `https://` mirror instead of GitHub                                          |
| `--pubkey FILE`       | release public key (PEM); makes the signature check mandatory                   |
| `--ca-file FILE`      | CA bundle to trust for the Center (needed with `--tls internal`)                |
| `--force-enroll`      | enroll again even if the server already has an identity                         |
| `--uninstall`         | stop and disable the service, remove the binary and unit                        |
| `--purge`             | with `--uninstall`: also delete `/var/lib/ppanel-agent` and `/etc/ppanel-agent` |
| `--print-unit`        | print the embedded systemd unit and exit                                        |

> **Tip** Pass `--version` with your Center's version (the command shown by the UI already does). Without
> it, since 0.9.0-rc.4 the script asks GitHub for the newest release, pre-releases included, which may be
> newer than your Center.

## Optional agent features

Some features are switched on per server in `/etc/ppanel-agent/config.yaml`, then
`sudo systemctl restart ppanel-agent`:

- `ownedUnits`: systemd units pPanel may restart;
- `build.enabled`: use this server as a build node;
- `backup.enabled` and `helperImage`: backups on this server;
- `logs.sources`: log files to ship.

The agent's systemd unit only allows writes to the paths it manages. Restores into other paths need a
drop-in: `sudo systemctl edit ppanel-agent`, then add `ReadWritePaths=/srv/app/data` under `[Service]`.

## Upgrade an agent

Upgrade the Center first, then agents. On each server:

```bash
sudo bash install-agent.sh --version <new version>
```

The script replaces the binary after verification and restarts the service. It prints
`already enrolled …; not re-enrolling`: the identity is kept, no token is needed. See
[Upgrade and rollback](/docs/upgrade-rollback).

## Remove a server

1. In the UI, open the server and go to **Settings → Revoke agent…**. Type the server name to confirm;
   production servers also ask for a 2FA code. The certificate is revoked at once and the server shows
   **Revoked**. Workloads on the server keep running.
2. On the server, remove the agent:

```bash
sudo bash install-agent.sh --uninstall           # keeps the identity in /var/lib/ppanel-agent
sudo bash install-agent.sh --uninstall --purge   # also deletes identity and configuration
```

To manage the server again later, enroll it with a new token.

## Common errors

| Symptom                                              | Cause and fix                                                                                       |
| ---------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| `enrollment failed` (401 `ENROLLMENT_TOKEN_INVALID`) | The token is unknown, used or expired (one error for all three). Create a new token.                |
| `enrollment failed` with a certificate error         | The Center uses `--tls internal`; add `--ca-file`.                                                  |
| `download failed: …/install-agent.sh` or the binary  | No access to GitHub, or no `--version` on a pre-release. Use `--version`, a mirror or `--from-dir`. |
| `CHECKSUM MISMATCH … — do not install`               | Corrupt or tampered download. Download again.                                                       |
| `ppanel-agent.service is not active`                 | Read the printed journal lines; often port 4443 is blocked or `--gateway-host` does not resolve.    |
| Server stays Enrolling or turns Offline              | The server cannot reach port 4443. Check firewalls and `nc -vz <gateway-host> 4443`.                |
| 426 `AGENT_PROTOCOL_UNSUPPORTED`                     | Agent and Center versions are incompatible. Install the agent version that matches the Center.      |
| Server shows **outdated**                            | The agent is older than the previous minor release. Upgrade it.                                     |
| Rate limited                                         | The enrollment endpoint allows 10 requests per minute per IP. Wait and retry.                       |

More in [Troubleshooting](/docs/troubleshooting).

## Related pages

- [Servers](/docs/servers)
- [Network and ports](/docs/network-and-ports)
- [Upgrade and rollback](/docs/upgrade-rollback)
