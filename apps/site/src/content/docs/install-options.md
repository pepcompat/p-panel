---
title: Install options
description: Every option of get-ppanel.sh and install.sh, TLS modes, the agent gateway address, the MCP server and offline installs.
section: Installation
order: 30
---

`get-ppanel.sh` handles download and verification, then passes every option it does not know to
`install.sh`. You can therefore give any `install.sh` option to the one-liner. Both scripts print their
help with `--help`.

## get-ppanel.sh options

| Option                | Default                                   | Meaning                                                                                        |
| --------------------- | ----------------------------------------- | ---------------------------------------------------------------------------------------------- |
| `--version V`         | the release the script was published with | release to install                                                                             |
| `--download-base URL` | the GitHub release of that version        | an `https://` mirror holding the release files                                                 |
| `--from-dir DIR`      | none                                      | offline: take `ppanel-center-<v>.tar.gz`, `SHA256SUMS` and `SHA256SUMS.sig` (if any) from DIR  |
| `--pubkey FILE`       | key embedded in signed releases           | release public key (PEM) used to verify `SHA256SUMS.sig`; makes the signature mandatory        |
| `--install-docker`    | off                                       | install Docker Engine and Compose v2 from the Ubuntu archive when missing (Ubuntu 22.04/24.04) |
| `--workdir DIR`       | `/opt/ppanel-installer`                   | where the bundle is unpacked and kept                                                          |
| `--dry-run`           | off                                       | verify and unpack, print the `install.sh` command, change nothing else                         |
| `-h`, `--help`        |                                           | show help                                                                                      |

Everything else, for example `--domain` or `--with-mcp`, goes to `install.sh`. Use `--` to pass the rest
of the line unchanged.

## install.sh options

| Option                | Default                          | Meaning                                                                                                                          |
| --------------------- | -------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| `--domain NAME`       | none (required on first install) | public DNS name of the web UI and API                                                                                            |
| `--tls MODE`          | `internal`                       | an email address for ACME, or `internal` for Caddy's own CA                                                                      |
| `--alt-host H`        | none                             | also serve the web UI at H, e.g. the server's IP (0.9.0-rc.6+); repeat or comma-separate; `auto` = this host's IP; `none` clears |
| `--gateway-host NAME` | the value of `--domain`          | name agents use to reach the agent gateway on port 4443; prefer a private name                                                   |
| `--gateway-bind IP`   | `0.0.0.0`                        | address port 4443 is published on; use a private IP when you can                                                                 |
| `--dir DIR`           | `/opt/ppanel`                    | install root                                                                                                                     |
| `--version V`         | the bundle's `VERSION` file      | release to install (only for a first install; it must match an existing install)                                                 |
| `--image-prefix P`    | `ghcr.io/pepcompat/`             | image registry prefix; `''` uses local images named `ppanel-api:<v>`                                                             |
| `--images-dir DIR`    | none                             | `docker load` every `*.tar` and `*.tar.gz` in DIR first (offline installs)                                                       |
| `--with-mcp`          | off                              | also run the MCP server for AI clients (same as `PPANEL_ENABLE_MCP=1`)                                                           |
| `--no-start`          | off                              | write the files only; start later with `sudo systemctl start ppanel`                                                             |
| `--no-service`        | off                              | do not install the `ppanel.service` systemd unit (0.9.0-rc.5+); Docker restart policies still start the stack at boot            |
| `-h`, `--help`        |                                  | show help                                                                                                                        |

The values you pass are saved in `/opt/ppanel/.env` (`PPANEL_DOMAIN`, `PPANEL_TLS`, `PPANEL_ALT_HOSTS`,
`PPANEL_GATEWAY_HOST`, `PPANEL_GATEWAY_BIND`). On a re-run you only pass what you want to change.

## TLS: ACME or internal

| Mode                    | Use when                            | What you get                                                                                         |
| ----------------------- | ----------------------------------- | ---------------------------------------------------------------------------------------------------- |
| `--tls ops@example.com` | the domain is public                | a Let's Encrypt or ZeroSSL certificate managed by Caddy; needs public DNS and ports 80/443 reachable |
| `--tls internal`        | private network, lab, no public DNS | a certificate from Caddy's own CA; root CA exported to `/opt/ppanel/secrets/caddy-root.crt`          |

With `internal`:

- Browsers warn until you trust `caddy-root.crt` on your workstation.
- Each agent needs the root CA at enrollment: copy the file to the server and add
  `--ca-file caddy-root.crt` to the install command.
- Back up the `ppanel_caddy_data` volume. It holds the internal CA that agents trust.

HSTS is sent in both modes.

## Agent gateway address

Agents first enroll over HTTPS on port 443, then switch to mutual TLS on port 4443. By default 4443 is
published on every interface under the same name as the UI. If your servers share a private network with
the Center, keep the gateway off the public interface:

```bash
sudo bash get-ppanel.sh --domain panel.example.com --tls ops@example.com \
  --gateway-host panel-gw.internal.example.com --gateway-bind 10.20.0.5
```

- `--gateway-host` must resolve, from every managed server, to an address where port 4443 is reachable.
  The gateway certificate is issued for this name.
- `--gateway-bind` must be an address of the Center host.

Never put a TLS-terminating proxy or load balancer in front of 4443: the mutual TLS must run end to end.
See [Network and ports](/docs/network-and-ports).

## MCP server

`--with-mcp` adds the optional MCP server for AI clients:

- sets `PPANEL_ENABLE_MCP=1` and adds `mcp` to `COMPOSE_PROFILES` in `.env`;
- generates `PPANEL_MCP_SERVICE_SECRET` (never printed; escrow it with the master key);
- pulls and pins `ghcr.io/pepcompat/ppanel-mcp`;
- checks `https://<domain>/.well-known/oauth-protected-resource/mcp` after the start.

The MCP server has no published port, runs read-only as a non-root user and only talks to the API. AI
clients use `https://<domain>/mcp`. You can enable it later by re-running `install.sh --with-mcp` from the
same bundle. Once enabled it stays on; to turn it off, set `PPANEL_ENABLE_MCP=0`, remove `mcp` from
`COMPOSE_PROFILES` in `.env`, then run `sudo docker compose up -d --remove-orphans` in `/opt/ppanel`.
Registered AI clients stay in the database. See [AI and MCP](/docs/ai-mcp).

## Offline and mirrored installs

For a host without internet access:

1. On a connected machine, download the release files: `ppanel-center-<v>.tar.gz`, `SHA256SUMS`,
   `SHA256SUMS.sig` (if present) and `get-ppanel.sh`.
2. Pull the container images and save them as `*.tar` files (add `ppanel-mcp` if you need it):

   ```bash
   for i in ppanel-api ppanel-web; do
     docker pull ghcr.io/pepcompat/$i:0.9.0-rc.6
     docker save -o $i-0.9.0-rc.6.tar ghcr.io/pepcompat/$i:0.9.0-rc.6
   done
   ```

3. Copy everything to the Center host, for example to `/root/ppanel-release` and `/root/ppanel-images`.
4. Run:

```bash
sudo bash get-ppanel.sh --from-dir /root/ppanel-release \
  --domain panel.example.com --tls internal --images-dir /root/ppanel-images
```

`--from-dir` skips the download but still verifies the checksum. `--images-dir` is passed to `install.sh`,
which loads the images before it pins them. Docker itself must already be installed.

For an internal HTTPS mirror instead, use `--download-base https://mirror.example.com/ppanel/v0.9.0-rc.6`.
To make enrollment commands download `install-agent.sh` from your mirror too, set
`PPANEL_AGENT_DOWNLOAD_BASE` in `/opt/ppanel/.env` and run `sudo docker compose up -d --wait`.

## Settings in .env

Other options live in `/opt/ppanel/.env`. After editing, run `sudo docker compose up -d --wait` in
`/opt/ppanel`.

| Key                                                          | Purpose                                                                                      |
| ------------------------------------------------------------ | -------------------------------------------------------------------------------------------- |
| `COMPOSE_PROFILES`                                           | comma list of optional profiles: `observability` (Prometheus + Loki), `mcp`                  |
| `PPANEL_HTTP_PORT`, `PPANEL_HTTPS_PORT`                      | proxy ports (default 80 and 443)                                                             |
| `PPANEL_SMTP_URL`, `PPANEL_SMTP_FROM`                        | email alerts                                                                                 |
| `PPANEL_GIT_HOST_ALLOWLIST`, `PPANEL_REGISTRY_ALLOWLIST`     | which Git hosts and registries deployments may use (default Git host: `github.com`)          |
| `PPANEL_MIN_AGENT_VERSION`                                   | override the minimum agent version (default: previous minor)                                 |
| `PPANEL_AGENT_DOWNLOAD_BASE`                                 | where enrollment commands download `install-agent.sh`                                        |
| `PPANEL_PRIVATE_GATEWAY_URL`                                 | a second, private gateway address advertised to agents, for example `https://10.20.0.5:4443` |
| `PPANEL_CENTER_SOURCE_CIDRS`, `PPANEL_CENTER_DEST_CIDRS`     | the Center's addresses as servers see them; fill before using firewall policies              |
| `PPANEL_CATALOG_DIR`, `PPANEL_CATALOG_TRUSTED_KEYS`          | signed plugin catalog                                                                        |
| `PPANEL_CENTER_BACKUP_REPO`, `PPANEL_CENTER_BACKUP_PASSWORD` | Center backups, see [Center backup](/docs/center-backup)                                     |

Without the `observability` profile, metric history and log search answer
`METRICS_BACKEND_UNAVAILABLE` or `LOGS_BACKEND_UNAVAILABLE`; live fleet metrics from heartbeats still work.

## Related pages

- [Install the Center](/docs/install-center)
- [Network and ports](/docs/network-and-ports)
- [Upgrade and rollback](/docs/upgrade-rollback)
