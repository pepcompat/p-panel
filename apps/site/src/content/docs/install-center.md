---
title: Install the Center
description: One-line install with get-ppanel.sh, what it does, checksum and signature checks, the manual alternative and master-key escrow.
section: Installation
order: 20
---

This page installs one pPanel Center on a Linux host with Docker Compose. Do it once per Center. Check
[Requirements](/docs/requirements) and [Network and ports](/docs/network-and-ports) first.

> **Note** 0.9.0-rc.6 is a release candidate. The installer is tested end to end on Ubuntu 24.04 systemd
> containers, not yet on real VMs. Try it on a disposable host before you rely on it.

## One-line install

```bash
curl -fsSLO https://github.com/pepcompat/p-panel/releases/download/v0.9.0-rc.6/get-ppanel.sh && sudo bash get-ppanel.sh --domain panel.example.com --tls ops@example.com --install-docker
```

- `--domain`: the DNS name of the UI and API.
- `--tls`: an email address for an ACME certificate, or `internal` for Caddy's own CA. If you leave it
  out, the default is `internal`.
- `--install-docker`: installs Docker if it is missing (Ubuntu 22.04 and 24.04 only, see below).

The script is downloaded first and then run, never piped into a shell, so you can read it before you run
it: `less get-ppanel.sh`.

### What get-ppanel.sh does

1. Checks that it runs on Linux amd64 or arm64, as root, and that `sha256sum`, `tar`, `openssl`, `awk` and
   `curl` are present.
2. Checks for Docker Engine 24+ and Compose v2 2.20+. With `--install-docker` it installs `docker.io` and
   `docker-compose-v2` from the Ubuntu archive when they are missing; without it, it stops.
3. Downloads `ppanel-center-0.9.0-rc.6.tar.gz`, `SHA256SUMS` and, if present, `SHA256SUMS.sig` over HTTPS.
4. Verifies the checksum (always) and the ed25519 signature (when the release is signed or you pass
   `--pubkey`).
5. Unpacks the bundle to `/opt/ppanel-installer/ppanel-center-0.9.0-rc.6`. This copy is kept; you use it
   later for upgrades.
6. Runs the bundle's `install.sh` with every option it does not handle itself (`--domain`, `--tls`,
   `--gateway-host`, `--gateway-bind`, `--with-mcp`, and so on).

### What install.sh does

1. Checks root, Docker 24+, Compose 2.20+, at least 2 GB RAM, and that ports 443 and 4443 are free
   (ports already held by a running pPanel stack are ignored).
2. Copies the bundle to `/opt/ppanel` and writes `/opt/ppanel/.env` (mode 0600, root) from the template.
3. Generates every secret with `openssl rand`: the master key, the access-token signing secret, the
   database password, the metrics scrape token and the one-time setup token. Existing secrets are never
   overwritten.
4. Pulls `ghcr.io/pepcompat/ppanel-api` and `ppanel-web` (and `ppanel-mcp` with `--with-mcp`) and pins
   them in `.env` by tag **and** digest.
5. Runs `docker compose up -d --wait`. The first start applies the database migrations.
6. Checks `https://<domain>/api/v1/health` and `/api/v1/version` through the proxy, and checks that the
   running containers use the pinned images.
7. Prints a summary with the escrow reminder, the first-boot address and the one-time setup token.

Re-running the installer is safe. It keeps every secret and image pin, adds new settings from a newer
template, and converges the stack. It never changes the installed version; use
[upgrade.sh](/docs/upgrade-rollback) for that.

### What you should see

```text
[install] healthy: https://panel.example.com (version 0.9.0-rc.6)

================================================================================
 pPanel 0.9.0-rc.6 is running at https://panel.example.com
   agent gateway (mTLS): panel.example.com:4443 — allow it ONLY from managed hosts
   service:              systemctl status ppanel (starts at boot; --no-service skips it)
   config + secrets:     /opt/ppanel/.env (0600 root)

 !!! ESCROW NOW: copy PPANEL_MASTER_KEY from /opt/ppanel/.env to OFFLINE storage, separate from database
 !!! backups (docs/INSTALL.md §4). Without it no DB backup can be decrypted.

 First boot: open https://panel.example.com/setup and use this one-time setup token (shown once):
   <setup token>
================================================================================
```

With `--tls internal` the summary also prints the path of the internal root CA,
`/opt/ppanel/secrets/caddy-root.crt`. Agents need a copy of it.

Next: escrow the master key (below), then complete the [first login](/docs/first-login).

## Try it first with --dry-run

```bash
sudo bash get-ppanel.sh --domain panel.example.com --tls ops@example.com --dry-run
```

`--dry-run` downloads, verifies and unpacks the bundle, prints the `install.sh` command it would run, and
stops. It does not check or install Docker and does not touch `/opt/ppanel`. It still writes the unpacked
bundle under `/opt/ppanel-installer` (or `--workdir`).

## --install-docker scope

`--install-docker` only works on **Ubuntu 22.04 and 24.04**. It uses the Ubuntu archive packages, no
third-party script. On any other distribution it stops with:

```text
--install-docker supports Ubuntu 22.04/24.04 only (found <os> <version>); install Docker Engine ≥ 24 + Compose v2 ≥ 2.20 yourself (https://docs.docker.com/engine/install/) and re-run
```

Install Docker yourself and run the command again without the flag.

## Checksums and signatures

Every release ships a `SHA256SUMS` file. Both installers refuse to continue on a checksum mismatch.

Releases can also ship `SHA256SUMS.sig`, an ed25519 signature, and `ppanel-release.pub`. When a release is
signed, its installers carry the public key and verify the signature automatically.

> **Warning** Releases up to 0.9.0-rc.6 are **unsigned**. The installer prints
> `WARNING: unsigned release — checksum verified, signature NOT verified`. The checksum proves the files
> match `SHA256SUMS`, not who published them. Compare `SHA256SUMS` with the copy on the
> [GitHub release page](https://github.com/pepcompat/p-panel/releases) over a trusted connection.

For a signed release, you can pin the key yourself with `--pubkey ppanel-release.pub`, after comparing the
key with the one published in the repository or release notes.

## Manual install

The one-liner automates these steps. Use them if you prefer to inspect each file or need a custom layout.

```bash
VERSION=0.9.0-rc.6
BASE=https://github.com/pepcompat/p-panel/releases/download/v$VERSION
curl -fsSLO $BASE/ppanel-center-$VERSION.tar.gz -O $BASE/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
tar xzf ppanel-center-$VERSION.tar.gz && cd ppanel-center-$VERSION

sudo ./install.sh --domain panel.example.com --tls ops@example.com
```

On a signed release, also download `SHA256SUMS.sig` and `ppanel-release.pub` and verify:

```bash
openssl pkeyutl -verify -pubin -inkey ppanel-release.pub -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig
```

Keep the unpacked bundle directory: it holds the scripts for later upgrades. All `install.sh` options are
in [Install options](/docs/install-options).

## Run it as a service

Since 0.9.0-rc.5 the installer also sets up `ppanel.service`, a systemd unit around the Docker Compose stack. The
Center still runs in containers, but you manage it with the usual commands, and it starts at boot after Docker.

```bash
sudo systemctl status ppanel     # "active (exited)" means the stack is up
sudo systemctl restart ppanel    # stop and start the stack; containers and data are kept
sudo systemctl stop ppanel       # stop every container; volumes are kept
journalctl -u ppanel             # start and stop output
cd /opt/ppanel && sudo docker compose logs -f api   # application logs
```

`upgrade.sh` installs or refreshes the unit, so an install from an earlier release gets it on upgrade. Pass
`--no-service` to skip it; the containers' restart policy then still starts the stack at boot.

## Reach it by IP as well as by name

Since 0.9.0-rc.6 the Center can answer at its domain and at extra addresses at the same time, for example the
server's IP while DNS is not set up yet. Run `install.sh` again from the unpacked bundle:

```bash
cd /opt/ppanel-installer/ppanel-center-0.9.0-rc.6
sudo ./install.sh --alt-host auto            # auto = the IP of this server's default route
sudo ./install.sh --alt-host 203.0.113.10    # or name it; repeat --alt-host for more
sudo ./install.sh --alt-host none            # serve the domain only again
```

The installer checks each address and prints it next to the domain:
`pPanel 0.9.0-rc.6 is running at https://panel.example.com and https://203.0.113.10`.

- Extra addresses always use Caddy's internal CA, because public CAs do not issue certificates for a bare IP
  here. Your browser shows a warning the first time; import `/opt/ppanel/secrets/caddy-root.crt` to avoid it.
- Only the first IP in the list works for browsers, which send no server name to an IP. Extra DNS names have
  no such limit.
- The MCP server for AI clients answers only at the domain.
- Agents connect to the agent gateway at `--gateway-host`, which defaults to the domain. If the domain does
  not resolve yet, also pass `--gateway-host 203.0.113.10`; the gateway certificate already includes every
  extra address.

## Escrow the master key

`install.sh` generates `PPANEL_MASTER_KEY` and stores it only in `/opt/ppanel/.env`. It encrypts, in the
database, the agent CA private key, TOTP secrets, application, webhook and channel secrets, backup
repository passwords, SSH private keys, cloud provider tokens, managed-database credentials and the
OAuth/MCP signing keys.

> **Warning** The master key is never part of any backup. If you lose it, every encrypted value in the
> database and in every database backup is unrecoverable: you rebuild the CA, re-enroll every server and
> re-enter every secret and 2FA factor.

### What to store

| Value                              | When                                            |
| ---------------------------------- | ----------------------------------------------- |
| `PPANEL_MASTER_KEY`                | always, right after the install                 |
| `PPANEL_MCP_SERVICE_SECRET`        | when the MCP server is enabled                  |
| `PPANEL_CENTER_BACKUP_PASSWORD`    | once you configure Center backups               |
| `PPANEL_CATALOG_TRUSTED_KEYS`      | when you use a signed plugin catalog            |
| Backup repository recovery exports | for every backup repository, after it is set up |

### Where to store it

Store the escrow **off the Center host** and **separately from database backups**. A database dump plus
the key is a full compromise; a dump alone is not. Two good options:

- Print the values once and seal the paper in two separate places.
- Encrypt them to an operator key with [age](https://age-encryption.org) and keep the file offline:

```bash
sudo grep '^PPANEL_MASTER_KEY=' /opt/ppanel/.env | age -r <operator-age-public-key> > ppanel-escrow.age
```

Never put escrow material in a ticket, a chat, the repository, the backup host or a restic repository.

`upgrade.sh` prints a short fingerprint of the key before each upgrade, so you can check that the escrowed
copy still matches. Changing the master key is a manual re-encryption task and is not automated in this
release.

## Where files live

| Path                                       | Contents                                                                                                                                               |
| ------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `/opt/ppanel/`                             | `compose.yml`, `Caddyfile`, `env.template`, `VERSION`, the scripts (`install.sh`, `upgrade.sh`, `rollback.sh`, `backup-center.sh`, `install-agent.sh`) |
| `/opt/ppanel/.env`                         | all configuration and secrets (0600, root)                                                                                                             |
| `/opt/ppanel/secrets/`                     | metrics scrape token, internal root CA `caddy-root.crt` (with `--tls internal`)                                                                        |
| `/opt/ppanel/backups/`                     | database dumps, including pre-upgrade dumps (0700)                                                                                                     |
| `/opt/ppanel/catalog/`                     | optional signed plugin catalog                                                                                                                         |
| `/opt/ppanel-installer/ppanel-center-<v>/` | unpacked bundle kept by `get-ppanel.sh`                                                                                                                |
| Docker volumes                             | `ppanel_pgdata` (database), `ppanel_caddy_data`, `ppanel_caddy_config`, plus `ppanel_promdata` and `ppanel_lokidata` with observability                |

The stack has these containers: `postgres`, `api`, `web`, `proxy`, and optionally `mcp`, `prometheus` and
`loki`. Day-to-day commands:

```bash
cd /opt/ppanel
sudo docker compose ps
sudo docker compose logs -f api
```

## Common errors

| Message                                                            | Fix                                                                                   |
| ------------------------------------------------------------------ | ------------------------------------------------------------------------------------- |
| `run as root (sudo …)`                                             | Run with `sudo`.                                                                      |
| `Docker Engine ≥ 24 and the Compose v2 plugin ≥ 2.20 are required` | Install Docker, or add `--install-docker` on Ubuntu 22.04/24.04.                      |
| `at least 2 GB RAM required`                                       | Use a larger host.                                                                    |
| `port 443 is already in use on this host`                          | Stop the service using the port (often another web server).                           |
| `--domain is required for the first install`                       | Add `--domain`.                                                                       |
| `CHECKSUM MISMATCH … — do not install`                             | The download is corrupt or tampered with. Download again from the release page.       |
| `cannot pull … (offline? use --images-dir)`                        | The host cannot reach `ghcr.io`. Fix egress, or do an offline install.                |
| `TLS verification through the proxy failed`                        | The ACME certificate is not issued yet: check DNS and that port 80 is reachable.      |
| `stack did not become healthy`                                     | Read the printed API log, or `sudo docker compose logs api`.                          |
| `pPanel X is installed in /opt/ppanel; use upgrade.sh`             | A different version is installed. See [Upgrade and rollback](/docs/upgrade-rollback). |

More in [Troubleshooting](/docs/troubleshooting).

## Related pages

- [Install options](/docs/install-options)
- [First login](/docs/first-login)
- [Enroll servers](/docs/enroll-servers)
- [Center backup](/docs/center-backup)
