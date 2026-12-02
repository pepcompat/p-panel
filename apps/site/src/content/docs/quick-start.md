---
title: Quick start
description: Install the Center with one command, create the owner account, turn on 2FA and bring your first server online.
section: Getting started
order: 20
---

This page takes you from an empty Ubuntu host to a first managed server showing **Online**, in about ten
minutes. It uses the one-line installer and sensible defaults. For every option and for a production
checklist, see [Install the Center](/docs/install-center).

## Before you start

You need:

- A Center host: Ubuntu 22.04 or 24.04, amd64 or arm64, at least 2 GB RAM, root access. See
  [Requirements](/docs/requirements).
- A DNS name for the Center, for example `panel.example.com`, that points at the host. For a public
  certificate, ports 80 and 443 must be reachable from the internet.
- One Linux server with systemd to manage. It must reach the Center on ports 443 and 4443.
- A TOTP authenticator app (any standard app that scans a QR code).

> **Tip** No public DNS? Use `--tls internal` instead of an email address. Caddy then issues the
> certificate from its own CA, and you add one extra flag when you enroll servers (step 5).

## 1. Install the Center

On the Center host, run:

```bash
curl -fsSLO https://github.com/pepcompat/p-panel/releases/download/v0.9.0-rc.3/get-ppanel.sh && sudo bash get-ppanel.sh --domain panel.example.com --tls ops@example.com --install-docker
```

Replace `panel.example.com` with your DNS name and `ops@example.com` with the email for the ACME
account. `--install-docker` installs Docker Engine and Compose v2 from the Ubuntu archive if they are
missing.

The installer downloads the release, verifies its checksum, starts the stack and checks its health. At
the end it prints a summary like this:

```text
================================================================================
 pPanel 0.9.0-rc.3 is running at https://panel.example.com
   agent gateway (mTLS): panel.example.com:4443 — allow it ONLY from managed hosts
   config + secrets:     /opt/ppanel/.env (0600 root)

 !!! ESCROW NOW: copy PPANEL_MASTER_KEY from /opt/ppanel/.env to OFFLINE storage, separate from database
 !!! backups (docs/INSTALL.md §4). Without it no DB backup can be decrypted.

 First boot: open https://panel.example.com/setup and use this one-time setup token (shown once):
   <setup token>
================================================================================
```

Copy the setup token now.

## 2. Escrow the master key

Do this before anything else. `PPANEL_MASTER_KEY` encrypts every secret in the database; without it no
backup can be decrypted. Copy it to storage that is **not** on the Center host and **not** next to your
database backups. The "Escrow the master key" section of [Install the Center](/docs/install-center)
shows how.

## 3. Create the owner account

1. Open `https://panel.example.com/login` in your browser.

   > **Note** The installer prints `https://<domain>/setup` as the first-boot address. In 0.9.0-rc.3 that
   > path shows a 404 page. Use `/login`: until the first account exists, it shows the setup form.

2. On **Create the first administrator**, fill in **Display name**, **Email**, **Password** (at least 12
   characters) and the **Setup token** from step 1.
3. Select **Create administrator**. You see "Administrator created. Sign in to continue."
4. Sign in with the email and password you just set.

The first account gets the Platform Owner role.

## 4. Turn on two-factor authentication

1. Open the account menu (top right) and select **Enable 2FA**. You can also go to
   **Settings → Security → Set up 2FA**.
2. Select **Generate QR code** and scan it with your authenticator app.
3. Enter the 6-digit code and select **Confirm and enable**.
4. Save the recovery codes somewhere safe, tick **I have stored these codes somewhere safe**, then
   select **Continue to pPanel**.

Without 2FA you cannot approve changes or do anything privileged on production servers.

## 5. Enroll your first server

1. Go to **Servers** and select **+ Enroll server**.
2. Enter a **Server name** (lowercase letters, digits and dashes), pick an **Environment** (Production,
   UAT or Development), and keep the default **Token lifetime** of 15 minutes.
3. Select **Create one-time token**. The page shows an **Install command**. It is shown only once, so
   select **Copy command**.
4. On the server, run the copied command as root. It looks like this:

   ```bash
   curl -fsSLO https://github.com/pepcompat/p-panel/releases/download/v0.9.0-rc.3/install-agent.sh && sudo bash install-agent.sh --center-url https://panel.example.com --token <one-time token> --version 0.9.0-rc.3
   ```

   If you installed the Center with `--tls internal`, copy `/opt/ppanel/secrets/caddy-root.crt` from the
   Center to the server first and add `--ca-file caddy-root.crt` to the command.

The script verifies the agent binary, enrolls once, installs the `ppanel-agent` systemd service and
starts it. It ends with `ppanel-agent.service active`.

## 6. See it online

Back in the UI, the server appears under **Servers** as **Enrolling**, then **Online** within a few
seconds. Open it to see its facts, metrics and capabilities.

## If something goes wrong

| Symptom                                        | Fix                                                                                                                |
| ---------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| `port 443 is already in use on this host`      | Stop the web server that holds the port, or install on another host.                                               |
| `TLS verification through the proxy failed`    | The ACME certificate is not issued yet. Check that DNS points at the host and port 80 is reachable.                |
| Lost the setup token                           | `sudo grep '^PPANEL_SETUP_TOKEN=' /opt/ppanel/.env`                                                                |
| `enrollment failed` on the server              | The token expired or was used. Create a new one. With `--tls internal`, add `--ca-file`.                           |
| Server stays **Enrolling** or goes **Offline** | The server cannot reach port 4443 on the Center. Check the firewall. See [Troubleshooting](/docs/troubleshooting). |

## Next steps

- [First login](/docs/first-login): users, roles and least privilege.
- [Network and ports](/docs/network-and-ports): lock port 4443 down to your servers.
- [Center backup](/docs/center-backup): schedule Center backups.
- [Enroll servers](/docs/enroll-servers): the rest of your fleet.
