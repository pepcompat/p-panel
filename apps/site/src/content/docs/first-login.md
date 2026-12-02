---
title: First login
description: Create the owner account with the setup token, enable 2FA and add further users with least privilege.
section: Installation
order: 50
---

Right after the install, the Center has no users. The first account you create becomes the Platform
Owner. This page walks through that, 2FA, and adding the rest of your team.

## Prerequisites

- The Center is installed and healthy ([Install the Center](/docs/install-center)).
- The one-time setup token printed by the installer.
- A TOTP authenticator app on your phone or computer.

> **Note** The installer never creates default accounts. The `dev`, `superadmin`, `admin` and `user1`
> accounts you may see mentioned for development exist only in a developer database seed and never in
> an installed Center.

## 1. Find the setup token

The installer prints it once, at the end of the first install. If you lost it, read it from the Center:

```bash
sudo grep '^PPANEL_SETUP_TOKEN=' /opt/ppanel/.env
```

The token only works while no user exists.

## 2. Create the owner account

1. Open `https://panel.example.com/login`.

   > **Note** The installer prints `https://<domain>/setup`. In 0.9.0-rc.3 that path shows a 404 page;
   > open `/login` instead. While no user exists, the sign-in page shows the setup form.

2. On **Create the first administrator**, fill in:
   - **Display name**
   - **Email**: used to sign in
   - **Password**: at least 12 characters
   - **Setup token**
3. Select **Create administrator**. You see "Administrator created. Sign in to continue."
4. Sign in with your email and password and select **Continue**.

## 3. Enable two-factor authentication

Do this immediately. Without 2FA you cannot approve changes, act on production servers, revoke servers or
manage users.

1. Open the account menu and select **Enable 2FA**, or go to **Settings → Security → Set up 2FA**.
2. Select **Generate QR code** and scan the QR code with your authenticator app.
3. Enter the 6-digit code from the app and select **Confirm and enable**.
4. Copy the recovery codes (**Copy codes**) and store them safely. Each works once, and they are not shown
   again.
5. Tick **I have stored these codes somewhere safe** and select **Continue to pPanel**.

From now on, sign-in asks for a **2FA code** after the password. If you lose your authenticator, select
**Use a recovery code instead**.

## 4. Add users with least privilege

**Settings → Users & roles** lists users, their role bindings and 2FA status, and adds role bindings with
**+ Role binding**. In 0.9.0-rc.3 new users are created through the API, not the UI. Creating a user or
changing a role binding needs a fresh 2FA code (a step-up token, see [API](/docs/api)):

```bash
curl -fsS https://panel.example.com/api/v1/users \
  -H "Authorization: Bearer $ACCESS_TOKEN" -H "X-Step-Up: $STEP_UP_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"email":"dev1@example.com","password":"<at least 12 characters>","displayName":"Dev One",
       "bindings":[{"roleKey":"deployer","scopeType":"environment","scopeId":"uat"}]}'
```

Role keys are `platform_owner`, `ops_admin`, `deployer` and `viewer`. Scope types are `global` (no
`scopeId`), `environment` (`production`, `uat` or `development`), `project` and `server` (the server ID).

Pick the smallest role and scope that does the job:

| Role           | Typical user                                   |
| -------------- | ---------------------------------------------- |
| Platform Owner | one or two people who own the installation     |
| Ops Admin      | operators who enroll servers and change config |
| Deployer       | developers who deploy applications             |
| Viewer         | read-only access, auditors                     |

For example, give a developer Deployer on UAT only, as above. Share the initial password over a secure
channel and ask every user to enable 2FA on first sign-in.

> **Tip** Production changes that need approval must be approved by a different person than the one who
> requested them. Plan for at least two people with the approve permission.

## 5. Check the security settings

**Settings → Security** shows your 2FA status, session policies and, under **Disaster recovery**, when each
backup repository's recovery data was last exported for escrow.

**Settings → Audit log** lists every change with its actor, target, result and request ID.

## Common problems

| Problem                                                       | Fix                                                                                             |
| ------------------------------------------------------------- | ----------------------------------------------------------------------------------------------- |
| Setup token rejected                                          | Copy it again from `.env`; check for missing characters. It stops working once an owner exists. |
| The setup form does not appear                                | An owner already exists. Sign in instead.                                                       |
| 2FA code rejected                                             | Check the clock on your phone and on the Center host; TOTP codes depend on the time.            |
| Too many sign-in attempts                                     | Sign-in is rate limited per IP and email. Wait a minute and try again.                          |
| "You cannot approve or perform privileged production actions" | Enable 2FA first.                                                                               |

## Related pages

- [Enroll servers](/docs/enroll-servers)
- [Users, roles and audit](/docs/users-roles-audit)
- [Security](/docs/security)
