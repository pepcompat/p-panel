---
title: First login
description: Create the owner account with the setup token, set up the required 2FA and add further users with least privilege.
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

   > **Note** While no user exists, the sign-in page shows the setup form. Installers before 0.9.0-rc.4
   > printed `https://<domain>/setup`; that address now redirects to `/login`.

2. On **Create the first administrator**, fill in:
   - **Display name**
   - **Email**: used to sign in
   - **Password**: at least 12 characters
   - **Setup token**
3. Select **Create administrator**. You see "Administrator created. Sign in to continue."
4. Sign in with your email and password and select **Continue**. pPanel opens **Set up two-factor
   authentication** right away.

## 3. Set up two-factor authentication

Since 0.9.0-rc.4 the Center requires 2FA. Until you confirm a TOTP code, the setup page is the only page you
can use: every other page sends you back to it, there is no **Not now** button, and the API answers every
other request with `403 MFA_ENROLLMENT_REQUIRED`. You can still **Sign out** from the setup page.

1. On **Set up two-factor authentication**, select **Generate QR code** and scan the QR code with your
   authenticator app.
2. Enter the 6-digit code from the app and select **Confirm and enable**.
3. Copy the recovery codes (**Copy codes**) and store them safely. Each works once, and they are not shown
   again.
4. Tick **I have stored these codes somewhere safe** and select **Continue to pPanel**. The rest of pPanel
   is unlocked immediately; you do not need to sign in again.

> **Note** Enforcement is controlled by `PPANEL_REQUIRE_MFA` in `/opt/ppanel/.env`. Empty (the default)
> means enforced. `PPANEL_REQUIRE_MFA=false` turns it off; users without 2FA then get a full session, can
> skip the setup page, and still cannot approve changes or act on production servers. We do not recommend
> turning it off.

From now on, sign-in asks for a **2FA code** after the password. If you lose your authenticator, select
**Use a recovery code instead**.

## 4. Add users with least privilege

**Settings → Users & roles** lists users, their role bindings and 2FA status. Since 0.9.0-rc.4 you add
users there too. You need the Platform Owner role on a global binding and a fresh 2FA code.

1. Open **Settings → Users & roles** and select **+ Add user**.
2. Enter the **Display name**, the **Email** and an **Initial password** of at least 12 characters.
3. Optionally choose an **Initial role** with its scope. With **No role yet** the user has no permissions
   until you add a binding with **+ Role binding**.
4. Enter a 2FA code and select **Create user**.

See [Users, roles and audit](/docs/users-roles-audit) for details. Scripts can use `POST /api/v1/users`
with a step-up token instead ([API](/docs/api)).

Role keys are `platform_owner`, `ops_admin`, `deployer` and `viewer`. Scope types are `global` (no
`scopeId`), `environment` (`production`, `uat` or `development`), `project` and `server` (the server ID).

Pick the smallest role and scope that does the job:

| Role           | Typical user                                   |
| -------------- | ---------------------------------------------- |
| Platform Owner | one or two people who own the installation     |
| Ops Admin      | operators who enroll servers and change config |
| Deployer       | developers who deploy applications             |
| Viewer         | read-only access, auditors                     |

For example, give a developer Deployer on the UAT environment only. Share the initial password over a secure
channel. Every new user goes through the same 2FA setup at their first sign-in before they can use
anything else.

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
| Every page returns to the 2FA setup page                      | Expected until you confirm a TOTP code. Finish the setup, or sign out.                          |

## Related pages

- [Enroll servers](/docs/enroll-servers)
- [Users, roles and audit](/docs/users-roles-audit)
- [Security](/docs/security)
