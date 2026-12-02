---
title: SSH keys and web terminal
description: Manage SSH keys, pin host keys, grant time-boxed access and open a browser terminal through the Center SSH gateway, with approval for production.
section: Using pPanel
order: 110
---

pPanel gives you a browser terminal to your servers without handing out SSH keys. The terminal always goes through
the Center's SSH gateway: browser → Center → the server's `sshd`, using a key pPanel manages. Access is granted per
person, per server and for a limited time, and production access needs a second person's approval.

> **Note** pPanel never edits `sshd_config`. It only manages its own block in an SSH user's `authorized_keys` and
> leaves the user's other keys untouched. `root` is never allowed.

## Who can do what

| Task                                                  | Permission                                           | Built-in roles            |
| ----------------------------------------------------- | ---------------------------------------------------- | ------------------------- |
| Generate, import, rotate, revoke keys                 | `credentials.manage` on a global binding + 2FA       | Platform Owner, Ops Admin |
| Deploy a key, set endpoints, scan and trust host keys | `credentials.manage` on the server (trust needs 2FA) | Platform Owner, Ops Admin |
| Request access, open a terminal                       | `ssh.connect` on the server                          | Platform Owner, Ops Admin |
| Approve or reject a production grant                  | `approvals.decide` on the server + 2FA               | Platform Owner, Ops Admin |
| See key metadata, endpoints, host keys                | `fleet.read`                                         | all four                  |

Deployer and Viewer have no SSH access by default. Give `ssh.connect` through a role binding scoped to the
servers a person needs.

## Prepare the agent host (once per SSH user)

The agent's systemd unit keeps home directories read-only. To let the agent manage keys for a user under `/home`,
add a drop-in for that user only:

```text
# /etc/systemd/system/ppanel-agent.service.d/ssh-keys.conf
[Service]
ReadWritePaths=/home/ops/.ssh
```

```bash
sudo systemctl daemon-reload && sudo systemctl restart ppanel-agent
```

Without it, deploying a key fails with a read-only filesystem error and nothing changes on the host.

## 1. Set up a server for SSH

Open **SSH & Credentials** in the sidebar.

1. **Endpoint**: on **Host keys**, pick the server and click **Edit endpoints**. For the private and/or public
   path, choose the **Address** (one of the server's known addresses), the **Port** (default 22) and the
   **Allowed SSH users** (comma-separated; `root` is refused). Click **Save endpoints**.
2. **Key**: on **Credentials**, click **Generate key** (ed25519) and confirm with 2FA. Or **Import private key**
   (OpenSSH or PEM; ed25519, ECDSA P-256 or RSA 3072+), with its passphrase if it is encrypted. The private key is
   stored encrypted and never shown again; you see only the public key and fingerprint.
3. **Deploy**: on the key, click **Deploy…**, choose the server and SSH user, and confirm. The agent adds the
   public key to a managed block of `~user/.ssh/authorized_keys` with `restrict,pty`.
4. **Host key**: on **Host keys**, click **Scan** for the path. Compare the fingerprint (it shows a match when it
   equals what the agent reported), then **Trust…** and confirm with 2FA. Without a trusted host key no session
   opens.

## 2. Get access

1. On **Access grants** (or the server's **Terminal** tab), click **Request access**.
2. Choose the server, the SSH user, the **Network path** (private or public), the **Duration** (15 minutes to
   8 hours) and a **Reason**.
3. Click **Request grant**.

| Environment         | What happens                                                                   |
| ------------------- | ------------------------------------------------------------------------------ |
| Development and UAT | The grant is active at once                                                    |
| Production          | It waits for another person with `approvals.decide` to **Approve** it with 2FA |

You cannot approve your own request. An approved production grant that is not used within 30 minutes expires. You,
or someone with `credentials.manage` on the server, can **Revoke** a grant at any time; its open sessions close.

## 3. Use the terminal

Click **>\_ Open terminal** on the server card, or go to **SSH & Credentials → Terminal**, pick an active grant and
click **>\_ Connect**. On production, enter a fresh 2FA code (**Verify and connect**) if you have not confirmed one
in the last 5 minutes.

The header shows the server, the path, `host:port`, the SSH user and the host-key fingerprint. A session closes on
`exit`, after 15 minutes without input or output, when the grant expires, or after 8 hours. You can have up to 3
sessions at once, and a server up to 5. **Sessions** lists sessions; **Terminate** closes one.

## 4. Rotate and revoke keys

- **Rotate…** generates a new key, installs it wherever the old one was installed, and removes the old one in the
  same write. The old key stops working at the Center at once.
- **Revoke…** stops the key at the Center at once, closes its sessions, and removes it from every host the next time
  that host's agent is online.

## Common errors

| Closed with or error              | Meaning and fix                                                                                                                    |
| --------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| Session ticket refused (4401)     | The ticket expired or was already used. Connect again for a new one                                                                |
| Access no longer allowed (4403)   | The grant is no longer active, or the key was revoked or rotated. Request a new grant                                              |
| Session timed out (4408)          | Idle timeout, grant expiry or maximum duration                                                                                     |
| Host key mismatch (4409)          | The server presented a different key. **Do not trust it blindly**: check with the server owner, then review it under **Host keys** |
| Too many sessions (4429)          | Close another session first                                                                                                        |
| `SSH_CONNECT_FAILED`              | The endpoint is unreachable from the Center                                                                                        |
| `SSH_AUTH_FAILED`                 | The key is not installed for that user. Deploy it again                                                                            |
| 422 `SSH_HOST_KEY_UNTRUSTED`      | No trusted host key for the endpoint. Scan and trust it                                                                            |
| 422 `SSH_ENDPOINT_UNVERIFIED`     | The address is not a known address of the server                                                                                   |
| 422 `SSH_ROOT_FORBIDDEN`          | `root` cannot be used                                                                                                              |
| 422 `SSH_NO_CREDENTIAL`           | No key is deployed for that server and user                                                                                        |
| 422 `CONNECTION_PATH_NOT_ALLOWED` | The server's connection policy forbids that path; there is no fallback                                                             |
| 403 `SSH_GRANT_INVALID`           | The grant is not yours, not active (for example still awaiting approval) or expired                                                |

## Audit

Every key, endpoint, host-key, grant and session action is in the audit log (`ssh.*`) and on the server's
**Events & Audit** tab. The audit holds metadata only: who, server, user, path, fingerprints, duration, bytes and
why the session ended. **Terminal input and output are not recorded.**

## Limitations

- Verified against a containerised `sshd` in a lab, not on real VMs.
- Not supported: FIDO (`sk-*`) keys, SSH certificates, jump hosts and session recording.
- Live sessions are tracked by the single Center process.

## API

Paths are relative to `/api/v1`.

```http
POST /ssh/credentials                        X-Step-Up: <token>   { "name": "ops", "mode": "generate" }
POST /ssh/credentials/:id/deploy             { "serverId": "…", "sshUser": "ops" }
PUT  /servers/:id/ssh/endpoints              [{ "path": "private", "host": "10.104.0.3", "port": 22, "allowedUsers": ["ops"] }]
POST /servers/:id/ssh/host-keys/scan         { "path": "private" }
POST /ssh/host-keys/:id/trust                X-Step-Up: <token>
POST /ssh/grants                             { "serverId": "…", "sshUser": "ops", "endpointPath": "private",
                                               "durationMinutes": 60, "reason": "investigate 502s" }
POST /ssh/grants/:id/approve                 X-Step-Up: <token>
POST /ssh/sessions                           X-Step-Up (production)   { "grantId": "…", "cols": 120, "rows": 32 }
POST /ssh/credentials/:id/rotate | revoke    X-Step-Up: <token>
```

The terminal itself is a WebSocket at `/api/v1/ssh/stream`, authenticated by the single-use ticket that
`POST /ssh/sessions` returns.
