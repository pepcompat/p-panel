---
title: AI clients and MCP
description: Enable the MCP server, register AI clients with least-privilege scopes, connect Claude Code, Codex or any MCP client, and keep production behind a human approval.
section: Using pPanel
order: 140
---

pPanel includes an optional **MCP server** so AI clients (Claude Code, Codex or any MCP client) can read your
fleet, plan changes and deploy to UAT. MCP is an adapter, not a side door: every AI action goes through the same
Center permissions, approvals and audit as the web UI. There is no shell, no root, no SSH session and no tool that
approves anything or changes policy.

The rules in short:

- An AI client is **never more powerful than its owner**: its rights are its scopes, limited to its environments
  and server groups, intersected with its owner's current permissions.
- An AI client **can deploy to development and UAT** when a policy allows it.
- **Production is request-only**: an AI can create a production deployment, which then waits for a person to approve
  it with 2FA.
- **An AI can never approve**, and neither can the person who owns the AI client.

## Who can do what

| Task                                             | Permission                                                         | Built-in roles            |
| ------------------------------------------------ | ------------------------------------------------------------------ | ------------------------- |
| Create, edit, rotate, disable, revoke AI clients | `ai.admin` on a global binding + 2FA                               | Platform Owner, Ops Admin |
| Create, edit, delete automation policies         | `ai.admin` on a global binding + 2FA                               | Platform Owner, Ops Admin |
| See tool calls (Activity)                        | `ai.admin` to open the page, plus `audit.read` on a global binding | Platform Owner, Ops Admin |
| Consent to a browser sign-in                     | the client's owner (2FA for deploy scopes)                         | —                         |
| Approve an AI's production request               | `approvals.decide` + 2FA, not the client's owner                   | Platform Owner, Ops Admin |

## 1. Enable the MCP server

The MCP server is off by default. Enable it when you install the Center by adding `--with-mcp`, or later by
running `install.sh` again from the same bundle with the flag:

```bash
sudo bash get-ppanel.sh --domain panel.example.com --with-mcp
# or, from an unpacked release bundle:
sudo ./install.sh --domain panel.example.com --with-mcp
```

`--with-mcp` (or `PPANEL_ENABLE_MCP=1`) adds the `mcp` container, generates its service credential
`PPANEL_MCP_SERVICE_SECRET` (never printed; escrow it with the master key) and routes `/mcp` through the Center's
proxy. The MCP endpoint is then:

```text
https://panel.example.com/mcp
```

The MCP container is never published on its own port; clients reach it through `https://<domain>/mcp`. Browser-based MCP clients must also be listed in `PPANEL_MCP_ALLOWED_ORIGINS` in `/opt/ppanel/.env`. See
[Install options](/docs/install-options) for the other settings.

To turn it off, set `PPANEL_ENABLE_MCP=0`, remove `mcp` from `COMPOSE_PROFILES` and run
`docker compose up -d --remove-orphans`. Existing clients stay in the database, unusable until MCP is back.

## 2. Create an AI client

1. Open **AI & MCP** → **AI agents** → **New AI client…**.
2. **Identity**: a **Name**, the **Kind** (Claude Code, Codex, Hermes or Custom MCP client) and **How it signs in**:

   | Sign-in                                     | For                                       | Secret                                  |
   | ------------------------------------------- | ----------------------------------------- | --------------------------------------- |
   | Browser sign-in (authorization code + PKCE) | people at a terminal (Claude Code, Codex) | none; the owner consents in the browser |
   | Client credentials                          | unattended agents, CI, scripts            | shown once; only its hash is stored     |

   Browser sign-in needs **Redirect URIs** (one per line, exact match): the client's loopback callback, for
   example `http://localhost:33418/callback`. Only loopback `http` or `https` URIs are accepted.

3. **Scopes**: pick the least the client needs (table below).
4. **Environments**: pick Development, UAT and/or Production. Optionally limit it to **Server groups**; leave empty
   for every group in those environments.
5. **Review**, then **Create client…**, enter a fresh 2FA code and click **Create client**.

For a client-credentials client, the **Client ID** and the secret are shown **once**. Copy the secret into your
own secret store and click **I've stored it — hide**. If you lose it, use **Rotate secret…**.

### Scopes

| Scope                       | Allows                                                                   |
| --------------------------- | ------------------------------------------------------------------------ |
| `fleet:read`                | See servers, their health and status                                     |
| `network:read`              | See network paths and diagnostics results                                |
| `deploy:read`               | See deployments, plans, logs and history; plan and validate              |
| `deploy:uat`                | Deploy and roll back in UAT and development                              |
| `deploy:production:request` | Request production deployments; they wait for a human approval with 2FA  |
| `monitoring:read`           | See metrics, alerts and incident diagnostics                             |
| `logs:read`                 | Search central logs (redacted)                                           |
| `firewall:read`             | See firewall rules and policies                                          |
| `firewall:plan`             | Plan and validate firewall changes (nothing is applied)                  |
| `backups:read`              | See backups and plan restores (nothing is restored)                      |
| `plugins:read`              | See plugins and plan installs (nothing is installed)                     |
| `runtimes:read`             | See runtimes and database status                                         |
| `ssh:read`                  | See SSH connection status and key metadata (never keys, never a session) |
| `approvals:request`         | Ask for an approval and check its status (never approve)                 |
| `jobs:read`                 | See the status of operations jobs                                        |

`deploy:uat` needs the UAT or Development environment, and `deploy:production:request` needs Production.

## 3. Add an automation policy

Scopes alone do not let a client change anything. Each environment also needs an **automation policy**; without
one, every change is refused with `POLICY_DENIED`.

1. Open **AI & MCP** → **Policies & automation**.
2. For the client and environment, click **Add policy** (or **Edit…**).
3. Choose the **Application** (one app or **All applications**), the **Mode** and the mutation tools allowed.

   | Mode     | Effect                                                                         |
   | -------- | ------------------------------------------------------------------------------ |
   | Active   | Changes run through the normal Center checks (production still needs approval) |
   | Dry run  | Mutation tools return the plan only; nothing is created                        |
   | Disabled | Changes are refused                                                            |

4. Click **Save policy** and confirm with 2FA.

Only people with `ai.admin` change policies. No MCP tool can read or change them.

## 4. Connect a client

**AI & MCP** → **Connections** shows the endpoint URL, the issuer, the resource, the limits, and copy-ready snippets
for Claude Code, Codex and generic clients. The snippets never contain a secret.

Any client needs:

- the MCP URL, `https://<your-domain>/mcp` (Streamable HTTP);
- OAuth 2.1 with the Center as the authorization server. Discovery is at
  `https://<your-domain>/.well-known/oauth-protected-resource/mcp`;
- the client ID pPanel gave you (there is no dynamic client registration);
- the `resource` parameter set to the MCP URL exactly.

> **Warning** Never put a client secret or token in a shared config file. Read it from the environment or let the
> client run the browser sign-in.

### Claude Code

```bash
claude mcp add --transport http ppanel https://panel.example.com/mcp \
  --client-id "<pPanel client id>" --callback-port 33418
```

Register `http://localhost:33418/callback` as the client's redirect URI. Then run `/mcp` in Claude Code and choose
**Authenticate**. Your browser opens the pPanel page **Authorize an AI client**: check the client, the return
address and the requested access, then click **Allow access** (deploy scopes ask for 2FA). The flags for
pre-registered OAuth clients depend on your Claude Code version; check `claude mcp add --help`.

### Codex

```text
# ~/.codex/config.toml
[mcp_servers.ppanel]
url = "https://panel.example.com/mcp"
# Option A: OAuth login (`codex mcp login ppanel`) when your Codex version supports pre-registered clients.
# Option B: a short-lived token you fetch yourself (client credentials), exported in the environment:
bearer_token_env_var = "PPANEL_MCP_TOKEN"
```

### Any MCP client (client credentials)

Fetch a token, with the secret coming from your secret store:

```bash
curl -s -u "$PPANEL_MCP_CLIENT_ID:$PPANEL_MCP_CLIENT_SECRET" \
  -d grant_type=client_credentials \
  -d "scope=fleet:read deploy:read" \
  --data-urlencode "resource=https://panel.example.com/mcp" \
  https://panel.example.com/api/v1/oauth/token
```

Send `Authorization: Bearer <access_token>` on every request to `/mcp` (header only; tokens in URLs are ignored).
Tokens last at most 10 minutes; fetch a new one when you get 401.

```json
{
  "mcpServers": {
    "ppanel": {
      "type": "http",
      "url": "https://panel.example.com/mcp",
      "headers": { "Authorization": "Bearer $PPANEL_MCP_TOKEN" }
    }
  }
}
```

> **Note** The MCP flow was verified with the official MCP SDK client, which follows the specification. Claude
> Code and Codex themselves were not run against pPanel for this release. The exact commands may differ by version.

## 5. What an AI may and may not do

| An AI client can                                                                     | An AI client cannot                                           |
| ------------------------------------------------------------------------------------ | ------------------------------------------------------------- |
| Read servers, health, network, deployments, logs (redacted), alerts                  | Open a shell, an SSH session or run a command                 |
| Plan and validate deployments, firewall changes, restores, installs                  | Apply firewall changes, restore, install or uninstall plugins |
| Deploy and roll back in development and UAT (with `deploy:uat` and an active policy) | Approve or reject anything                                    |
| Request a production deployment (with `deploy:production:request`)                   | Deploy to production without a person's approval              |
| Ask for an approval and check its status                                             | Read secrets, manage users or change automation policies      |

`tools/list` shows a client only the tools its scopes and its owner's permissions allow. Calling any other tool is
refused (`FORBIDDEN_TOOL`) and recorded.

### Production deployments

1. The AI calls the deploy tool for a production app. The Center runs preflight and creates the deployment as
   **awaiting approval**. The AI receives `status: "awaiting_approval"` and the approval ID.
2. The request appears in the [Approval Inbox](/docs/approvals) with an **AI** tag and `AI: <client name>` as
   requester.
3. A person with `approvals.decide`, who is not the client's owner, reviews the exact digest and plan and approves
   with 2FA. The Center then runs exactly that plan.

If the plan changes, a newer request arrives for the same app, or the client is disabled or revoked, the request is
invalidated and cannot be approved.

### Safety built into every call

- **Idempotency.** Every change tool needs an `idempotencyKey`. A repeat with the same key returns the first result
  instead of deploying twice.
- **Already deployed.** Asking to deploy a commit or digest that is already deploying or live returns
  `ALREADY_DEPLOYED`.
- **Untrusted data.** Text from repositories, commits, logs and manifests reaches the AI only in fields marked
  `untrusted`. The Center enforces policy whatever the AI says.
- **Rate limits.** 60 requests and 10 changes per minute per client (429 `RATE_LIMITED`).

## 6. Watch what AI clients do

- **Activity** lists every tool call: client, tool, outcome (ok, denied, error, in progress), duration, correlation
  ID, idempotency key and the input with secrets hidden. A denied call shows the required and granted scopes and
  the policy.
- **AI jobs** shows each AI deployment's timeline: AI proposed → Center authorized → human approval → Center
  executed → Center verified.
- Every call is also in the audit log, with the client as the actor.

## 7. Rotate, disable or revoke a client

On **AI & MCP** → **AI agents**, open the client's actions (each needs 2FA):

| Action             | Effect                                                                                                                                                                  |
| ------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Rotate secret…** | The old secret stops working at once and its tokens are revoked. The new secret is shown once                                                                           |
| **Disable…**       | Tokens revoked now, queued jobs cancelled, pending approval requests invalidated. Jobs already running finish. You can **Enable…** it later; old tokens never come back |
| **Revoke…**        | Permanent: tokens and secret destroyed, queued jobs cancelled, pending requests invalidated. Type the client's name to confirm                                          |

The result tells you how many queued deployments were cancelled and how many pending approvals were invalidated.
Disabling or demoting the owner also shrinks the client immediately.

## Common errors

| Symptom                                             | Cause and fix                                                                      |
| --------------------------------------------------- | ---------------------------------------------------------------------------------- |
| 401 `invalid_token` "audience mismatch"             | The token was requested without `resource=<MCP URL>`, or for another URL           |
| 401 right after it worked                           | The token expired (10 min), was revoked, or the client was disabled                |
| 403 `insufficient_scope`                            | The token has no pPanel scope                                                      |
| 403 `ORIGIN_FORBIDDEN`                              | A browser origin not listed in `PPANEL_MCP_ALLOWED_ORIGINS`                        |
| A tool is missing from `tools/list`                 | The scope was not granted, or the owner lacks the permission                       |
| `POLICY_DENIED`                                     | No active (or dry-run) policy for that client, environment and tool                |
| `FORBIDDEN`                                         | Production without `deploy:production:request`, or an environment the client lacks |
| `IDEMPOTENCY_KEY_REQUIRED` / `IDEMPOTENCY_CONFLICT` | Send a key; reuse it only with the same input                                      |
| `AI_CANNOT_APPROVE`                                 | Approvals are for people only                                                      |
| 429 `RATE_LIMITED`                                  | Over 60 requests or 10 changes per minute; honour `Retry-After`                    |

## Limitations

- Real Claude Code and Codex were not tested end to end; only a specification-compatible MCP client was.
- One MCP process: rate limits and sessions are held in memory, so restarting it drops open MCP sessions (clients
  reconnect).
- Destructive operations (restore, firewall apply, plugin install or uninstall, service restarts) are not exposed
  to AI in this release.

## API

Paths are relative to `/api/v1`. Administration needs `ai.admin` on a global binding and `X-Step-Up` on every change.

```http
POST /mcp/clients                  X-Step-Up: <token>
     { "name": "Claude Code — release", "kind": "claude_code", "grantTypes": ["authorization_code"],
       "redirectUris": ["http://localhost:33418/callback"], "scopes": ["fleet:read", "deploy:read", "deploy:uat"],
       "environments": ["development", "uat"], "serverGroupIds": [] }
POST /mcp/policies                 X-Step-Up: <token>   { "clientId": "…", "environment": "uat", "tools": [], "mode": "active" }
POST /mcp/clients/:id/rotate-secret | disable | enable | revoke      X-Step-Up: <token>
GET  /mcp/invocations?client_id=<uuid>&outcome=denied
GET  /deployments/:id/ai-timeline
```

OAuth endpoints: `GET /oauth/authorize`, `POST /oauth/token`, `POST /oauth/revoke`, and the metadata at
`/.well-known/oauth-authorization-server/api/v1/oauth`.
