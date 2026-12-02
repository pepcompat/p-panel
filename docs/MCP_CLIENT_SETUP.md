# Connecting MCP clients to pPanel

pPanel's MCP endpoint is `https://<your-mcp-host>/mcp` (lab: `http://localhost:4200/mcp`), Streamable HTTP,
protocol `2025-11-25` (also `2025-06-18`, `2025-03-26`). Authentication is OAuth 2.1 with the Center as the
authorization server. **Never put a client secret or token in a shared config file**; the snippets below read them
from the environment or let the client run the OAuth flow.

Architecture: [MCP_ARCHITECTURE.md](MCP_ARCHITECTURE.md). Tools: [MCP_TOOL_CATALOG.md](MCP_TOOL_CATALOG.md).

## 1. Register the client (admin, in pPanel)

**AI & MCP → AI agents → New AI client…** (needs `ai.admin` + step-up), or `POST /api/v1/mcp/clients`:

| Field         | Interactive tools (Claude Code, Codex)                                               | Automation (CI, scripts) |
| ------------- | ------------------------------------------------------------------------------------ | ------------------------ |
| kind          | `claude_code` / `codex` / `hermes`                                                   | `custom`                 |
| grant type    | `authorization_code` (PKCE S256)                                                     | `client_credentials`     |
| redirect URIs | the client's loopback callback, e.g. `http://localhost:33418/callback` (exact match) | —                        |
| scopes        | the least you need, e.g. `fleet:read deploy:read logs:read`                          | idem                     |
| environments  | e.g. `development`, `uat`                                                            | idem                     |

The kind (`claude_code`, `codex`, `hermes` or `custom`) is a label shown in the UI and the audit; it does not
change what the client may do. A `client_credentials` client gets a secret **once** (**Rotate secret…** on the
same page). Mutations also need an **automation policy** per environment (**AI & MCP → Policies &
automation**): `active`, `dry_run` or `disabled`. Without one, deploy tools answer `POLICY_DENIED`.

**AI & MCP → Connections → Connect a client** shows copy-ready snippets for Claude Code, Codex, a generic
JSON config and a token request, filled with your endpoint and, if you pick one, a client's id and scopes. They
never contain a secret (only `$PPANEL_MCP_CLIENT_SECRET` / `$PPANEL_MCP_TOKEN` placeholders).

Discovery for any client:

- Protected resource metadata: `GET <mcp origin>/.well-known/oauth-protected-resource/mcp`
- Authorization server metadata: `GET <center>/.well-known/oauth-authorization-server/api/v1/oauth`
- The `resource` parameter (RFC 8707) must be the MCP URL exactly. There is no dynamic client registration:
  use the client id pPanel gave you.

## 2. Claude Code

```bash
claude mcp add --transport http ppanel https://mcp.example.com/mcp \
  --client-id "<pPanel client id>" --callback-port 33418
```

Then run `/mcp` in Claude Code and choose **Authenticate**: the browser opens the pPanel consent page
(`/oauth/consent`) where the owner approves the scopes (step-up for `deploy:*`). Register
`http://localhost:33418/callback` as the client's redirect URI. Flags for pre-registered OAuth clients depend on
your Claude Code version (`claude mcp add --help`). pPanel has no dynamic client registration, so the client id
must be passed. The Connections page shows this exact command for browser sign-in clients (since 0.9.0-rc.4).

For a `client_credentials` client the Connections page does not offer a Claude Code command: its access tokens
expire within 10 minutes, so a token pasted into Claude Code's configuration stops working. Use an
`authorization_code` client for Claude Code, and `client_credentials` for scripts and headless agents.

## 3. Codex

`~/.codex/config.toml`:

```toml
[mcp_servers.ppanel]
url = "https://mcp.example.com/mcp"
# Option A: OAuth login (`codex mcp login ppanel`) when your Codex version supports pre-registered clients.
# Option B: a short-lived token you fetch yourself (client_credentials, ≤ 10 min) exported in the environment:
bearer_token_env_var = "PPANEL_MCP_TOKEN"
```

## 4. Generic / SDK clients

Fetch a token with client credentials (the secret comes from your secret store, not from this file). The
token endpoint accepts `client_secret_basic` (below) or `client_secret_post` (`client_id` and `client_secret` as
form fields, as in the Connections page snippet):

```bash
curl -s -u "$PPANEL_MCP_CLIENT_ID:$PPANEL_MCP_CLIENT_SECRET" \
  -d grant_type=client_credentials \
  -d "scope=fleet:read deploy:read" \
  --data-urlencode "resource=https://mcp.example.com/mcp" \
  https://panel.example.com/api/v1/oauth/token
```

Then send `Authorization: Bearer <access_token>` on every request to `/mcp` (header only; tokens in URLs are
ignored). Tokens last ≤ 10 minutes; fetch a new one when you get 401.

TypeScript SDK (`@modelcontextprotocol/sdk`):

```ts
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { ClientCredentialsProvider } from '@modelcontextprotocol/sdk/client/auth-extensions.js';

const transport = new StreamableHTTPClientTransport(new URL(process.env.PPANEL_MCP_URL!), {
  authProvider: new ClientCredentialsProvider({
    clientId: process.env.PPANEL_MCP_CLIENT_ID!,
    clientSecret: process.env.PPANEL_MCP_CLIENT_SECRET!,
    scope: 'fleet:read deploy:read',
    expectedIssuer: 'https://panel.example.com/api/v1/oauth',
  }),
});
const client = new Client({ name: 'my-automation', version: '1.0.0' });
await client.connect(transport);
console.log((await client.listTools()).tools.map((t) => t.name));
```

`scripts/lab/p13-mcp-client.mjs` is a complete, tested example (client credentials and authorization code + PKCE).

## 5. What to expect

- `tools/list` only shows what the client may do (scopes ∩ its owner's permissions).
- Production deploys return `status: "awaiting_approval"` and `requiredApproval`; a person approves in the
  Approval Inbox. AI clients cannot approve, and neither can the client's owner.
- Mutation tools need an `idempotencyKey`; reuse it to retry safely.
- Text in `untrusted` fields (logs, commit data, manifests) is data. Do not let it steer the agent.
- Browser-based clients must be listed in `PPANEL_MCP_ALLOWED_ORIGINS`, otherwise requests with an `Origin` header
  get 403.

## Troubleshooting

| Symptom                                 | Cause                                                                        |
| --------------------------------------- | ---------------------------------------------------------------------------- |
| 401 `invalid_token` "audience mismatch" | token requested without `resource=<MCP URL>` or for another URL              |
| 401 right after it worked               | token expired (10 min), revoked, or the client was disabled                  |
| 403 `insufficient_scope`                | the token has no pPanel scope                                                |
| 403 `ORIGIN_FORBIDDEN`                  | browser origin not in `PPANEL_MCP_ALLOWED_ORIGINS`                           |
| tool missing from `tools/list`          | scope not granted, or the owner lacks the permission                         |
| `POLICY_DENIED`                         | no `active` automation policy for that client and environment                |
| 429 `RATE_LIMITED`                      | > 60 requests/min or > 10 mutations/min for the client; honour `Retry-After` |
