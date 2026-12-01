# MCP server architecture (P13)

The pPanel MCP server (`apps/mcp`) lets AI clients (Claude Code, Codex, any MCP client) read the fleet and
request deployments. It is an **adapter over the Center API**, not a second management path: every call goes
through the same Center routes, permissions, approvals and audit as the web UI.

Contract: [P13_MCP_CONTRACT.md](P13_MCP_CONTRACT.md). Policy: [AI_APPROVAL_POLICY.md](AI_APPROVAL_POLICY.md).
Tools: [MCP_TOOL_CATALOG.md](MCP_TOOL_CATALOG.md). Client setup: [MCP_CLIENT_SETUP.md](MCP_CLIENT_SETUP.md).

## Shape

```
MCP client ──Streamable HTTP, Authorization: Bearer <MCP token, aud = MCP resource>──► apps/mcp (:4200/mcp)
                                                                                          │
     1. verify the JWT locally (Center JWKS: EdDSA/ES256, iss, aud, exp, nbf, ≤ 10 min)   │
     2. RFC 8693 token exchange per tool call (service credential) ─────────────────────► Center /api/v1/oauth/token
        → 60 s Center token: aud center-api, sub = client, act = ppanel-mcp-server,
          bound to ONE tool (claim `tool`) and one invocation record (claim `inv`)
     3. Center REST calls with that token only ─────────────────────────────────────────► Center /api/v1/...
                                                                                          │ typed jobs only
                                                                                          ▼
                                                                                        agents
```

`apps/mcp` has no database, no agent connection, no shell and no filesystem access for host operations (ESLint
forbids `child_process`). Its only outbound peer is the Center.

## Trust boundaries

| Boundary               | What crosses it                                                                           | Enforced by                                                                                                 |
| ---------------------- | ----------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| client → MCP server    | MCP access token (header only), JSON-RPC ≤ 256 KiB                                        | JWKS signature, `iss`, `aud` = `PPANEL_MCP_RESOURCE_URL`, `exp`/`nbf`, Origin allowlist, rate limits        |
| MCP server → Center    | the client token as `subject_token` (token endpoint only), exchanged tokens on REST calls | service credential (client_secret_basic), Center re-checks revocation, client status, owner, scopes, policy |
| Center → agents        | typed jobs                                                                                | unchanged (P2 job allowlist, mTLS)                                                                          |
| Center/agent data → AI | repo text, commit data, logs, manifests                                                   | returned inside `untrusted: { source, content }`, redacted; descriptions say it is data                     |

The Center decides everything. The MCP layer can only be stricter (it refuses tools outside the token's scopes
even if the Center would allow them) and never turns a Center refusal into success.

## Why no token passthrough

The client's token is never sent to Center REST routes:

- **Audience.** MCP tokens have `aud` = the MCP resource; the Center API accepts only `aud = center-api`. A token
  that leaks from a client cannot be replayed against the Center directly.
- **Confused deputy.** The exchanged token names the actor (`act.sub = ppanel-mcp-server`), the client (`sub`),
  the tool (`tool`) and the invocation (`inv`). The Center limits it to `MCP_COMMON_ROUTES` + the routes of that
  one tool (`MCP_TOOL_ROUTES`), intersected with the scopes (`MCP_ROUTE_SCOPES`). A token minted for
  `w3_servers_list` cannot call the deployment route.
- **Revocation is central.** Every exchange re-checks the subject `jti` denylist, client status and the owner's
  live permissions, so disabling a client or demoting its owner takes effect on the next call.
- **Audit.** The Center records each invocation at exchange time (including `FORBIDDEN_TOOL` denials) and every
  Center call made with its token; the MCP server reports the tool-level outcome to
  `POST /api/v1/mcp/invocations/current/result` (which can only make the outcome worse).

## Request pipeline (`/mcp`)

1. **Origin**: a request carrying `Origin` must match `PPANEL_MCP_ALLOWED_ORIGINS` (default none) → else 403
   `ORIGIN_FORBIDDEN`, before authentication.
2. **Body**: `application/json`, ≤ 256 KiB → 413.
3. **Bearer**: `Authorization` header only. Tokens in query strings are ignored (and not logged). Missing → 401
   `WWW-Authenticate: Bearer resource_metadata="…/.well-known/oauth-protected-resource/mcp"`; invalid/expired/wrong
   `aud`/`iss`/signature/revoked/disabled → 401 `error="invalid_token"`; no pPanel scope at all → 403
   `error="insufficient_scope"`.
4. **Rate limits** per client id (after the signature check, before any Center call): 60 requests/min, mutation
   tool calls 10/min → 429 `RATE_LIMITED` + `Retry-After`.
5. **Gate exchange**: a single `tools/call` is exchanged for its tool right away (never cached), so a revoked token
   or disabled client is answered 401 on the very next call; other requests use the `_discovery` exchange, cached
   ≤ 15 s per token `jti` + session.
6. **Protocol**: `MCP-Protocol-Version` must be `2025-11-25`, `2025-06-18` or `2025-03-26` → else 400; an
   `initialize` asking for anything else negotiates `2025-11-25`.
7. **Session**: stateful Streamable HTTP (`Mcp-Session-Id`), bound to the token's client id. Another client's token
   on the session → 404 (the client re-initializes). Idle sessions close after 30 min; ≤ 20 sessions per client.
8. **Dispatch** (low-level SDK `Server` per session):
   - `tools/list` = tools whose scopes intersect the token scopes **∩** `allowedTools` from `GET /api/v1/mcp/self`
     (scopes ∩ the owner's live permissions).
   - `tools/call`: exchange for that tool (Center refusal → JSON-RPC error `-32003` `FORBIDDEN_TOOL`); local scope
     check (also `FORBIDDEN_TOOL`); mutations without `idempotencyKey` → `IDEMPOTENCY_KEY_REQUIRED`; strict Zod
     validation → `VALIDATION_FAILED`; handler (Center REST calls); outcome report.

The low-level `Server` is used instead of `McpServer` because discovery is per request and a refused tool must
answer `FORBIDDEN_TOOL` rather than "not found"/"disabled".

## Results

Every tool returns `structuredContent` (and the same JSON as text):

```json
{
  "ok": true,
  "data": {},
  "jobId": "…",
  "status": "…",
  "resourceId": "…",
  "requiredApproval": { "approvalId": "…", "expiresAt": "…" },
  "correlationId": "…",
  "page": { "cursor": "opaque", "hasMore": true }
}
```

Errors: `{ ok: false, error: { code, category, message, details? }, correlationId }` with `category` one of
`auth | forbidden | validation | conflict | not_found | rate_limit | unavailable | internal`. Center error codes
(`POLICY_DENIED`, `SCOPE_DENIED`, `ALREADY_DEPLOYED`, `IDEMPOTENCY_CONFLICT`, `APPROVAL_INVALIDATED`, …) are passed
through unchanged. `correlationId` is the `X-Request-ID` of every Center call made for that tool call.

Outputs go through the shared redaction rules (`redactLine`) and secret-bearing keys are replaced; untrusted text
is bounded (16 000 chars) and redacted before it is wrapped. Lists use limit ≤ 50 and opaque cursors bound to their
tool.

## Configuration

| Variable                                   | Default                     | Notes                                                    |
| ------------------------------------------ | --------------------------- | -------------------------------------------------------- |
| `PPANEL_MCP_PORT` / `PPANEL_MCP_HOST`      | `4200` / `127.0.0.1`        | put a TLS proxy in front in production                   |
| `PPANEL_MCP_RESOURCE_URL`                  | `http://localhost:4200/mcp` | must equal the Center's `PPANEL_MCP_RESOURCE_URL`        |
| `PPANEL_CENTER_URL`                        | `http://localhost:4000`     | internal URL of the Center (metadata, JWKS, token, REST) |
| `PPANEL_MCP_SERVICE_SECRET`                | — (required)                | same value as the Center's; ≥ 32 chars; never logged     |
| `PPANEL_MCP_ALLOWED_ORIGINS`               | empty (no browser origins)  | comma list                                               |
| `PPANEL_MCP_ISSUER`, `PPANEL_MCP_JWKS_URL` | discovered (RFC 8414)       | overrides only                                           |
| `PPANEL_MCP_RATE_LIMIT_PER_MIN`            | `60`                        | per client                                               |
| `PPANEL_MCP_MUTATION_RATE_LIMIT_PER_MIN`   | `10`                        | per client                                               |
| `PPANEL_MCP_EXCHANGE_CACHE_SEC`            | `15`                        | reuse of the `_discovery` exchange only                  |
| `PPANEL_MCP_SESSION_IDLE_SEC`              | `1800`                      |                                                          |
| `LOG_LEVEL`                                | `info`                      | JSON lines `{ level, message, timestamp, requestId, … }` |

Endpoints: `/mcp` (POST/GET/DELETE), `/.well-known/oauth-protected-resource[/mcp]`, `/healthz`, `/readyz`.
SIGTERM/SIGINT close sessions and stop accepting connections (forced exit after 10 s).

## Limits of this release

- Rate limits and sessions are in memory: run one replica (or sticky sessions) until a shared store is added.
- No resumability (`Last-Event-ID`) on the GET stream; responses are JSON (`enableJsonResponse`).
- Later tools (`w3_firewall_apply`, `w3_restore_execute`, plugin installs, …) are not listed or callable.
