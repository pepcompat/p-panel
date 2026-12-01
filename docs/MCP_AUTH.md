# MCP authorization (P13)

How AI clients (Claude Code, Codex, SDK clients) get access to pPanel through the MCP server, and how
the Center keeps them inside the same permissions, approvals and audit as people. The binding contract
is `docs/P13_MCP_CONTRACT.md`. The endpoint reference is `docs/API_CONTRACTS.md` §15. Names and types
are in `packages/shared-contracts/src/mcp.ts`.

## 1. Actors and tokens

```
MCP client ──(MCP access token, aud = PPANEL_MCP_RESOURCE_URL)──► apps/mcp
apps/mcp ──(token exchange, service credential)──► Center /api/v1/oauth/token
apps/mcp ──(exchanged token, aud = center-api, 60 s)──► Center API (same routes as the UI)
```

| Token                  | Format                                                                                                                                             | Lifetime                                         | Stored at the Center                               | Bound to                                         |
| ---------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------ | -------------------------------------------------- | ------------------------------------------------ |
| MCP access token       | JWT, EdDSA (Ed25519), `typ: at+jwt`. Claims: `iss`, `aud` = MCP resource URL, `sub` = `client_id`, `owner`, `scope`, `jti`, `iat`, `iat_ms`, `exp` | 10 min                                           | no; only revoked `jti`s go to `mcp_token_denylist` | client + owner                                   |
| Refresh token          | opaque `ppmrt_` + 256 bits                                                                                                                         | 7 days, rotated on every use                     | sha256 in `mcp_refresh_tokens`, grouped by family  | client + consenting user                         |
| Authorization code     | opaque `ppmac_` + 256 bits                                                                                                                         | 60 s, single use                                 | sha256 in `mcp_oauth_codes`                        | client, redirect URI, PKCE challenge, resource   |
| Client secret          | opaque `ppmcs_` + 256 bits                                                                                                                         | until rotated                                    | argon2id in `mcp_clients.secret_hash`              | client (`client_credentials` only)               |
| MCP service secret     | `PPANEL_MCP_SERVICE_SECRET` (≥ 32 chars) or admin-set `ppmss_…`                                                                                    | until rotated                                    | argon2id in `mcp_services`                         | the MCP server (`client_id = ppanel-mcp-server`) |
| Exchanged Center token | JWT, EdDSA, `typ: at+jwt`, `aud = center-api`. Adds `act { sub: ppanel-mcp-server }`, `sjti` (subject jti), `tool`, `inv` (invocation id), `sid`   | 60 s, capped at the subject's remaining lifetime | no; recorded as an `mcp_tool_invocations` row      | one tool call                                    |

User sessions stay HS256 (`JWT_ACCESS_SECRET`). The guard picks a verifier by the JWT header `alg`:
`HS256` means a user session and `EdDSA` means an exchanged token. Any other `alg` is rejected before
verification, including `none`, `RS*`, `ES*` and `HS384`. Each path pins its own algorithm and key, so
the known confusions fail:

- an `HS256` token signed with the published Ed25519 JWK
- an EdDSA token presented on the user path
- an MCP access token sent straight to the Center (wrong `aud`)

The security suite covers each of these cases.

## 2. Authorization server

The issuer is `${PPANEL_PUBLIC_API_URL}/api/v1/oauth`. RFC 8414 metadata is served at
`/.well-known/oauth-authorization-server/api/v1/oauth` and at the alias
`/api/v1/oauth/.well-known/oauth-authorization-server`. There is no dynamic client registration: an
admin registers clients through `/mcp/clients`.

- **Resource indicators (RFC 8707).** `resource` is required on `authorize`, `client_credentials` and
  `authorization_code`. It must equal `PPANEL_MCP_RESOURCE_URL`, otherwise the request fails with
  `invalid_target`. Token exchange uses `audience=center-api` instead.
- **authorization_code + PKCE.** S256 is the only method; `plain` and a missing challenge are refused.
  Redirect URIs must match exactly and must be `https://` or an `http` loopback address, with no
  fragment. Unknown clients and unregistered redirects get a 400 and are never redirected. `state` is
  required.
- **Consent.** `/authorize` stores a pending request (10 min) and redirects to the web page
  `/oauth/consent?request=<id>`.
  - The page needs a logged-in session of the client's **owner**. Any other user gets a 404.
  - It reads `GET /api/v1/oauth/authorize/requests/:id` to show client, scopes, environments, groups
    and token lifetimes.
  - It posts `POST /api/v1/oauth/authorize/decision` with `{ requestId, state, approve, scopes? }`.
  - CSRF is blocked by three checks: the bearer access token (never a cookie), the `state` echo, and an
    `Origin` header that must be one of `WEB_ORIGIN`.
  - Granting `deploy:uat` or `deploy:production:request` needs `X-Step-Up`.
- **client_credentials.** The client authenticates with `client_secret_basic` or `client_secret_post`.
  The response has no refresh token.
- **Refresh rotation and reuse detection.** Every refresh issues a new refresh token and marks the old
  one `rotated`. Presenting a rotated token, or losing a concurrent rotation race, revokes the whole
  family and denylists the family's access-token `jti`s. Replaying an authorization code revokes the
  family minted from it.
- **Scopes.** A token gets requested ∩ consented ∩ the client's registered scopes. There is no scope
  for approving, policy changes, shells or SSH sessions, secrets, users or MCP administration.

## 3. Token exchange (no passthrough)

The MCP server never forwards a client token to the Center. For every tool call it sends a request to
`POST /api/v1/oauth/token`:

- grant type `urn:ietf:params:oauth:grant-type:token-exchange`
- authenticated with its **service credential**; MCP clients cannot exchange
- fields: `subject_token` (the MCP access token), `subject_token_type=…:access_token`,
  `audience=center-api`, `tool`, optional `scope`, and the optional extension fields `session_id`,
  `correlation_id`, `idempotency_key` and `input` (redacted JSON, at most 16 KiB)

The Center then does the following:

1. **Validates the subject token.** It checks the signature (current or previous key), `iss`, `aud`
   (resource URL), `exp`, the `jti` denylist, the client's `tokens_not_before` watermark, that the
   client is active, and that the owner is active. A failure returns `invalid_grant`.
2. **Narrows scopes.** The exchanged token gets `scope` ⊆ subject scopes ∩ client scopes.
3. **Checks the tool.** It computes the tools the client may use: scopes ∩ the owner's **live** role
   bindings in the client's environments. A tool outside that set returns 403 `access_denied` with
   `code: FORBIDDEN_TOOL`, and the denial is recorded as an invocation row plus audit
   `mcp.tool.denied`. The MCP server cannot hide a guessed tool name.
4. **Mints the token.** It records an `mcp_tool_invocations` row (`pending`) and issues the 60 s Center
   token, which carries `tool` and `inv`.

## 4. The MCP principal at the Center

An exchanged token becomes an `AuthUser` with these properties:

- `id` is the client id, so `created_by` on deployments is the client.
- `bindings` are the **owner's** live role bindings, so demoting or disabling the owner shrinks the
  client at once.
- An `mcp` restriction holds permission → environments grants derived from the scopes
  (`MCP_SCOPE_PERMISSIONS`) and intersected with the client's environments and server groups.

`AuthzService` applies that intersection in `can`, `hasAnywhere`, `serverWhere` and `environmentsFor`,
so every existing service check covers MCP calls automatically. Owner rights still apply on top. For
example, `deploy:uat` grants `apps.deploy` only in development and UAT.

Before any handler runs, the route gate in `AuthGuard` adds these rules:

- The route key must be in `MCP_COMMON_ROUTES` (`GET /mcp/self`, `POST /mcp/invocations/current/result`)
  or in `MCP_TOOL_ROUTES[tool]`. **A token is bound to its tool**: a `w3_servers_list` token cannot
  call the deploy route.
- The route's `MCP_ROUTE_SCOPES` entry must intersect the token's scopes.
- `_discovery` tokens, used for `initialize` and `tools/list`, reach only the common routes.
- Routes that need `approvals.decide`, and any `…/approve` or `…/reject` route, answer
  `AI_CANNOT_APPROVE`. Every other unmapped route answers `SCOPE_DENIED`. Both denials are audited.
- The security suite sweeps the whole route table with a token that holds every scope.

### Invocation recording (design choice)

The Center records invocations itself, keyed by the exchanged token's `inv` claim. It does not depend
on the MCP server to report them:

- The row is created when the token is exchanged. A tool therefore cannot reach the Center without a
  row, and a denied tool leaves a denied row.
- When each Center request made with that token finishes, the row is updated with one atomic SQL
  statement: worst-of outcome (`pending < ok < error < denied`), `center_calls`, first `error_code`,
  `duration_ms`.
- The MCP server may add a tool-level outcome through `POST /mcp/invocations/current/result`, for
  example a validation error caught before any Center call. It can only make the outcome worse, never
  better.
- A buggy or compromised MCP server can at worst fail to report extra detail. It cannot erase or
  improve what the Center saw.

Audit rows written during an exchanged call get `actorType: mcp_client` and
`metadata.mcp { clientId, ownerId, invocationId, tool, actor: mcp-server }`. The UI uses these for the
"AI proposed" / "Center executed" labels.

## 5. Revocation

| Event                                               | Effect                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| --------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| RFC 7009 revoke of an access token                  | `jti` added to the denylist until its `exp`. Exchanged tokens are denied too, because their `sjti` is checked.                                                                                                                                                                                                                                                                                                                                                                                                |
| RFC 7009 revoke of a refresh token                  | the whole family is revoked and its access `jti`s are denylisted                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| Client **disable** / **revoke** / **rotate-secret** | `tokens_not_before = now` (millisecond precision through `iat_ms`): every token issued before is invalid, at the AS and at the Center, even after a later `enable`. Every refresh family is revoked and every pending consent or code is denied. Disable and revoke also invalidate the client's pending approval requests, cancel its deployments that have not started executing (`CANCELLED_BY_REVOCATION`) and cancel its other queued jobs. Running jobs finish and the timeline shows the real outcome. |
| Owner disabled or demoted                           | takes effect on the next call: exchange fails, and rights are recomputed from live bindings                                                                                                                                                                                                                                                                                                                                                                                                                   |

The jti denylist covers tokens revoked one at a time. The watermark makes bulk revocation equivalent
to denylisting every `jti` issued earlier, without keeping a record of each issued token.

## 6. Keys

- Ed25519 key pairs are generated by the Center with `jose`. The private JWK is stored as AES-256-GCM
  under `PPANEL_MASTER_KEY` (AAD `mcp-signing-key:<kid>`). The first key is created lazily under an
  advisory lock.
- JWKS publishes `current` and `previous`. Verification accepts both.
- `POST /mcp/signing-keys/rotate` needs `ai.admin` and step-up. It moves current → previous and
  previous → retired, then creates a new current key. Tokens from a demoted key stay valid until they
  expire, which is at most 10 min. Rotating twice within 10 min ends them early.
- Verifiers cache keys for 60 s and reload when they see an unknown `kid`. The MCP server should fetch
  JWKS the same way.

## 7. Policies, approvals and deploys (summary)

- **No policy for (client, environment) means mutations are refused** with `POLICY_DENIED`. `dry_run`
  returns the plan and creates nothing. Only humans manage policies (`ai.admin` + step-up). An MCP
  token can only read its own effective policies through `/mcp/self`.
- `deploy:production:request` can only create a production deployment in `awaiting_approval`, together
  with an `ApprovalRequest` (engine described in API_CONTRACTS §15.5).
- AI clients can never approve. The client's owner cannot approve the client's requests, and the
  requester cannot approve its own.
- Approval is a compare-and-set on the plan hash and is consumed by the job that runs it.
- A request is invalidated when the plan changes, when a newer request supersedes it, or when the
  client is revoked or disabled. Approving an invalidated request returns 409 `APPROVAL_INVALIDATED`.
- Every mutation needs an `Idempotency-Key`. `(client, tool, key)` maps to a stored result for 24 h.
  A different input with the same key returns `IDEMPOTENCY_CONFLICT`.

## 8. Threat notes

| Threat                                                  | Mitigation                                                                                                                                                                                                                                                                                                       |
| ------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Token passthrough / confused deputy                     | The MCP token's `aud` is the MCP server, so the Center refuses it. The Center only accepts exchanged tokens minted for the service credential (`act`).                                                                                                                                                           |
| Stolen MCP access token                                 | Lives 10 min and is bound to the client and owner. Revocable by `jti` or watermark. Never accepted in query strings.                                                                                                                                                                                             |
| Stolen refresh token                                    | Rotation plus reuse detection revoke the family on the first replay.                                                                                                                                                                                                                                             |
| Authorization code interception                         | PKCE S256, 60 s lifetime, single use, exact redirect URI. A replay revokes the family.                                                                                                                                                                                                                           |
| Consent CSRF / clickjacking                             | Bearer-authenticated API (no cookies), `state` echo, `Origin` allowlist. The API sends `frame-ancestors 'none'`.                                                                                                                                                                                                 |
| Over-privileged AI                                      | Scopes ∩ environments/groups ∩ the owner's live permissions. Tool-bound tokens. Route allowlist. No approve / policy / secret / shell scopes.                                                                                                                                                                    |
| Prompt injection ("approve yourself", "deploy to prod") | No route lets AI approve (`AI_CANNOT_APPROVE`) or change policy. Production is approval-only. Untrusted text is returned in `untrusted` fields by the MCP server.                                                                                                                                                |
| Buggy MCP server skipping audit                         | Invocations are recorded by the Center at exchange time and on every call.                                                                                                                                                                                                                                       |
| JWT algorithm confusion / `kid` games                   | `alg` pinned per path. EdDSA keys only from the Center's own key table. `typ`, `iss`, `aud` and `exp` all checked.                                                                                                                                                                                               |
| Secret leakage                                          | Secrets and tokens are stored only as hashes (argon2id / sha256) and the signing key only encrypted. Values are returned only at issuance with `Cache-Control: no-store`. The logger redacts `ppm*_` prefixes, JWTs, `*token*`, `*secret*`, `code` and `*verifier*`. Invocation inputs are redacted and bounded. |
| Brute force                                             | Token endpoint limited to 120/min per IP and 60/min per client. Argon2id verification. Dummy verification for unknown clients.                                                                                                                                                                                   |
| Replay of mutations                                     | `Idempotency-Key` per (client, tool). Deployments' own key is derived from it (`mcp-<sha256>`). ALREADY_DEPLOYED is returned for an in-flight or current commit or digest.                                                                                                                                       |

### Known limits (P13)

- The rate limiter and key cache are in memory (single Center process), like the rest of the Center.
- Dynamic client registration and per-client token lifetimes are not implemented.
- `PPANEL_MCP_SERVICE_SECRET`, when set, is re-applied at boot and overrides an admin-set service
  secret.
