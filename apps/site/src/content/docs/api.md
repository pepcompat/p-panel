---
title: API
description: Authentication, response envelope, errors, pagination and filters, versioned writes, step-up, idempotency and request IDs.
section: Reference
order: 10
---

The web UI uses the same HTTP API you can call yourself. Every route is under
`https://<your-domain>/api/v1`. This page covers the conventions shared by all endpoints.

## Versioning

All routes start with `/api/v1`. A breaking change would ship as `/api/v2` next to `/api/v1`, and the old
version stays available for at least six months. New fields, routes and enum values are added to `v1`, so
your client should ignore fields it does not know.

## Requests

- Bodies are JSON with camelCase keys. Leave out keys you have no value for instead of sending `null`.
- Send `Content-Type: application/json` and `Accept: application/json`.
- Times are ISO 8601 in UTC. IDs are UUID strings. Enum values are lowercase strings.
- Optional headers: `X-Request-ID` (see below) and `X-Client-Version`.

## Authentication

Sign-in returns a short-lived **access token** (15 minutes) and sets a **refresh cookie** (`ppanel_rt`,
HttpOnly, `SameSite=Strict`, 7 days, rotated on every use). Send the access token as a Bearer token.

```bash
# 1. password
curl -fsS https://panel.example.com/api/v1/auth/login \
  -H 'Content-Type: application/json' -c cookies.txt \
  -d '{"email":"you@example.com","password":"<password>"}'
```

With 2FA enabled the response is `{"mfaRequired":true,"mfaToken":"…"}`. Finish with the code from your
authenticator (or `"recoveryCode"` instead of `"code"`):

```bash
# 2. second factor
curl -fsS https://panel.example.com/api/v1/auth/mfa/verify \
  -H 'Content-Type: application/json' -b cookies.txt -c cookies.txt \
  -d '{"mfaToken":"<mfaToken>","code":"123456"}'
```

The response `data` holds `accessToken`, `expiresIn` and `user`. Use it:

```bash
curl -fsS https://panel.example.com/api/v1/servers -H "Authorization: Bearer $ACCESS_TOKEN"
```

Renew the access token with the refresh cookie. The `X-CSRF: 1` header is required:

```bash
curl -fsS -X POST https://panel.example.com/api/v1/auth/refresh \
  -H 'X-CSRF: 1' -b cookies.txt -c cookies.txt
```

Reusing an old refresh token revokes the whole session. `POST /auth/logout` ends the session;
`GET /auth/me` returns your user, permissions, role bindings and 2FA status.

Sign-in is rate limited (5 attempts per minute per IP and email, 30 per minute per IP) and answers 429
when exceeded. There are no long-lived API keys for people. AI clients authenticate with OAuth 2.1
through the MCP server, see [AI and MCP](/docs/ai-mcp).

## Response envelope

Success:

```json
{
  "success": true,
  "statusCode": 0,
  "message": "ok",
  "data": { "id": "…" },
  "meta": { "requestId": "0b6c…" }
}
```

Lists add `paginate` next to `data`:

```json
{
  "success": true,
  "statusCode": 0,
  "message": "ok",
  "data": [],
  "paginate": { "page": 1, "limit": 20, "total": 42 },
  "meta": { "requestId": "0b6c…" }
}
```

A few streaming-style lists, such as log queries, use cursor pagination instead:
`"paginate": { "limit": 100, "hasMore": true, "nextCursor": "…" }`.

The OAuth endpoints used by AI clients follow their RFC formats, not this envelope.

## Errors

```json
{
  "error": {
    "code": "VERSION_CONFLICT",
    "message": "human readable text",
    "details": {}
  },
  "meta": { "requestId": "0b6c…" }
}
```

Match on `code`, not on `message`.

| HTTP | Meaning                                  | Example codes                                                                  |
| ---- | ---------------------------------------- | ------------------------------------------------------------------------------ |
| 200  | read or update succeeded                 |                                                                                |
| 201  | created                                  |                                                                                |
| 202  | accepted, a job was queued               |                                                                                |
| 204  | no content                               |                                                                                |
| 400  | bad input or unsupported query parameter | `IDEMPOTENCY_KEY_REQUIRED`                                                     |
| 401  | not signed in or invalid token           | `INVALID_CREDENTIALS`, `ENROLLMENT_TOKEN_INVALID`                              |
| 403  | not allowed, or a step-up is missing     | `STEP_UP_REQUIRED`, `MFA_REQUIRED`, `MFA_ENROLLMENT_REQUIRED`, `CSRF_REQUIRED` |
| 404  | not found                                |                                                                                |
| 409  | conflict with the current state          | `VERSION_CONFLICT`, `AGENT_OUTDATED`, `APPROVAL_ALREADY_EXISTS`                |
| 422  | validation failed                        | `VALIDATION_FAILED` (`details` lists the fields)                               |
| 429  | rate limited                             | `RATE_LIMITED`                                                                 |
| 500  | server error                             |                                                                                |
| 503  | database unreachable; retry              | `SERVICE_UNAVAILABLE` with a `Retry-After` header                              |

## Pagination, sorting and search

| Parameter | Default      | Notes                                                        |
| --------- | ------------ | ------------------------------------------------------------ |
| `page`    | 1            |                                                              |
| `limit`   | 20           | 1 to 100                                                     |
| `sort`    | `created_at` | camelCase or snake_case; each endpoint allows certain fields |
| `order`   | `desc`       | `asc` or `desc`                                              |
| `q`       |              | free-text search, up to 200 characters                       |

```bash
curl -fsS "https://panel.example.com/api/v1/audit-events?page=2&limit=50&order=asc" \
  -H "Authorization: Bearer $ACCESS_TOKEN"
```

`searchBy`, `searchType`, `fields` and `include` are accepted as control parameters but are not used by
the current endpoints.

## Filters

Filters use `field[op]=value` with **snake_case** field names. Without an operator, `eq` is used. Each
endpoint allows a fixed set of fields; an unknown field or operator returns 400 with the allowed list.

| Operator                 | Meaning                                | Example                                                         |
| ------------------------ | -------------------------------------- | --------------------------------------------------------------- |
| `eq` (default)           | equals                                 | `result=denied`                                                 |
| `ne`                     | not equal                              | `result[ne]=success`                                            |
| `in`, `nin`              | in / not in a comma list               | `action[in]=servers.revoke,users.create`                        |
| `gt`, `gte`, `lt`, `lte` | comparisons                            | `created_at[gte]=2026-12-01T00:00:00Z`                          |
| `between`, `bt`          | inclusive range, `from,to`             | `created_at[between]=2026-12-01T00:00:00Z,2026-12-02T00:00:00Z` |
| `contains`, `like`       | case-insensitive substring (text only) | `action[contains]=nginx`                                        |
| `prefix`                 | starts with (text only)                | `action[prefix]=backup`                                         |
| `isnull`                 | `true` or `false`                      | `target_id[isnull]=false`                                       |

Combine alternatives with `or[i][field]=value` (and `or[i][field][op]=value`). The `fuzzy` operator of the
team standard is not supported yet.

```bash
curl -fsS -G https://panel.example.com/api/v1/audit-events \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  --data-urlencode 'created_at[gte]=2026-12-01T00:00:00Z' \
  --data-urlencode 'result=denied'
```

## Versioned writes with If-Match

Resources that can be edited concurrently carry a `version`. Reads return it in the body (and as the
`ETag` header on single resources). Send it back in `If-Match`; if someone else saved first, you get 409
`VERSION_CONFLICT` and should reload.

```bash
curl -fsS -X PATCH https://panel.example.com/api/v1/servers/<server id> \
  -H "Authorization: Bearer $ACCESS_TOKEN" -H 'If-Match: 3' \
  -H 'Content-Type: application/json' -d '{"tags":["web","eu"]}'
```

## Step-up (X-Step-Up)

Privileged actions need a fresh second factor: production changes, approvals, revoking a production
server, user and role administration, SSH sessions and more. Get a step-up token, valid for 5 minutes:

```bash
curl -fsS https://panel.example.com/api/v1/auth/step-up \
  -H "Authorization: Bearer $ACCESS_TOKEN" -H 'Content-Type: application/json' \
  -d '{"code":"123456"}'
```

Send `data.stepUpToken` as `X-Step-Up`:

```bash
curl -fsS -X POST https://panel.example.com/api/v1/servers/<server id>/revoke \
  -H "Authorization: Bearer $ACCESS_TOKEN" -H "X-Step-Up: $STEP_UP_TOKEN"
```

Without it you get 403 `STEP_UP_REQUIRED` (or `MFA_REQUIRED` if you have no 2FA). The denied attempt is
audited.

## Idempotency (Idempotency-Key)

Endpoints that start work, such as jobs, deployments, builds and manual backup runs, accept an
`Idempotency-Key` header. Retrying with the same key returns the original result instead of starting the
work twice. Some, such as creating a deployment, require it (400 `IDEMPOTENCY_KEY_REQUIRED`). Use a fresh
UUID per logical operation.

```bash
curl -fsS https://panel.example.com/api/v1/servers/<server id>/jobs \
  -H "Authorization: Bearer $ACCESS_TOKEN" -H "Idempotency-Key: $(uuidgen)" \
  -H 'Content-Type: application/json' -d '{"type":"inventory.collect","params":{}}'
```

The response is 202 with the queued job.

## Request IDs (X-Request-ID)

Every response carries a request ID in `meta.requestId`. Send your own `X-Request-ID: <uuid>` to correlate
a call with your logs; otherwise the server generates one. The ID is echoed back, written to the audit log
and passed on to the jobs the request creates, so include it when you report a problem.

## Public endpoints

| Endpoint                   | Returns                                                                         |
| -------------------------- | ------------------------------------------------------------------------------- |
| `GET /api/v1/health`       | `{ status, db, version }`; 503 when the database is unreachable                 |
| `GET /api/v1/version`      | `{ version, commit, buildDate, agentProtocol, minAgentVersion, schemaVersion }` |
| `GET /api/v1/setup/status` | `{ bootstrapped }`                                                              |

## Related pages

- [Security](/docs/security)
- [Users, roles and audit](/docs/users-roles-audit)
- [AI and MCP](/docs/ai-mcp)
