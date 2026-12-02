---
title: Central logs
description: Search and live-tail Nginx, container and agent logs from every server, scoped to what you may see and redacted before storage.
section: Using pPanel
order: 70
---

pPanel collects logs from your servers and managed applications into one place. The agent ships them, the Center
stores them in Loki, and you search or live-tail them from the UI. You only see logs from servers and apps in your
scope, and secrets are redacted before anything is stored.

## Who can do what

| Task                                   | Permission                           | Built-in roles       |
| -------------------------------------- | ------------------------------------ | -------------------- |
| Query or tail a server's logs          | `fleet.read` covering that server    | all four             |
| Query or tail an application's logs    | `apps.read` covering the application | all four             |
| Query without choosing a server or app | `fleet.read` on a global binding     | global bindings only |

Log search needs the Center's observability profile (Loki). Without it, queries return 503
`LOGS_BACKEND_UNAVAILABLE` and agents keep buffering. See [Install options](/docs/install-options).

## What is collected

| Source         | From                                                |
| -------------- | --------------------------------------------------- |
| `nginx_access` | `/var/log/nginx/access.log` (follows log rotation)  |
| `nginx_error`  | `/var/log/nginx/error.log`                          |
| `container`    | stdout and stderr of every pPanel-managed container |
| `agent`        | the agent's own log (info and above)                |

The paths come from the agent's local config only, never from the Center. journald and other files are not
collected in this release.

## Search logs

1. Open **Logs** in the sidebar, or the **Logs** tab of a server or application.
2. Choose the **Server** or **Application**, the **Source** and the **Min level**.
3. Optionally type in **Text contains** (plain text, up to 200 characters; not a query language).
4. Pick a time range: a preset up to **Last 7 days**, or a custom range of at most 7 days. Choose the **Order**.
5. Click **Run query**. Use **Load more** to page through results.

A range that ends before the oldest stored entry shows **Outside log retention**: the data expired, it is not
missing.

## Live tail

Click **● Live tail** on the Logs page. New lines stream in as they arrive.

- At most 200 lines per second per tail; extra lines are counted as dropped.
- At most 3 tails at the same time per user (429 `TAIL_LIMIT_REACHED`).
- A tail closes after 15 minutes; click **Restart tail**.
- Your access is re-checked every 60 s. If you lose access to the server, the tail ends.

## Scoping

- Without a global `fleet.read`, you must choose a server or an application. A server or app outside your scope
  answers 404.
- With global access and no filter, the query covers every server in your scope.
- Labels such as server, environment and application are set by the Center from its own records. A log line
  claiming to come from a container that does not belong to that server is dropped.

## Redaction

Lines are redacted three times: by the agent before buffering, by the Center when it receives them (including the
known secret values of that server's apps), and again when you read them. Patterns cover bearer tokens,
`Authorization:` headers, `api_key`/`token`/`secret`/`password` pairs, JWTs, AWS keys, GitHub and Slack tokens,
private key blocks, enrollment tokens and credentials in URLs. Matches become `[REDACTED]`.

An application's container logs (on its **Logs** tab) are read live from the agent and redacted the same way.

## Retention and limits

- Logs are kept for 7 days by default (`LOKI_RETENTION_PERIOD`, one retention for all logs).
- Lines longer than 16 KiB are truncated.
- Each server may ship 2 MiB/s (burst 10 MiB); above that the agent backs off and retries.
- Each user may run 30 queries per minute (shared with starting live tails); above that you get 429 with a
  countdown.

## During a Center or Loki outage

The agent keeps logs in an on-disk buffer (64 MiB by default) and retries with backoff. When the Center or Loki is
back, the backlog ships automatically. If the buffer fills during a long outage, the **oldest** entries are dropped
and counted; **Monitoring** shows "{n} log entries dropped". Log shipping never blocks your workloads.

Delivery is at-least-once: after an agent crash, about a second of lines can appear twice.

> **Tip** Create a **Log entries dropped** alert rule to be told when an agent drops logs. See
> [Monitoring and alerts](/docs/monitoring-alerts).

## Common errors

| Symptom                        | Meaning and fix                                                                     |
| ------------------------------ | ----------------------------------------------------------------------------------- |
| 503 `LOGS_BACKEND_UNAVAILABLE` | Loki is down or overloaded. Agents buffer; retry after the `Retry-After` delay      |
| **{name} is offline**          | Lines written after the last heartbeat have not arrived yet; they ship on reconnect |
| 429                            | Rate limited. Wait for the countdown                                                |
| 404 on a server or app         | Outside your scope                                                                  |
| 401 `TAIL_TOKEN_INVALID`       | The live-tail token expired or was used. Start the tail again                       |
| Drops reported                 | The agent buffer filled during an outage. Raise `logs.bufferCapBytes` on the agent  |

## Limitations

- Plain substring filter only; you cannot send LogQL.
- No journald or arbitrary log files.
- One retention period for all logs (no per-environment retention).

## API

Paths are relative to `/api/v1`.

```http
GET  /logs/query?serverId=<uuid>&source=nginx_error&level=warn&q=upstream&from=2026-11-24T00:00:00Z&to=2026-11-24T06:00:00Z&limit=200&direction=backward
POST /logs/tail-token          → { token, expiresAt, url }   (single use, 60 s)
GET  /logs/tail?serverId=<uuid>&token=<token>                (Server-Sent Events)
GET  /applications/:id/logs?tail=200
```

For the next page, pass `cursor=<nextCursor>` with the same parameters.
