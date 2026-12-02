---
title: Monitoring and alerts
description: Watch fleet and app health, chart server and container metrics, and get incidents by email, Telegram or signed webhook when something breaks.
section: Using pPanel
order: 80
---

pPanel shows the health of every server and managed app from the agents' heartbeats, charts their metrics over
time, and raises **incidents** when an alert rule fires. Incidents notify a channel (email, Telegram or a signed
webhook), can be acknowledged, and resolve themselves when the condition clears.

## Who can do what

| Task                                  | Permission                                     | Built-in roles            |
| ------------------------------------- | ---------------------------------------------- | ------------------------- |
| See monitoring and incidents          | `fleet.read` (and `apps.read` for app metrics) | all four                  |
| Acknowledge or comment on an incident | `fleet.read` + `servers.operate` on the target | Platform Owner, Ops Admin |
| Create, edit, delete alert rules      | `policies.manage` covering the rule's scope    | Platform Owner, Ops Admin |
| Manage notification channels          | `policies.manage` on a global binding          | Platform Owner, Ops Admin |

## Monitoring

Open **Monitoring** in the sidebar. The fleet view lists every server in your scope with its latest CPU, memory
and disk sample, its containers (running, unhealthy) and dropped log entries. Filter by **Environment**, **State**
or **Needs attention**. **Container and app health** lists managed container and Compose apps.

Click **Server monitoring →** (or a server's **Monitoring** tab) for charts: CPU, memory, disk, load, network in
and out, and up. An application's **Metrics** tab charts CPU, memory, up and restarts. Ranges are 1 h, 6 h, 24 h
and 7 days.

> **Note** Missing data is shown as a gap, never as 0. A stale or offline server keeps its last-known values and
> its charts end at the last sample.

The fleet summary works from heartbeats alone. Charts need the Center's observability profile (Prometheus, 15-day
retention by default); without it they return 503 `METRICS_BACKEND_UNAVAILABLE`. Each user may run 60 metric
queries per minute.

## 1. Create a notification channel

1. Open **Alerts** → **Channels** → **+ New channel**.
2. Choose the **Channel type**: **Webhook**, **Email** or **Telegram**, and fill in its settings.
3. Click **Create channel**, then **Send test**. You see **Test notification delivered.** or the error.

| Type     | Settings                                     | Notes                                                                                                   |
| -------- | -------------------------------------------- | ------------------------------------------------------------------------------------------------------- |
| Webhook  | URL, signing secret (at least 16 characters) | https only in production; private, loopback and cloud metadata addresses are refused unless allowlisted |
| Email    | recipients                                   | sent through the Center's SMTP relay (`PPANEL_SMTP_URL`)                                                |
| Telegram | bot token, chat ID                           | notify only, with a link to the dashboard                                                               |

Secrets are encrypted and never shown again. Notifications contain the rule name, target, severity, value and a
link to the incident, never secrets or log lines. Nothing can be approved or acknowledged from a notification.

### Verify webhook signatures

Each webhook `POST` carries `X-PPanel-Event` and `X-PPanel-Signature: sha256=<hex>`: the HMAC-SHA256 of the raw body
with the channel's signing secret. The body is `{ incident, event, sentAt }`. On the receiver, recompute the HMAC
over the raw body and compare in constant time.

```bash
printf '%s' "$RAW_BODY" | openssl dgst -sha256 -hmac "$SIGNING_SECRET" | awk '{print "sha256="$2}'
```

pPanel waits 5 s for a response, retries 3 times with backoff on network errors, 5xx, 429 and 408, and does not
follow redirects.

## 2. Create an alert rule

1. Open **Alerts** → **Rules** → **+ New rule**.
2. Fill in **Name**, **Kind**, **Scope** (all servers in scope, an environment, a server or an application) and
   **Target**, **Severity** (info, warning, critical), **For (seconds)**, **Notify channels** and **Enabled**.
3. Save the rule.

| Kind                   | Fires when                                                                                                     |
| ---------------------- | -------------------------------------------------------------------------------------------------------------- |
| Server offline / stale | The server is offline or stale for at least the duration (**at least 90 s**)                                   |
| Metric threshold       | The latest **fresh** CPU, memory, disk or load sample is above or below a value                                |
| Application down       | The app's current container is not running, unhealthy or missing, or its last deployment needs manual recovery |
| Log entries dropped    | An agent reported dropped log entries within the window (default 300 s)                                        |
| Backup failed          | The latest backup run of a policy failed or expired, or its verification failed                                |

The Center evaluates rules every 15 s. Stale data never fires a threshold (it fires **Server offline / stale**
instead), and unknown data never fires or resolves an incident. For 90 s after the Center starts, stale servers
count as unknown, so reconnecting agents do not raise false incidents. A rule's kind cannot change after creation.

## 3. Work an incident

Incidents open when a rule fires (one per rule and target) and **resolve automatically** when the condition clears.
On **Alerts → Incidents**, filter by status, severity and target. The incident page shows a timeline (fired,
notified, notification failed, acknowledged, resolved, comments) and links: **Server monitoring →**,
**Application →** and **Logs around this incident →**.

- **Acknowledge** records you as the responder and stops repeat notifications. It does not resolve the incident.
  Only firing incidents can be acknowledged.
- **Add a comment** adds a note to the timeline.
- Disabling, deleting or re-scoping a rule resolves its open incidents.

## Common errors

| Symptom                                 | Meaning and fix                                                              |
| --------------------------------------- | ---------------------------------------------------------------------------- |
| 422 `VALIDATION_FAILED` on the duration | Server offline rules need at least 90 s                                      |
| 422 `WEBHOOK_URL_NOT_ALLOWED`           | http in production, a private or metadata address, or credentials in the URL |
| 422 `CHANNEL_NOT_FOUND`                 | The rule references a deleted channel                                        |
| Timeline shows **Notification failed**  | The receiver is down or rejecting. Fix it and use **Send test**              |
| 403 on acknowledge                      | You lack `servers.operate` on the target (audited as denied)                 |
| 409 `INCIDENT_STATE_INVALID`            | The incident is not firing any more                                          |
| 503 `METRICS_BACKEND_UNAVAILABLE`       | Prometheus is down or not installed. Fleet summary still works               |

## Limitations

- No acknowledgement or approval from Telegram, email or webhooks, by design.
- No escalation policies, on-call schedules or silences.
- The **For (seconds)** hint mentions a default of 60; Server offline rules are always at least 90 s.
- The rules list shows a "reserved" tag on **Backup failed** rules instead of their enabled state. The
  rules are active and evaluated; the tag is a display leftover.

## API

Paths are relative to `/api/v1`.

```http
GET  /metrics/fleet
GET  /metrics/series?scope=server&id=<uuid>&metric=cpu&range=24h&step=auto
POST /notification-channels   { "name": "ops-webhook", "type": "webhook",
                                "config": { "url": "https://hooks.example.com/ppanel", "signingSecret": "…" } }
POST /notification-channels/:id/test
POST /alert-rules             { "name": "prod offline", "kind": "server_offline", "scopeType": "environment",
                                "scopeId": "production", "severity": "critical", "forSec": 120,
                                "channelIds": ["…"], "enabled": true }
GET  /incidents?status=firing
POST /incidents/:id/acknowledge   { "comment": "looking at it" }
POST /incidents/:id/comment
```
