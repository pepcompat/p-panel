---
title: Approvals and step-up 2FA
description: How second-person approval and step-up 2FA protect production, where each kind of change is approved, and why an approval covers one exact plan.
section: Using pPanel
order: 60
---

Production changes in pPanel need two safeguards. **Step-up** asks the person acting for a fresh 2FA code.
**Approval** asks a second person to review and approve the exact change before it runs. Neither can be skipped
from the UI, the API or an AI client.

## Step-up 2FA

Step-up proves that a person is at the keyboard right now. When an action needs it, pPanel asks for a 6-digit code
from your authenticator app. The resulting step-up token is valid for 5 minutes.

- Set up 2FA first: **Settings → Security → Set up 2FA**. Without it, actions that need step-up are refused with
  403 `MFA_REQUIRED`.
- A missing or expired step-up gives 403 `STEP_UP_REQUIRED`. Enter a new code and retry.

Some actions need step-up in every environment, for example: approving anything, adding or removing role
bindings, administering AI clients and their policies, creating, rotating or revoking SSH keys, trusting an SSH
host key, exporting backup recovery passwords and enabling cloud firewall writes. Others need it only on
production, for example: setting secrets, applying or reverting Nginx revisions, starting firewall rollouts,
running plugin plans, opening a terminal, revoking an agent and changing the connection policy. Each page says
which applies.

## How approvals work

An approval is bound to one exact plan:

- **Plan-hash bound.** The approver approves a hash of the plan: target, artifact (image digest, commit), files,
  configuration version. If anything changes afterwards, the approval no longer matches (`PLAN_HASH_MISMATCH`)
  or the request is invalidated (`APPROVAL_INVALIDATED`).
- **Single use.** An approval runs the change once.
- **It expires.** Deployment, Nginx and restore approvals expire 60 minutes after approval (`APPROVAL_EXPIRED`).
- **A different person.** The person who requested the change cannot approve it (`APPROVER_IS_CREATOR` or
  `SELF_APPROVAL_FORBIDDEN`). Nor can the owner of an AI client approve that client's request.
- **Never an AI.** No AI client can approve, whatever its scopes (`AI_CANNOT_APPROVE`). See
  [AI clients and MCP](/docs/ai-mcp).
- **Approver needs `approvals.decide`** covering the target, plus a fresh 2FA code. Platform Owner and Ops Admin
  have it.

Every decision is in the audit log with the approver, the plan hash and the artifact.

## What needs approval, and where to approve it

| Change                                               | Needs approval when                            | Approve on                                                       |
| ---------------------------------------------------- | ---------------------------------------------- | ---------------------------------------------------------------- |
| Deployment, rollback, redeploy (also webhook and AI) | production                                     | **Approvals** (or the deployment page)                           |
| Nginx revision                                       | production, or the app is Adopted              | the application's **Nginx** tab (listed in **Approvals**)        |
| Enable managed routing                               | production                                     | the deploy wizard's **Target** step                              |
| Restore                                              | any in-place restore, or any production target | the restore wizard's **Approval** step (listed in **Approvals**) |
| Firewall rollout                                     | any production target                          | **Firewall Policies → Rollouts** → the rollout                   |
| Plugin plan                                          | any production target, or a high-risk plugin   | the plugin's page, or the install wizard's **Approval** step     |
| Database create, rotate, drop                        | production                                     | **Databases**                                                    |
| SSH access grant                                     | production                                     | **SSH & Credentials → Access grants**                            |
| Gateway change plan                                  | production gateway                             | **Network → Gateways** → the plan                                |

> **Note** Revoking an agent and switching a server to **Private-only** need step-up on production, but no second
> person.

## The Approval Inbox

Open **Approvals** in the sidebar. The inbox shows:

- deployment requests from people, webhooks and AI clients (AI requests carry an **AI** tag);
- restores awaiting approval;
- **Nginx revisions awaiting approval** across every server you can read.

Use **Show** to switch between **Pending** and **All**. Each request shows a badge: **You can approve**, or
**Needs another approver** when you requested it or own the AI client that did.

### Approve a deployment request

1. Click a pending request.
2. Review the **Target**, **Image (digest)**, **Commit**, **Expected version**, **Reason** and the **Changes**
   table (now and after).
3. Enter a fresh 2FA code and click **Approve plan {hash}**.

The deployment starts at once. The request shows **Approved by {who}**, then **used** once the job has run.

To refuse, click **Reject…**, enter a reason and click **Reject request**. The deployment is cancelled and the
requester (or the AI client) sees your reason.

### Request statuses

| Status      | Meaning                                                                                                               |
| ----------- | --------------------------------------------------------------------------------------------------------------------- |
| pending     | Waiting for a second person                                                                                           |
| approved    | Approved; the Center is running it                                                                                    |
| used        | Approved and consumed by its job                                                                                      |
| rejected    | Refused by an approver; the deployment was cancelled                                                                  |
| expired     | Nobody approved it within 60 minutes; ask for a new request                                                           |
| invalidated | The plan changed, a newer request replaced it, the deployment was cancelled, or the AI client was disabled or revoked |

A request is invalidated, for example, when someone edits the app's container configuration or a secret, or when a
newer request arrives for the same application.

## Common errors

| Error                                                 | Meaning and fix                                                              |
| ----------------------------------------------------- | ---------------------------------------------------------------------------- |
| 403 `STEP_UP_REQUIRED`                                | Enter a fresh 2FA code                                                       |
| 403 `MFA_REQUIRED`                                    | Set up 2FA under **Settings → Security**                                     |
| 403 `APPROVER_IS_CREATOR` / `SELF_APPROVAL_FORBIDDEN` | Another person has to approve                                                |
| 403 `AI_CANNOT_APPROVE`                               | AI clients cannot approve; a person must                                     |
| 409 `PLAN_HASH_MISMATCH`                              | The plan changed since you opened it. Reload and review again                |
| 409 `APPROVAL_INVALIDATED`                            | The request can no longer be used. Ask for a new one                         |
| 409 `APPROVAL_EXPIRED`                                | The approval window passed. Request again                                    |
| 409 `APPROVAL_ALREADY_EXISTS`                         | Someone approved the same plan a moment before you                           |
| 409 `APPROVAL_REQUIRED`                               | The change was started before it was approved                                |
| 409 `PLAN_STALE`                                      | Firewall or plugin plan: something changed since planning; create a new plan |

## Limitations

- The inbox lists deployments, restores and Nginx revisions. Firewall, plugin, database, SSH and gateway approvals
  are given on their own pages (table above).
- Telegram, email and webhook notifications never carry an approve action.

## API

Paths are relative to `/api/v1`.

```http
POST /auth/step-up                   { "code": "123456" } → { stepUpToken, expiresAt }
GET  /approvals?status=pending
GET  /approvals/:id
POST /approvals/:id/approve          X-Step-Up: <token>   { "planHash": "…" }
POST /approvals/:id/reject           { "reason": "…" }
GET  /nginx-revisions?status=awaiting_approval
```

Each resource also has its own approve route, for example `POST /deployments/:id/approve`,
`POST /restores/:id/approve`, `POST /firewall/rollouts/:id/approve`, `POST /plugin-plans/:id/approve`,
`POST /database-operations/:id/approve`, `POST /ssh/grants/:id/approve` and `POST /gateway-plans/:id/approve`.
All take `X-Step-Up`.
