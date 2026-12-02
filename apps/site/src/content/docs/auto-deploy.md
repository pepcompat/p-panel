---
title: Auto-deploy from GitHub
description: Deploy a container app automatically on a matching push through a signed GitHub repository webhook, one deployment per commit, newest commit wins.
section: Using pPanel
order: 50
---

Auto-deploy creates a deployment when a matching branch is pushed. It uses a GitHub **repository webhook** signed
with a shared secret. Each push resolves to exactly one deployment, pinned to an image digest and a commit.
Production deployments made this way still wait for a human approval.

The application must be a managed **container** app that already deploys manually (see
[Deploy applications](/docs/deploy-apps)).

## Who can do what

| Task                                    | Permission                        | Built-in roles                      |
| --------------------------------------- | --------------------------------- | ----------------------------------- |
| Create a webhook integration            | `policies.manage`                 | Platform Owner, Ops Admin           |
| Create or enable an auto-deploy policy  | `apps.deploy` + `policies.manage` | Platform Owner, Ops Admin           |
| Edit or delete a policy, see deliveries | `apps.deploy`                     | Platform Owner, Ops Admin, Deployer |
| List an app's policies                  | `apps.read`                       | all four                            |

For **image mode**, your CI must push an image whose tag contains the commit SHA, to a registry the Center allows
(`PPANEL_REGISTRY_ALLOWLIST`). Set the app's registry credential if the registry is private. For **build mode**,
the app needs a build config and a build node.

## 1. Create a webhook integration

1. Go to **Settings → Integrations** → **Add webhook integration**.
2. Enter a **Name** and a **Webhook secret** (at least 16 characters).
3. Click **Create integration**. Copy the **Payload URL** that is shown.

Then, in GitHub, open the repository → **Settings → Webhooks** and add a webhook:

- Payload URL: the URL pPanel showed, `https://<center>/api/v1/webhooks/github/<id>`
- Content type: `application/json`
- Secret: the same secret
- Events: **push**

The secret is stored encrypted and is never shown again.

## 2. Add an auto-deploy policy

1. Open the application → **Settings** → **Auto-deploy policies** → **Add policy**.
2. Choose the **Integration** and enter the **Repository** (`org/name`).
3. Enter **Branches**, comma-separated: exact names or globs like `release/*`.
4. Pick the **Mode**. In image mode, enter the **Image template**, for example
   `registry.example.com/org/shop-api:sha-{sha7}`.
5. Tick **Enabled** and click **Save policy**.

| Mode            | On a push                                                                                        |
| --------------- | ------------------------------------------------------------------------------------------------ |
| Image (default) | Renders the template with `{sha}` (40 hex) or `{sha7}`, resolves the tag to a digest, deploys it |
| Build           | Builds the pushed commit on the build node (once per commit), then deploys the produced digest   |

> **Note** On production, webhook deployments always wait in the [Approval Inbox](/docs/approvals). They are never
> applied automatically.

## 3. What happens on a push

Every delivery is checked against its `X-Hub-Signature-256` signature and de-duplicated by its
`X-GitHub-Delivery` id. Only `push` events act; others are recorded and ignored. See the results under
**Settings → Integrations → Delivery history**.

| Result            | Meaning                                                                                                       |
| ----------------- | ------------------------------------------------------------------------------------------------------------- |
| deployed          | A deployment was created for this commit                                                                      |
| awaiting approval | Production: the deployment waits for approval                                                                 |
| building          | Build mode: the build started; becomes deployed or awaiting approval afterwards                               |
| queued            | Another deployment of the app is running; this commit deploys when it ends                                    |
| superseded        | It was queued and a newer push replaced it                                                                    |
| ignored           | For example `branch_not_allowed`, `no_matching_policy`, `already_deployed`, `already_queued`, `already_built` |
| failed            | The deployment could not be created, for example `preflight_failed:SECRETS_MISSING`                           |
| invalid signature | 401 `WEBHOOK_SIGNATURE_INVALID`; audited, not stored                                                          |
| duplicate         | The same delivery id was already processed; no effect                                                         |

### Latest wins

When pushes arrive while a deployment of the same app is running (image mode), pPanel keeps **one** pending
commit per app. A newer push replaces it and the older delivery becomes **superseded**. When the running
deployment ends, the pending commit deploys automatically. The result: at most one deployment per commit, and the
newest commit always ends up deployed.

## Common errors

- **No deployment after a push**: open the delivery row. `branch_not_allowed` or `no_matching_policy` means the
  policy's branches or repository do not match. `preflight_failed:<CODE>` means a preflight check failed; fix it
  (see [Deploy applications](/docs/deploy-apps)) and push again, or deploy manually.
- **Image not found**: the tag rendered from the template did not exist yet (CI not finished). GitHub does not
  redeliver a successful delivery; push again or deploy the digest manually.
- **Invalid signature**: the secret in GitHub differs from the integration's. The secret cannot be shown again, so
  create a new integration if you lost it.
- 422 `REGISTRY_NOT_ALLOWED`: the image template's registry is not on the Center's allowlist.
- 409 `BUILD_CONFIG_MISSING`: build mode needs a build config on the app.

## Limitations

- The GitHub App installation flow is not available in this release; repository webhooks work with any GitHub
  repository.
- Latest-wins coalescing applies to image mode. Build mode de-duplicates per commit; if a deployment is still
  running when a build finishes, the build records a deploy error instead of queuing.
- No auto-deploy for Compose apps, and no test stage.

## API

Paths are relative to `/api/v1`.

```http
POST   /integrations/github                   { "name": "shop", "webhookSecret": "…" }  → { id, webhookUrl }
POST   /applications/:id/auto-deploy
       { "integrationId": "…", "repo": "org/shop-api", "branches": ["main", "release/*"],
         "mode": "image", "imageTemplate": "registry.example.com/org/shop-api:sha-{sha7}", "enabled": true }
PATCH  /applications/:id/auto-deploy/:policyId
DELETE /applications/:id/auto-deploy/:policyId
GET    /integrations/github/:id/deliveries
```
