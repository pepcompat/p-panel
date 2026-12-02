---
title: Deploy applications
description: Run container and Compose apps behind the host's Nginx, pinned by digest, with health checks, safe route switches, rollback and production approval.
section: Using pPanel
order: 40
---

pPanel runs applications as managed containers behind the server's own Nginx. You can deploy a single container
from a registry image pinned by digest, a Compose app, or an image built from Git on a build node. The live version
keeps serving until the new candidate is healthy, and a failed deployment never touches it.

## Who can do what

| Task                                                     | Permission         | Built-in roles                      | Extra                             |
| -------------------------------------------------------- | ------------------ | ----------------------------------- | --------------------------------- |
| Enable managed routing on a server                       | `nginx.write`      | Platform Owner, Ops Admin           | approval rules as Nginx revisions |
| Create apps, edit config, set secrets, deploy, roll back | `apps.deploy`      | Platform Owner, Ops Admin, Deployer | production: approval and 2FA      |
| Approve a production deployment                          | `approvals.decide` | Platform Owner, Ops Admin           | 2FA; not the requester            |
| Designate a build node                                   | `policies.manage`  | Platform Owner, Ops Admin           | the agent must allow builds       |
| Read deployments and container logs                      | `apps.read`        | all four                            | —                                 |

The target server must be online, have Docker, and have **managed routing** enabled.

## 1. Enable managed routing (once per server)

Managed routing adds one include file, `/etc/nginx/conf.d/ppanel-managed.conf`, through a validated Nginx
revision. Existing sites are not changed. You can enable it from the deploy wizard's **Target** step. On a
production server it waits for another person's approval. Its status is one of Not enabled, Awaiting approval,
Applying, Enabled, Failed or Manual recovery required.

## 2. Create and deploy a container app

Go to **Deployments → New deployment**. The wizard steps are **Source → Detect → Target → Configure → Domain →
Review → Execution**.

1. **Source**: choose **Registry image** and enter `repository@sha256:<digest>`. Tags are refused
   (`IMAGE_NOT_PINNED`): resolve the tag to a digest first.
2. **Detect** (optional): paste `package.json`, `composer.json` or a Dockerfile to get a suggested port and health
   check.
3. **Target**: pick the server. The environment comes from the server.
4. **Configure**: container port, health check, resources, plain environment variables, **Secret environment
   variables**, named volumes (host paths are refused) and an optional registry credential.
5. **Domain**: hostnames and TLS (**HTTP only**, or an existing certificate on the server; Let's Encrypt is not
   available).
6. **Review**: click **Create application & run preflight**, read the exact plan and risk flags, then click
   **Deploy** (non-production) or **Request deployment** (production).

On **Execution** (and on the deployment page) you follow the steps **Preflight checks → Pull image & start
candidate → Health check → Switch Nginx route → Stop previous container**, ending with **Deployment #n is live**.
The previous container is kept, stopped, for rollback.

### Secrets

Secrets are write-only. The **Env & Secrets** tab shows `set ✓ v<version>`, never a value. They are encrypted at
rest, delivered once to the agent per job, and redacted from logs. A new value takes effect on the next deploy.
Changing a secret changes the plan hash of a pending production deployment, so it has to be approved again.

### Preflight checks

| Check            | Blocks with                                      | Fix                                                 |
| ---------------- | ------------------------------------------------ | --------------------------------------------------- |
| Agent online     | `AGENT_OFFLINE`                                  | Wait for the agent, run preflight again             |
| Managed routing  | `MANAGED_ROUTING_DISABLED`                       | Enable managed routing                              |
| Image pinned     | `IMAGE_NOT_PINNED`                               | Use `repo@sha256:<digest>`                          |
| Secrets present  | `SECRETS_MISSING`                                | Set them in **Env & Secrets**                       |
| Domain conflicts | `DOMAIN_CONFLICT`                                | Another app or an existing Nginx site uses the name |
| Host port        | `NO_PORT_AVAILABLE`                              | Free a managed port (20000–29999)                   |
| Disk             | `DISK_LOW` (≥ 90 %), `DISK_UNKNOWN` (production) | Free space, or wait for a fresh heartbeat           |
| Deployment lock  | `DEPLOYMENT_IN_PROGRESS`                         | Wait for, or cancel, the running deployment         |

A failing check fails the deployment at preflight; nothing is sent to the server. An agent older than the Center
supports is refused with 409 `AGENT_OUTDATED`.

### Production approval

A production deployment starts as **Awaiting approval** and appears in the [Approval Inbox](/docs/approvals).
Another person with `approvals.decide` approves the exact plan with a 2FA code. Approval starts the deployment at
once, is single-use and expires after 60 minutes.

## 3. See and edit the running app

The application's **Overview** shows the serving container's state (running, restarting, stopped or unknown), its
health and when the agent last reported it. **Unknown** means there is no sample newer than 90 s; pPanel does not
guess.

To change the container configuration:

1. Open the application → **Settings** → **Container configuration** → **Edit configuration**.
2. Change domains, port, health check, resources, environment variables, secret names, volumes or TLS.
3. Click **Save configuration**.

Changes apply on the **next deployment**; the running container is not touched. Saving invalidates deployments
waiting for approval, because their plan changed. If someone else saved first, the form reloads the latest version
(`VERSION_CONFLICT`) and you save again. The image is not part of this form: a new image is always a new deployment
with its own preflight and approval.

## 4. Lifecycle: rollback, redeploy, restart, stop, start

Use the **Lifecycle** card on the application's **Overview** or **Deployments** tab.

| Action   | Effect                                                                         |
| -------- | ------------------------------------------------------------------------------ |
| Rollback | Starts the kept previous container, checks its health, switches the route back |
| Redeploy | A fresh container from the current digest; the old one serves until the switch |
| Restart  | Restarts the current container; brief downtime; no deployment record           |
| Stop     | Stops the current container: downtime for every domain                         |
| Start    | Starts the stopped current container                                           |

On production, rollback and redeploy create a deployment that waits for approval, and restart, stop and start need
a 2FA code. If the previous container no longer exists, rollback returns 409 `ROLLBACK_UNAVAILABLE`: deploy the
older digest instead.

> **Warning** Rollback never restores data, volumes or databases. Restoring data is a separate operation: see
> [Backups and restore](/docs/backups).

**Cancel deployment** works only before the route switch. The candidate is removed and the live version keeps
serving.

## 5. Compose apps

In the wizard, choose **Source → Compose** and paste a `docker-compose.yml` (up to 256 KiB). The Center validates it
as you type and refuses privileged mode, host namespaces, the Docker socket, host bind mounts, extra capabilities,
non-loopback published ports, `build:`, external `extends`/`include` and YAML alias bombs. Choose the route service
and its port.

- `${SECRET_NAME}` placeholders become declared secrets. Set them in **Env & Secrets** before you deploy.
- Image tags are resolved to digests at deploy time and recorded.
- Edit the file in the **Compose** tab → **Save as v{n}**, then **Deploy v{n}**. Unchanged services keep running.
- **Rollback** re-applies the previous successful plan. Data is not restored.
- **Restart** is not supported for Compose (409 `OPERATION_NOT_SUPPORTED`); use stop and start, or redeploy.

## 6. Build from Git on a build node

1. Pick a trusted server: **Server → Settings → Build node → Designate as build node**, and tick the warning. The
   agent must have builds enabled in its local config, otherwise you get 409 `NO_BUILD_NODE`. Dockerfile `RUN` steps
   run on that host.
2. In the wizard choose **Source → Git source (build)**: repository URL (its host must be allowlisted on the
   Center), the full 40-character commit SHA, the method (**Built-in template** or **Dockerfile in repo**), the
   **Build node**, the push repository and an optional Git token (write-only).
3. Click **Build & deploy**.

The build goes `queued → building → succeeded`, then a normal deployment pinned to the pushed digest starts
(production waits for approval). The **Builds** tab shows each build with its redacted log. A commit that was
already built is reused. A failed build creates no deployment.

## Common errors

| Symptom                      | Meaning and fix                                                                   |
| ---------------------------- | --------------------------------------------------------------------------------- |
| `CANDIDATE_UNHEALTHY`        | The new container failed its health check and was removed; live version untouched |
| `IMAGE_PULL_FAILED`          | Wrong digest, or the registry credential is missing                               |
| `POSTCHECK_FAILED_REVERTED`  | The route switch failed its postcheck and was reverted; candidate removed         |
| `SECRETS_UNAVAILABLE`        | The agent could not fetch the job's secrets; start a new deployment               |
| **Manual recovery required** | The route switch failed and the old route could not be restored; fix on the host  |
| `PUSH_FAILED` (build)        | The build output was not `<pushRepo>@sha256:…`; nothing was deployed              |
| 409 `APPROVAL_INVALIDATED`   | The plan changed after the request; request the deployment again                  |

## Limitations

- Let's Encrypt is not available: HTTP or existing certificate paths only.
- The GitHub App source is not available; use repository webhooks ([Auto-deploy](/docs/auto-deploy)).
- Builds report only `queued → building`; there is no test stage.
- Compose apps have no auto-deploy.
- Rollback never restores volumes or database data.

## API

Paths are relative to `/api/v1`.

```http
POST  /applications              { "serverId": "…", "name": "shop-api", "environment": "uat",
                                   "domains": ["api.shop.example"], "containerPort": 3000, "secretKeys": ["DATABASE_URL"] }
PUT   /applications/:id/secrets/DATABASE_URL     { "value": "…" }      X-Step-Up (production)
PATCH /applications/:id/container                If-Match: <version>
POST  /applications/:id/deployments/preflight
POST  /applications/:id/deployments              Idempotency-Key: <uuid>
                                                 { "image": "registry.example.com/shop-api@sha256:…", "reason": "release 1.4" }
POST  /deployments/:id/approve                   X-Step-Up: <token>   { "planHash": "…" }
POST  /applications/:id/rollback | redeploy | restart | stop | start
POST  /deployments/:id/cancel
POST  /applications/:id/builds                   Idempotency-Key: <uuid>   { "commitSha": "…", "deployAfter": true }
```
