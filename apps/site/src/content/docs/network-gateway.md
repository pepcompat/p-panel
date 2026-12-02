---
title: Network and Gateway
description: Private and public management paths, VPC inventory, read-only network diagnostics, and per-domain Gateway routing with shadow tests and approval.
section: Using pPanel
order: 100
---

This page covers how agents reach the Center over private or public paths, how pPanel learns which VPC each server
is in, how to test connectivity, and how to route domains through a **Gateway** server.

> **Note** Nothing here changes DNS, netplan, routes, public IPs, host firewalls or cloud firewalls. Diagnostics
> and probes only read. Gateway changes are Nginx revisions on the gateway host only.

## Who can do what

| Task                                        | Permission                                    | Built-in roles            |
| ------------------------------------------- | --------------------------------------------- | ------------------------- |
| See topology, paths, diagnostics, gateways  | `fleet.read`                                  | all four                  |
| Change a server's connection policy         | `servers.operate` (+ 2FA in production)       | Platform Owner, Ops Admin |
| Import inventory, run diagnostics           | `servers.operate`                             | Platform Owner, Ops Admin |
| Add a DigitalOcean provider integration     | `policies.manage` on a global binding (+ 2FA) | Platform Owner, Ops Admin |
| Designate gateways, add routes, plan, apply | `policies.manage` (apply also `nginx.write`)  | Platform Owner, Ops Admin |
| Approve a production gateway plan           | `approvals.decide` + 2FA, not the creator     | Platform Owner, Ops Admin |

## 1. Management paths and connection policy

The Center can listen on a public and a private management path. Agents learn both endpoints at enrollment and
from every heartbeat, probe each one every 60 s and report the results. A server's card shows the active path and
a health dot per path.

You choose per server which path its agent may use with the **connection policy** (server → **Network** →
**Preferred management connection**). The policies and their safety rules are described in
[Servers and fleet](/docs/servers).

> **Warning** The standard install runs a single agent gateway listener, so the Center cannot tell a private
> connection from a public one. Since 0.9.0-rc.4 it therefore refuses **Private-only** (422
> `PRIVATE_PATH_UNVERIFIED`, reason `no_private_listener`) unless a private listener is configured. Use
> **Private preferred** on a standard install.

When the private path breaks under **Private-only**, the server goes stale and then offline, its workloads keep
running, and no public connection is attempted. When the path comes back, the agent reconnects by itself.

To set up the Center's private listener, see [Network and ports](/docs/network-and-ports).

## 2. VPC inventory

pPanel never guesses a VPC from agent facts, ping or region. It learns them from a provider or from an inventory
you import. Open **Network** in the sidebar:

- **Providers** → **Add DigitalOcean token**, then **Validate and save** (2FA). A read-only token is enough. The
  token is encrypted and never shown again. **Sync now** reads droplets and VPCs (read-only) and matches them to
  servers by droplet ID, then by private IPv4.
- **Inventory** → **Import inventory (JSON)**: **Upload a .json file** or **Or paste JSON**, then
  **Import {n} row(s)**. Use it when you have no API token. The import is all-or-nothing.
- **Topology** shows **Regions and VPCs** with the servers in each, plus findings.

```json
[
  {
    "hostname": "app-prod-01",
    "region": "sgp1",
    "vpcUuid": "…",
    "vpcName": "prod-vpc",
    "privateIpv4": "10.104.0.3"
  }
]
```

| Finding                     | Meaning                                                      |
| --------------------------- | ------------------------------------------------------------ |
| `VPC_UNKNOWN`               | No provider or inventory record for the server               |
| `SAME_REGION_DIFFERENT_VPC` | A region has more than one known VPC                         |
| `PRIVATE_IP_CONFLICT`       | Two or more servers share a private IPv4                     |
| `PROVIDER_STALE`            | Provider data is older than 24 h; sync again                 |
| `INVENTORY_MISMATCH`        | Provider and inventory disagree; the provider value is shown |

## 3. Diagnostics

- **Server → Network → Run diagnostics** lists interfaces, MTU, routes, DNS lookups, TCP checks and the Center
  endpoint probes. Targets are limited to private address ranges and the Center's endpoints, on a fixed list of
  ports plus known app ports.
- **Network → Connectivity test** → **Pair connectivity test**: choose a source server, a destination server and
  a port, then **Run test**. It dials the destination's private IPv4. A failure between servers in different VPCs is
  expected unless peering exists. The test proves a route; it never creates one.

## 4. Gateway routing

A gateway is an enrolled server running Nginx that proxies chosen domains to backend servers over their private
addresses. Its routing config lives on that host, so it keeps serving while the Center is down.

1. **Designate a gateway**: **Network → Gateways** → **Designate a gateway**, pick the server, **Create gateway**.
2. **Add routes**: **+ Add route**, enter the domain, its mode and one or more backends (server and port; the
   address defaults to the server's private IPv4), then **Add route**.

   | Mode    | DNS points at                  | Use                              |
   | ------- | ------------------------------ | -------------------------------- |
   | Direct  | the app server                 | no gateway config                |
   | Hybrid  | the app server (gateway ready) | shadow tests and staged moves    |
   | Gateway | the gateway (changed by you)   | traffic goes through the gateway |

3. **Create change plan**. pPanel renders one file per domain under `/etc/nginx/ppanel-gateway/` and validates it
   with `nginx -t`.
4. **Run shadow test**. An agent sends real requests with a Host/SNI override to the gateway's private address and
   to the current direct origin, and compares status and body hash. No DNS is involved. Before apply, the
   "via gateway" side reflects the config already live; run the test again after apply for a real comparison.
5. **Approve** (production gateways only): a second person approves the exact plan hash with 2FA. The hash covers
   the routes, rendered files and shadow results.
6. **Apply plan** (2FA on production). It is applied as an Nginx revision with postchecks and automatic revert. Use
   **Roll back** to undo an applied plan.
7. **Change DNS yourself.** The **Cutover checklist** lists the records to change, TTL advice, verification
   commands and **Rollback steps** (point DNS back; the direct origin keeps serving). pPanel never edits DNS.

> **Warning** The Gateway is a single instance. A Gateway outage is an outage for every domain routed through it.
> Keep critical domains on Direct routing.

## Common errors

| Symptom                           | Meaning and fix                                                                                                                                                                          |
| --------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 422 `PRIVATE_PATH_UNVERIFIED`     | No healthy private probe in 5 min; check the private endpoint and the VPC. With `details.reason: no_private_listener` the Center has no private gateway listener (see the warning above) |
| 403 `CONNECTION_PATH_NOT_ALLOWED` | The agent used a path its policy forbids; expected right after a policy change                                                                                                           |
| 422 `PROVIDER_AUTH_FAILED`        | The token is wrong or revoked; add a new integration                                                                                                                                     |
| 422 `INVENTORY_SERVER_UNRESOLVED` | A row matches no server, or more than one; fix the hostname or use the server ID                                                                                                         |
| 422 `NO_PRIVATE_ADDRESS`          | The gateway or target has no known private IPv4; sync or import inventory                                                                                                                |
| 422 `DIAGNOSE_TARGET_NOT_ALLOWED` | The diagnostic target or port is outside the allowed set                                                                                                                                 |
| 409 `ROUTE_DOMAIN_TAKEN`          | The domain is already routed by a gateway                                                                                                                                                |
| 422 `GATEWAY_TOO_MANY_ROUTES`     | A gateway holds at most 19 routes                                                                                                                                                        |
| 409 `SHADOW_TEST_REQUIRED`        | Run the shadow test before approving                                                                                                                                                     |
| Shadow test does not match        | Gateway and origin differ (status or body); fix the route before applying                                                                                                                |
| Plan **failed** after apply       | The Nginx postcheck failed and the revision reverted; see the revision output                                                                                                            |

## Limitations

- Verified in a lab only, with containers standing in for VPCs and a simulated DigitalOcean API.
- At most 19 routes per gateway. Removed domains become comment-only stub files.
- HTTPS termination on the gateway needs certificate issuance, which is not available in this release.
- Single Center and single Gateway; no high availability.

## API

Paths are relative to `/api/v1`.

```http
PATCH /servers/:id                          If-Match: <version>   X-Step-Up (production)   { "connectionPolicy": "private_only" }
POST  /provider-integrations                X-Step-Up: <token>   { "provider": "digitalocean", "name": "do", "token": "…" }
POST  /provider-integrations/:id/sync
POST  /network/inventory                    { "rows": [ … ] }
GET   /network/topology
POST  /servers/:id/network-diagnostics
POST  /network/connectivity-tests           { "fromServerId": "…", "toServerId": "…", "port": 5432 }
POST  /gateways                             { "serverId": "…", "name": "edge-1" }
POST  /gateways/:id/routes                  { "domain": "shop.example.com", "mode": "hybrid", "backends": [{ "serverId": "…", "port": 80 }] }
POST  /gateways/:id/plans
POST  /gateway-plans/:id/shadow-test
POST  /gateway-plans/:id/approve            X-Step-Up: <token>   { "planHash": "…" }
POST  /gateway-plans/:id/apply              X-Step-Up (production)
POST  /gateway-plans/:id/rollback
```
