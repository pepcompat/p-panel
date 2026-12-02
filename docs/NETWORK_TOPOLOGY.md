# pPanel — Network Topology

Status: v1 baseline (2026-11-17), updated for 0.9.0-rc.4. Brief §13.1, design §10.2. **No production network change is planned or authorized.**

## 1. Planes — keep them separate

| Plane                    | Path                                                                                                        | Direction                  | Notes                          |
| ------------------------ | ----------------------------------------------------------------------------------------------------------- | -------------------------- | ------------------------------ |
| **Management (control)** | Agent → Center agent gateway `:4443` (mTLS) ; Agent → Center HTTPS `:443` (enrollment only, Caddy → API)    | **outbound from host**     | no listener on managed hosts   |
| **Operator UI/API**      | Browser → Caddy `:443` → web `:3100` / API `:4000` (dev: direct to `:3100` / `:4000`)                       | inbound to Center          |                                |
| **Application traffic**  | Clients → existing Nginx on each host (Direct) **or** → optional pPanel Gateway → backends (Gateway/Hybrid) | inbound to hosts / Gateway | never through the Center       |
| **Human SSH (P10)**      | Browser → WebSocket → Center SSH gateway → host `sshd`                                                      | Center → host              | separate from management plane |

## 2. Center vs optional Gateway

```mermaid
flowchart TB
  subgraph Public
    U[Users / clients]
    OP[Operators]
  end
  subgraph CenterHost[Center host]
    PROXY[Caddy :443] --> WEB[web :3100] & API[api :4000]
    API --- GW4443[agent gateway :4443]
    API --- PG[(Postgres)]
  end
  subgraph GatewayHost[Optional dedicated Gateway droplet - P9]
    PX[reverse proxy - static routing config]
  end
  subgraph VPC[Private network - VPC membership UNVERIFIED]
    N1[node A: nginx + agent]
    N2[node B: nginx + agent]
  end
  OP --> PROXY
  U -- Direct mode --> N1 & N2
  U -- Gateway / Hybrid mode --> PX --> N1 & N2
  N1 & N2 -- outbound mTLS --> GW4443
```

- **Center = control plane only.** Its outage stops management (UI, deploys, jobs) but **not workloads**:
  hosts keep serving via their own Nginx (Direct) or via the Gateway, whose routing config is
  stateless/local and does not query the Center per request (brief §13.1).
- **Gateway is a separate process on a separate (recommended) droplet** — a single ingress and
  therefore a potential outage point (risk R-05). HA is **not** claimed without a working failover design (P14-T2).
  Verified in P14 (`docs/evidence/2026-12-01/certification/p14-faults.json`): with the Gateway paused, its routed
  domain fails and Direct-mode origins keep serving.
- Per-domain mode: **Direct** (existing, default), **Gateway** (opt-in), **Hybrid**. Cutover requires
  shadow test via Host/SNI override, TLS readiness, backend health, DNS change by the operator, and a
  rollback plan. No zero-downtime promise for DNS cutover.

## 3. DigitalOcean VPC — what is and is not known

| Fact                                   | Status                   | Evidence                                                                              |
| -------------------------------------- | ------------------------ | ------------------------------------------------------------------------------------- |
| Droplets are in the same region        | user-stated              | not independently verified                                                            |
| Droplets have private IPv4 addresses   | user-stated              | not independently verified                                                            |
| Private IPs ping each other            | user-stated              | ping result reported by user                                                          |
| Droplets share one VPC (same VPC UUID) | **UNVERIFIED — BLOCKED** | **ping ≠ same VPC**: reachability can also come from VPC peering or other routing     |
| VPC UUID(s), peering, routes           | **UNVERIFIED — BLOCKED** | requires read-only DO API token (droplet:read, vpc:read) or a user-supplied inventory |

**P9 status:** pPanel now records VPC membership only from a **read-only DigitalOcean integration**
(`/provider-integrations`, GET-only client, token AES-256-GCM) or a **user-supplied inventory**
(`POST /network/inventory`). Agent metadata (droplet id, region, interface IPs) is used to match droplets
to servers but never sets a VPC. `GET /network/topology` reports `VPC_UNKNOWN`,
`SAME_REGION_DIFFERENT_VPC`, `PRIVATE_IP_CONFLICT`, `PROVIDER_STALE` and `INVENTORY_MISMATCH`. Real VPC UUIDs
for the production droplets are still **BLOCKED** until a read-only DO token or an inventory is supplied;
the logic is verified in the lab against a fake DO API (P9-T1).

## 4. Connection policy (per server)

`auto | private_preferred | private_only | public_preferred | public_only` (API_CONTRACTS §3).

- `private_only` **fails closed**: if the private path is down, no fallback to public (P9-T2). The
  agent never dials a public endpoint, and the Center answers 403 `CONNECTION_PATH_NOT_ALLOWED` on a listener
  whose path the policy forbids. Paths are decided by the listener a request arrives on, never by a client
  claim.
- **Listeners in the release vs the lab.** The release compose (`infra/release/compose.yml`) runs **one**
  gateway listener on `:4443`, labelled `public`, and publishes only that port
  (`PPANEL_GATEWAY_BIND:4443`). `PPANEL_PRIVATE_GATEWAY_URL` (for example `https://10.0.0.5:4443`) advertises
  the private address of that **same** listener to agents (`env.template`); keep `PPANEL_GATEWAY_BIND` covering
  that address. Separate labelled listeners (`PPANEL_GATEWAY_LISTENERS=public=0.0.0.0:4443,private=0.0.0.0:4444`)
  are a lab/dev option used by the P9 lab (`infra/lab/README.md`); the release compose does not pass that
  variable. Consequence for the release: the Center labels every agent request `public`, whichever address the
  agent dialled, so `auto`, `private_preferred`, `public_preferred` and `public_only` behave as expected, but
  `private_only` would make the Center refuse that server's traffic (403 on everything except the probe) and the
  server goes offline until the policy is changed back. Do not use `private_only` on a release install.
- Agents probe every advertised endpoint every 60 s (`GET /agent/v1/ping`) and report path health;
  switching to `private_only` needs a healthy private probe in the last 5 min.
- Any fallback private→public is audited and must be allowed by policy (brief §15.2).
- Editing endpoint metadata in pPanel **never** edits netplan, interfaces, routes or public IPs.

## 5. Ports

| Port  | Service            | Bind (dev)                                  | Prod exposure                                                        |
| ----- | ------------------ | ------------------------------------------- | -------------------------------------------------------------------- |
| 3100  | web                | localhost                                   | not published; reached through Caddy                                 |
| 4000  | API                | localhost                                   | not published; reached through Caddy (`/api/*`)                      |
| 443   | Caddy (web + API)  | —                                           | the only HTTPS entry: UI, `/api/*` (incl. enrollment), `/mcp`        |
| 4443  | agent mTLS gateway | localhost (+`host.docker.internal` for lab) | published directly (`PPANEL_GATEWAY_BIND`); public and private paths |
| 4444  | agent mTLS gateway | lab only: via `lab-center-private`          | not in the release (`PPANEL_GATEWAY_LISTENERS`, lab/dev only)        |
| 55432 | Postgres           | 127.0.0.1                                   | `127.0.0.1` only (`PPANEL_DB_LOCAL_PORT`), never public              |
| 56379 | Redis (dev only)   | 127.0.0.1                                   | not part of the release                                              |
| —     | managed hosts      | —                                           | **no pPanel inbound port**                                           |

## 6. Lab mapping

The base lab (`infra/compose/lab.yml`) uses one bridge network `ppanel-lab-net`; nodes reach the Center on
the Mac via `host.docker.internal`. Profile `p9` adds two internal bridges standing in for VPCs
(`ppanel-lab-vpc-a` 10.110.0.0/24, `ppanel-lab-vpc-b` 10.120.0.0/24, same "region" `lab1`), a forwarder
`lab-center-private` to the private listener, `lab-do-fake` (fake DO API + metadata) and `lab-gateway`.
`scripts/lab/p9-net.sh up|down|cut|restore` attaches the existing nodes without recreating them. Docker
bridges are a lab substitute: they do not model DO peering, cloud firewalls or real link-local metadata.

## 7. Rollback

No production routing change is made by pPanel. Gateway plans (P9-05) are applied as Nginx revisions on
the gateway host only, after a shadow test with Host/SNI override; pPanel never edits DNS. Rollback: revert DNS to previous
records (operator-owned), keep Direct-mode Nginx untouched during shadow testing, and keep Gateway
routing config versioned so a previous version can be re-applied without the Center.
