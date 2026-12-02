---
title: Network and ports
description: Which ports the Center and agents use, which way connections go, and how to restrict the agent gateway.
section: Installation
order: 40
---

pPanel keeps management traffic one-way: managed servers dial the Center, and nothing listens on the
servers for pPanel. This page lists every port and shows how to lock down the agent gateway.

## Ports on the Center

| Port        | Direction     | Who connects                                                      | Notes                                                                                                            |
| ----------- | ------------- | ----------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| 443/tcp+udp | inbound       | browsers, API clients, AI clients (MCP), agents during enrollment | Caddy terminates TLS. `/api/*` goes to the API, `/mcp*` to the MCP server (when enabled), the rest to the web UI |
| 80/tcp      | inbound       | ACME HTTP-01 challenge, redirect to 443                           | not needed with `--tls internal`                                                                                 |
| 4443/tcp    | inbound       | managed servers only                                              | agent gateway, mutual TLS end to end                                                                             |
| 55432/tcp   | loopback only | `backup-center.sh`, `upgrade.sh`                                  | PostgreSQL, published on `127.0.0.1` only                                                                        |

Internal ports (API 4000, web 3100, MCP 4200) are never published. `/internal/*` is never proxied.

## Ports on managed servers

None for pPanel. The agent makes outbound connections only:

| From → to                   | Port     | Purpose                                                                         |
| --------------------------- | -------- | ------------------------------------------------------------------------------- |
| server → Center             | 443/tcp  | one-time enrollment (`/api/v1/agent/enroll`)                                    |
| server → Center             | 4443/tcp | heartbeats, jobs, logs, certificate renewal (mutual TLS)                        |
| server → GitHub or a mirror | 443/tcp  | downloading `install-agent.sh` and the agent binary at install and upgrade time |

Your applications keep their own ports, for example 80 and 443 for Nginx. Application traffic never goes
through the Center.

## Outbound from the Center

| To                                        | Why                                                                     |
| ----------------------------------------- | ----------------------------------------------------------------------- |
| `github.com`, `ghcr.io`                   | release downloads and image pulls (install and upgrade), unless offline |
| ACME CA                                   | certificate issuance and renewal with `--tls <email>`                   |
| SMTP relay, Telegram, webhooks            | alert notifications you configure                                       |
| managed servers, SSH port (22 by default) | browser SSH terminal sessions through the Center SSH gateway            |
| Git hosts, registries                     | builds and deployments (limited by the allowlists in `.env`)            |

## Restrict the agent gateway

Port 4443 only needs to be reachable from your managed servers. Two ways to restrict it:

### Option 1: publish it on a private address

If the Center and servers share a private network (VPC, WireGuard), install with a private gateway name
and bind address so 4443 is not on the public interface at all:

```bash
sudo bash get-ppanel.sh --domain panel.example.com --tls ops@example.com \
  --gateway-host panel-gw.internal.example.com --gateway-bind 10.20.0.5
```

You can set the same later with `PPANEL_GATEWAY_HOST` and `PPANEL_GATEWAY_BIND` in `/opt/ppanel/.env`.

### Option 2: firewall it

Docker publishes container ports through its own iptables chains, so plain `ufw` rules do **not** apply to
them. Use the `DOCKER-USER` chain:

```bash
# allow 4443 only from the managed servers' network, drop the rest
sudo iptables -I DOCKER-USER -p tcp --dport 4443 ! -s 10.20.0.0/16 -j DROP
```

Persist the rule with `iptables-persistent` or your configuration management.

> **Warning** Never put a proxy or load balancer that terminates TLS in front of port 4443. The agent
> and the Center authenticate each other with mutual TLS. TCP passthrough is fine.

## Proxies in front of the Center

The API trusts `X-Forwarded-For` from the bundled Caddy proxy only. Do not publish port 4000 and do not put
another HTTP proxy in front of the stack without adjusting that, or client IPs (used for rate limits and
audit) will be wrong.

## Private management path

Servers can prefer, or be restricted to, a private path to the Center. Set `PPANEL_PRIVATE_GATEWAY_URL` in
`.env` (for example `https://10.20.0.5:4443`, the same listener reached over the private network) and make
sure `PPANEL_GATEWAY_BIND` covers that address. Each server's **connection policy** then decides which path
it uses. A server set to Private-only fails closed: if the private path is down, it goes offline instead
of falling back to the public path. See [Network and Gateway](/docs/network-gateway).

## Firewall policies on servers

If you manage server firewalls with pPanel, fill `PPANEL_CENTER_SOURCE_CIDRS` and
`PPANEL_CENTER_DEST_CIDRS` in `.env` first. pPanel uses them to refuse rules that would cut the Center or
SSH path. See [Firewall](/docs/firewall).

## Check connectivity

From a managed server:

```bash
curl -fsS https://panel.example.com/api/v1/health
nc -vz panel.example.com 4443
```

The first command returns a JSON envelope with `"status":"ok"`. The second should report the port as open.

## Related pages

- [Requirements](/docs/requirements)
- [Install options](/docs/install-options)
- [Enroll servers](/docs/enroll-servers)
- [Security](/docs/security)
