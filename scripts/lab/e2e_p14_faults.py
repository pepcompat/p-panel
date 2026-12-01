#!/usr/bin/env python3
"""pPanel P14-05 / P14-T1 / P14-T2 fault-injection E2E (docs/P14_CERTIFICATION_CONTRACT.md §2). LAB ONLY.

ONE Center (apps/api/dist/main.js) with the P9 (public + private listeners), P5 (Prometheus/Loki), P10/P11 (SSH lab
endpoints, firewall CIDRs) and P13 (MCP) environments, the real apps/mcp server and real Go agents. A small managed
fleet is built first, then every fault of the contract table is injected and its EXPECTED behaviour asserted:

  fleet        node-a: legacy static.example.lab discovered, imported and ADOPTED (managed nginx site, direct);
               node-b: managed routing + a container app (direct origin); lab-gateway (production): a hybrid route
               static.example.lab -> node-a, plan validated, shadow-tested, approved by a second person, applied.
  center-down  (T1) Center stopped: the direct site, the gateway route and the managed container keep serving; the
               agents stay up, queue (log buffer) and reconnect; lines produced during the outage are delivered.
  agent-down   (T1) all three agents stopped: node-b goes stale -> offline; every workload keeps serving (direct +
               gateway); a server_offline alert fires; agents back -> online, incident resolved.
  redelivery   a container.restart leased by a partitioned agent identity is never re-executed: lease expires,
               late ack/result 409, real agent back -> no delivery, container not restarted; the same
               Idempotency-Key twice -> one deployment.
  gateway-down (T2) lab-gateway paused: the gateway-routed domain fails while the direct origins keep serving;
               recorded as an OUTAGE in the evidence (the Gateway is a single point of failure; no HA is claimed).
  mcp-revoke   a queued MCP deployment + its job, then the client is revoked: 401 on the next tool call and no new
               token; deployment + job cancelled (CANCELLED_BY_REVOCATION); the agent never runs it.
  host-key     lab-node-s host keys regenerated (p10-ssh.sh rekey): the session closes 4409 SSH_HOST_KEY_MISMATCH
               before any authentication.
  firewall     a default-drop policy without Center SSH -> 422 LOCKOUT_SSH, nothing queued, table unchanged; an apply
               followed by a simulated disconnect (p11-fw.sh cut node-f1) -> the host watchdog restores the previous
               table at the deadline -> target rolled_back.
  storage-full lab-node-d (agent chrooted into a 48 MiB tmpfs) filled to > 90 %: deployment preflight refuses with
               DISK_LOW, the deployment fails with no job and nothing applied; space freed -> preflight passes again.

Prereqs: dev compose up + prisma migrate deploy; scripts/lab/up.sh + scripts/lab/images.sh;
`pnpm --filter @ppanel/api build` + `pnpm --filter @ppanel/mcp build`. Nothing on :4000/:4443/:4444/:4200. The script
brings up p9, p10, p11, observability and lab-node-d (profile p14) when they are down; it removes lab-node-d at the end
and leaves the other profiles up (certify.sh takes them down).
Run: python3 -I scripts/lab/e2e_p14_faults.py [--out docs/evidence/<date>/certification/p14-faults.json]
"""
import json
import os
import re
import sys
import time
import urllib.parse
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _p14 as L  # noqa: E402

S = L.Suite("faults", "docs/P14_CERTIFICATION_CONTRACT.md §2 P14-05 + P14-T1 + P14-T2")
ctx = {}
SERVICE_SECRET = "ppmss_" + L.secrets.token_hex(24)
L.SENSITIVE.append(SERVICE_SECRET)
DOMAIN = "static.example.lab"
GW_IP = "10.110.0.20"
NODE_A_VPC = "10.110.0.11"
COMPOSE = ["docker", "compose", "-p", "ppanel-lab", "-f", os.path.join(L.ROOT, "infra/compose/lab.yml")]
GW_CFG = "/etc/ppanel-agent/config.yaml"
FW_CFG = "/etc/ppanel-agent/config.yaml"


# ---------------------------------------------------------------- probes

def direct_a():
    return L.site(L.NODE_A, DOMAIN)[0]


def via_gateway():
    """The gateway-routed domain as a client on vpc-a sees it (request to the gateway's address)."""
    out = L.dx(L.NODE_A, f"curl -s -m 4 -o /dev/null -w '%{{http_code}}' -H 'Host: {DOMAIN}' http://{GW_IP}/",
               check=False)
    return out.strip() or "000"


def direct_b():
    return L.site(L.NODE_B, ctx["web_domain"])[0]


def sample_sites(n=6, every=3.0):
    rows = []
    for _ in range(n):
        rows.append({"t": L.iso(), "direct-node-a": direct_a(), "gateway-route": via_gateway(),
                     "direct-node-b": direct_b()})
        time.sleep(every)
    return rows


def all_200(rows, keys):
    return all(r[k] == "200" for r in rows for k in keys)


# ---------------------------------------------------------------- setup

def setup():
    for c in (L.NODE_A, L.NODE_B, "ppanel-lab-dind", "ppanel-lab-registry"):
        if not L.running(c):
            raise SystemExit(f"{c} not running: scripts/lab/up.sh first")
    L.require_builds("apps/api/dist/main.js", "apps/mcp/dist/main.js", ".lab/images.env")
    L.require_free_ports(4000, 4443, 4444, 4200)
    L.p9_up()
    L.p10_up()
    L.p11_up()
    L.observability_up()
    env_bin = dict(os.environ, PPANEL_AGENT_BIN_DIR=os.environ.get("PPANEL_AGENT_BIN_DIR") or (
        os.path.join(L.ROOT, "apps/agent/bin") if os.path.isdir(os.path.join(L.ROOT, "apps/agent/bin"))
        else os.path.join(L.ROOT, ".lab/agent-bin")))
    L.sh(*COMPOSE, "--profile", "p14", "up", "-d", "--no-deps", "--force-recreate", "--wait", "--wait-timeout", "90",
         "lab-node-d", env=env_bin, timeout=180)
    S.cleanups.append(lambda: L.sh(*COMPOSE, "--profile", "p14", "rm", "-sf", "lab-node-d", check=False, env=env_bin))
    removed = L.node_b_reset()
    L.dx(L.GW, "if [ -e /etc/nginx/conf.d/ppanel-gateway.conf ] || [ -d /etc/nginx/ppanel-gateway ]; then "
               "rm -rf /etc/nginx/ppanel-gateway /etc/nginx/conf.d/ppanel-gateway.conf && nginx -s reload; fi")
    L.ssh_reset_target(L.NODE_S)
    L.reset_node_firewalls([L.Agent(L.F1, FW_CFG), L.Agent(L.F2, FW_CFG)])
    env = L.center_env(
        PPANEL_SSH_LAB_ENDPOINTS="127.0.0.1:52222,127.0.0.1:52231,127.0.0.1:52232",
        PPANEL_CENTER_SOURCE_CIDRS=f"{L.labnet_gateway()}/32",
        PPANEL_CENTER_DEST_CIDRS=f"{L.center_dest(L.F1)}/32",
        PPANEL_FIREWALL_SWEEP_INTERVAL_MS="2000",
        PPANEL_MCP_RESOURCE_URL=L.MCP_URL, PPANEL_MCP_SERVICE_SECRET=SERVICE_SECRET,
        **L.P9_ENV, **L.OBS_ENV)
    boot = L.start_center("faults", env, ports=(4443, 4444))
    L.start_mcp("faults", SERVICE_SECRET)
    admin = L.owner()
    op = L.ops_admin(admin, "faults-operator")
    approver = L.ops_admin(admin, "faults-approver")
    owner = L.make_user(admin, "faults-ai-owner", [{"roleKey": "platform_owner", "scopeType": "global"}])
    retired = L.retire_servers(admin, op, ("p14-faults-",))
    gws = L.retire_gateways(admin)
    _, ps = L.call("GET", "/firewall/policies?limit=100", admin, expect=200)
    for p in L.data_list(ps):
        if p["name"].startswith("p14-faults-") and not p.get("archivedAt"):
            L.call("POST", f"/firewall/policies/{p['id']}/archive", op, {}, expect=(200, 409, 422))
    ctx.update(admin=admin, op=op, approver=approver, owner=owner, img=L.images(), env=env)
    S.meta["center"] = {"env": sorted(k for k in env if k.startswith("PPANEL_")), "bootSec": boot}
    S.step("setup: Center (public + private listeners, observability, SSH/firewall lab env, MCP AS) + MCP server up; "
           "operator, approver, AI owner with TOTP; lab targets reset; lab-node-d (storage-full node) up", True,
           retiredServers=retired, removedGateways=gws, removedManagedContainers=removed, vmDiskPct=L.vm_disk_pct())


# ---------------------------------------------------------------- managed fleet

def fleet():
    admin, op, approver, img = ctx["admin"], ctx["op"], ctx["approver"], ctx["img"]
    aa, ab, ag = L.Agent(L.NODE_A), L.Agent(L.NODE_B), L.Agent(L.GW, GW_CFG)
    S.cleanups += [aa.stop, ab.stop, ag.stop]
    sa = aa.enroll(admin, f"p14-faults-node-a-{L.TAG}", "uat")
    sb = ab.enroll(admin, f"p14-faults-node-b-{L.TAG}", "uat")
    sg = ag.enroll(admin, f"p14-faults-gateway-{L.TAG}", "production")
    for sid in (sa, sb, sg):
        L.wait_online(admin, sid)
    ctx.update(sa=sa, sb=sb, sg=sg, agents={"node-a": aa, "node-b": ab, "gateway": ag})

    # node-a: legacy site discovered -> imported -> adopted (managed by pPanel from now on)
    _, sc = L.call("POST", f"/servers/{sa}/discovery-scans", admin, {}, expect=202)
    scan = L.poll_get(f"/discovery-scans/{sc['data']['scanId']}", admin, lambda d: d["status"] != "running", 120)
    _, f = L.call("GET", f"/discovery-scans/{scan['id']}/findings?limit=100", admin, expect=200)
    target = next(x for x in L.data_list(f) if x["kind"] == "nginx_server" and DOMAIN in x.get("domains", []))
    _, im = L.call("POST", f"/discovery-scans/{scan['id']}/import", admin,
                   {"findingIds": [target["id"]], "mode": "observed"}, expect=201)
    app = im["data"]["applications"][0]
    cur = L.get(f"/applications/{app['id']}", admin)
    _, ad = L.call("POST", f"/applications/{app['id']}/ownership", admin,
                   {"toMode": "adopted", "reason": "P14 faults: managed site", "acknowledgeReasons": True},
                   {"If-Match": str(cur["version"])}, expect=200)

    # node-b: managed routing + container app
    mr = L.enable_managed_routing(admin, approver, sb)
    name = f"p14faults-web-{L.TAG}"
    ctx["web_domain"] = f"{name}.lab.test"
    _, a = L.call("POST", "/applications", admin, {"serverId": sb, "name": name, "environment": "uat",
                                                   "domains": [ctx["web_domain"]], "containerPort": 8080,
                                                   "healthcheck": {"path": "/healthz"}}, expect=201)
    ctx["web_app"], ctx["web_name"] = a["data"]["id"], name
    d1 = L.deploy(admin, ctx["web_app"], img["PPANEL_LAB_IMAGE_WEB_V1"])

    # gateway (production): hybrid route -> node-a; plan -> validate -> shadow -> approve -> apply
    _, g = L.call("POST", "/gateways", admin, {"serverId": sg, "name": f"p14-gw-{L.TAG}"}, expect=201)
    gid = g["data"]["id"]
    L.call("POST", f"/gateways/{gid}/routes", admin,
           {"domain": DOMAIN, "mode": "hybrid", "backends": [{"serverId": sa, "address": NODE_A_VPC, "port": 80}],
            "healthPath": "/"}, expect=201)
    _, pl = L.call("POST", f"/gateways/{gid}/plans", admin, expect=201)
    pid = pl["data"]["id"]
    L.poll_get(f"/gateway-plans/{pid}", admin, lambda p: p["status"] in ("validated", "failed"), 180, 3)
    L.call("POST", f"/gateway-plans/{pid}/shadow-test", admin, {}, expect=202)
    p2 = L.poll_get(f"/gateway-plans/{pid}", admin,
                    lambda p: p["status"] in ("awaiting_approval", "shadow_tested", "failed"), 180, 3)
    L.call("POST", f"/gateway-plans/{pid}/approve", approver, {"planHash": p2["planHash"]}, expect=200, step_up=True)
    L.call("POST", f"/gateway-plans/{pid}/apply", approver, None, expect=202, step_up=True)
    p3 = L.poll_get(f"/gateway-plans/{pid}", admin, lambda p: p["status"] in ("applied", "failed"), 240, 3)
    ctx.update(gateway_id=gid, plan_id=pid)
    rows = sample_sites(2, 1)
    S.step("fleet: node-a static.example.lab adopted (managed); node-b managed container app serving; lab-gateway "
           "(production) route static.example.lab -> node-a applied after a second person's approval; all three "
           "answer 200",
           ad["data"]["ownershipMode"] == "adopted" and mr["enabled"] and d1["status"] == "succeeded"
           and p3["status"] == "applied" and all_200(rows, ("direct-node-a", "gateway-route", "direct-node-b")),
           servers={"node-a": sa, "node-b": sb, "gateway": sg}, gatewayPlan=p3["status"], deploy=d1["status"],
           sites=rows[-1])


# ---------------------------------------------------------------- Center down (T1)

def center_down():
    admin = ctx["admin"]
    sids = {"node-a": ctx["sa"], "node-b": ctx["sb"], "gateway": ctx["sg"]}
    marker = f"p14outage{L.TAG}"
    L.stop_center()
    t_stop = time.time()
    time.sleep(10)
    L.dx(L.NODE_A, f"for i in $(seq 1 60); do curl -s -o /dev/null -H 'Host: {DOMAIN}' "
                   f"http://127.0.0.1/{marker}-$i; done")
    rows = sample_sites(8, 3)
    alive = {k: a.alive() for k, a in ctx["agents"].items()}
    center_gone = not L.listening(4000) and not L.listening(4443)
    S.step("P14-T1 Center stopped: the managed direct site (node-a), the gateway route and the managed container "
           "(node-b) keep serving 200; every agent process stays up",
           center_gone and all_200(rows, ("direct-node-a", "gateway-route", "direct-node-b")) and all(alive.values()),
           outageSec=round(time.time() - t_stop), samples=rows, agentsAlive=alive)
    t_restart = time.time()
    boot = L.start_center("faults", ctx["env"], ports=(4443, 4444))
    admin.login()

    def back():
        out = {}
        for k, sid in sids.items():
            s = L.server(admin, sid)
            hb = s.get("lastHeartbeatAt")
            if s["status"] != "online" or not hb or parse_ts(hb) < t_restart:
                return None
            out[k] = round(parse_ts(hb) - t_restart, 1)
        return out
    reconnect = L.poll(back, 180, 2, "agents reconnected after the Center restart")

    def delivered():
        q = urllib.parse.urlencode({"serverId": sids["node-a"], "source": "nginx_access", "q": marker,
                                    "limit": 500})
        st, r = L.call("GET", f"/logs/query?{q}", admin)
        n = len(L.data_list(r)) if st == 200 else 0
        return n if n >= 60 else None
    got = L.poll(delivered, 240, 5, "log lines produced during the outage delivered")
    S.step("P14-05 Center down -> agents queue and reconnect: every agent heartbeats again after the restart; the 60 "
           "access-log lines produced during the outage were buffered and delivered to Loki",
           bool(reconnect) and got >= 60, bootSec=boot, firstHeartbeatAfterRestartSec=reconnect, delivered=got)


def parse_ts(s):
    import datetime
    return datetime.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


# ---------------------------------------------------------------- agents down (T1 + agent offline)

def agents_down():
    admin, sb = ctx["admin"], ctx["sb"]
    _, rule = L.call("POST", "/alert-rules", admin, {"name": f"p14-faults node-b offline {L.TAG}",
                                                     "kind": "server_offline", "scopeType": "server", "scopeId": sb,
                                                     "severity": "critical", "forSec": 90, "channelIds": []},
                     expect=201)
    rid = rule["data"]["id"]
    for a in ctx["agents"].values():
        a.stop()
    t0 = time.time()
    seen, rows = [], []

    def status_walk():
        s = L.server(admin, sb)["status"]
        if not seen or seen[-1][1] != s:
            seen.append((round(time.time() - t0), s))
        rows.append({"t": L.iso(), "direct-node-a": direct_a(), "gateway-route": via_gateway(),
                     "direct-node-b": direct_b()})
        return s == "offline"
    L.poll(status_walk, 200, 5, "node-b offline")
    cname = (L.get(f"/applications/{ctx['web_app']}", admin).get("container") or {}).get("containerName")
    running = L.sh(*L.DIND, "inspect", "-f", "{{.State.Running}}", cname, check=False) if cname else ""

    def firing():
        _, r = L.call("GET", "/incidents?status=firing", admin, expect=200)
        return next((i for i in L.data_list(r) if i.get("ruleId") == rid), None)
    inc = L.poll(firing, 180, 5, "server_offline incident firing")
    S.step("P14-05 agent offline: node-b goes stale -> offline; workloads keep running (managed container running, "
           "direct + gateway sites 200 throughout - P14-T1 with every agent stopped); a server_offline alert fires",
           [s for _, s in seen][:1] == ["online"] and "stale" in [s for _, s in seen] and seen[-1][1] == "offline"
           and running == "true" and all_200(rows, ("direct-node-a", "gateway-route", "direct-node-b"))
           and inc is not None,
           statusTransitions=seen, samples=len(rows), lastSample=rows[-1], containerRunning=running,
           incident={"id": inc and inc["id"], "status": inc and inc["status"]}, firedAfterSec=round(time.time() - t0))
    for a in ctx["agents"].values():
        a.start()
    for sid in (ctx["sa"], sb, ctx["sg"]):
        L.wait_online(admin, sid, 150)
    done = L.poll_get(f"/incidents/{inc['id']}", admin, lambda d: d["status"] == "resolved", 300, 5)
    S.step("P14-05 agent offline recovery: agents restarted -> online; the incident auto-resolves",
           done["status"] == "resolved", timeline=[e.get("type") for e in done.get("timeline") or []])


# ---------------------------------------------------------------- job redelivery

def redelivery():
    admin, sb, ab = ctx["admin"], ctx["sb"], ctx["agents"]["node-b"]
    cname = (L.get(f"/applications/{ctx['web_app']}", admin).get("container") or {}).get("containerName")

    def cstate():
        return L.sh(*L.DIND, "inspect", "-f", "{{.State.StartedAt}} {{.RestartCount}} {{.State.Status}}", cname,
                    check=False)
    ab.stop()
    fake = L.FakeAgent(L.NODE_B)
    S.cleanups.append(fake.wipe)
    before = cstate()
    _, rs = L.call("POST", f"/applications/{ctx['web_app']}/restart", admin, expect=202)
    jid = rs["data"]["jobId"]
    g = fake.lease(jid)
    leased = L.job_get(admin, sb, jid)["status"]
    t0 = time.time()
    jx = L.poll(lambda: (lambda j: j if j["status"] != "leased" else None)(L.job_get(admin, sb, jid)), 180, 2,
                "lease expiry")
    st_ack, ack = fake.req("POST", f"/agent/v1/tasks/{jid}/ack", {"leaseToken": (g or {}).get("leaseToken")})
    st_res, res = fake.req("POST", f"/agent/v1/tasks/{jid}/result", {"leaseToken": (g or {}).get("leaseToken"),
                                                                     "status": "succeeded", "output": {"late": True}})
    ab.start()
    L.wait_online(admin, sb, 150)
    time.sleep(40)  # more than one long-poll cycle after the reconnect
    after = cstate()
    lines = L.dx(L.NODE_B, f"grep -F '{jid}' /var/log/ppanel-agent.log | tail -3 || true", check=False)
    final = L.job_get(admin, sb, jid)
    S.step("P14-05 job redelivery: a container.restart leased by a partitioned agent is never executed twice - lease "
           "expires, late ack/result 409, the real agent never receives it, the container was not restarted",
           g is not None and leased == "leased" and jx["status"] == "expired" and st_ack == 409 and st_res == 409
           and final["status"] == "expired" and not lines and before == after,
           jobId=jid, expiredAfterSec=round(time.time() - t0), lateAck=(st_ack, L.err(ack)),
           lateResult=(st_res, L.err(res)), containerBefore=before, containerAfter=after, agentLogLines=lines)

    key = f"p14-idem-{L.TAG}"
    _, before_l = L.call("GET", f"/applications/{ctx['web_app']}/deployments", admin, expect=200)
    body = {"image": ctx["img"]["PPANEL_LAB_IMAGE_WEB_V2"]}
    s1, r1 = L.call("POST", f"/applications/{ctx['web_app']}/deployments", admin, body, {"Idempotency-Key": key})
    s2, r2 = L.call("POST", f"/applications/{ctx['web_app']}/deployments", admin, body, {"Idempotency-Key": key})
    d1 = ((r1.get("data") or {}).get("deployment") or {}).get("id")
    d2 = ((r2.get("data") or {}).get("deployment") or {}).get("id")
    if d1:
        L.poll_get(f"/deployments/{d1}", admin, lambda x: x["status"] in L.DEPLOY_DONE, 300)
    _, after_l = L.call("GET", f"/applications/{ctx['web_app']}/deployments", admin, expect=200)
    n0 = before_l.get("paginate", {}).get("total", len(L.data_list(before_l)))
    n1 = after_l.get("paginate", {}).get("total", len(L.data_list(after_l)))
    S.step("P14-05 idempotency: the same Idempotency-Key twice -> one deployment (the replay returns the first)",
           s1 in (200, 202) and s2 in (200, 202) and d1 and d1 == d2 and n1 == n0 + 1,
           first=(s1, d1), replay=(s2, d2), created=n1 - n0)


# ---------------------------------------------------------------- gateway down (T2)

def gateway_down():
    base = sample_sites(2, 1)
    L.sh("docker", "pause", L.GW)
    t0 = time.time()
    try:
        rows = sample_sites(8, 3)
    finally:
        L.sh("docker", "unpause", L.GW, check=False)
    t1 = time.time()
    back = L.poll(lambda: via_gateway() == "200", 60, 1, "gateway route back after unpause")
    t_back = time.time()
    failed = sum(1 for r in rows if r["gateway-route"] != "200")
    outage = {"type": "outage", "component": "gateway (lab-gateway, single instance)", "domain": DOMAIN,
              "start": L.iso(t0), "end": L.iso(t_back), "durationSec": round(t_back - t0, 1),
              "injectedSec": round(t1 - t0, 1), "gatewayRequests": len(rows), "gatewayFailed": failed,
              "directOriginAvailability": "100%" if all_200(rows, ("direct-node-a", "direct-node-b")) else "degraded",
              "haClaimed": False,
              "note": "P14-T2: the Gateway is a single point of failure for gateway-routed domains; no HA is claimed "
                      "(docs/NETWORK_TOPOLOGY.md). Direct origins are unaffected."}
    S.meta.setdefault("outages", []).append(outage)
    S.step("P14-T2 gateway unavailable (lab-gateway paused): the gateway-routed domain FAILS while both direct "
           "origins keep serving 200; recorded as an outage (no HA claimed); route serves again after recovery",
           all_200(base, ("gateway-route",)) and failed == len(rows)
           and all_200(rows, ("direct-node-a", "direct-node-b")) and back,
           outage=outage, samples=rows)


# ---------------------------------------------------------------- MCP revoke

def mcp_revoke():
    admin, owner, sb, img = ctx["admin"], ctx["owner"], ctx["sb"], ctx["img"]
    ab = ctx["agents"]["node-b"]
    name = f"p14faults-mcp-{L.TAG}"
    _, a = L.call("POST", "/applications", admin, {"serverId": sb, "name": name, "environment": "uat",
                                                   "domains": [f"{name}.lab.test"], "containerPort": 8080,
                                                   "healthcheck": {"path": "/healthz"}}, expect=201)
    app = a["data"]["id"]
    c = L.make_mcp_client(owner, "p14-faults-revoke", ["fleet:read", "deploy:read", "deploy:uat", "jobs:read"],
                          ["uat"])
    L.mcp_policy(owner, c, "uat")
    tok, _, _ = L.cc_token(c, " ".join(c["scopes"]))
    sess, st0 = L.mcp_session(tok)
    st_read, _, _ = L.mcp_call(tok, sess, "w3_servers_list", {"limit": 5})
    L.poll(lambda: L.server(admin, sb).get("lastHeartbeatAt") and
           time.time() - parse_ts(L.server(admin, sb)["lastHeartbeatAt"]) < 8, 30, 1, "fresh node-b heartbeat")
    ab.stop()  # the agent is gone, its last heartbeat is still fresh: the job is created but never leased
    st_c, pc, _ = L.mcp_call(tok, sess, "w3_deployment_create",
                             {"applicationId": app, "image": img["PPANEL_LAB_IMAGE_WEB_V1"],
                              "reason": "P14 revoke: queued job", "idempotencyKey": f"p14-revoke-{L.TAG}"}, rid=9)
    created = L.tool_result(pc)
    dep_id = created.get("resourceId")
    dep = L.poll_get(f"/deployments/{dep_id}", admin,
                     lambda d: any(s.get("jobId") for s in d.get("steps") or []) or d["status"] in L.DEPLOY_DONE,
                     60, 1) if dep_id else {}
    job_ids = [s["jobId"] for s in dep.get("steps") or [] if s.get("jobId")]
    jobs_before = [L.job_get(admin, sb, j)["status"] for j in job_ids]
    _, rv = L.call("POST", f"/mcp/clients/{c['id']}/revoke", owner, {}, expect=(200, 201), step_up=True)
    st_next, _, h_next = L.mcp_call(tok, sess, "w3_servers_list", {"limit": 5}, rid=11)
    new_tok, st_new, p_new = L.cc_token(c, " ".join(c["scopes"]))
    dep2 = L.get(f"/deployments/{dep_id}", admin) if dep_id else {}
    jobs_after = [L.job_get(admin, sb, j) for j in job_ids]
    ab.start()
    L.wait_online(admin, sb, 150)
    time.sleep(30)
    leftover = L.sh(*L.DIND, "ps", "-aq", "--filter", f"label=ppanel.app={name}", check=False)
    jobs_final = [L.job_get(admin, sb, j)["status"] for j in job_ids]
    S.step("P14-05 revoked MCP client: a queued deployment + job exist; after the revoke the next tool call on the "
           "live token is 401 and no new token is issued; the deployment and its job are cancelled "
           "(CANCELLED_BY_REVOCATION) and never run when the agent is back",
           st0 == 200 and st_read == 200 and st_c == 200 and dep_id and job_ids and set(jobs_before) <= {"queued"}
           and dep_id in ((rv.get("data") or {}).get("cancelledDeployments") or [])
           and st_next == 401 and new_tok is None and dep2.get("status") == "cancelled"
           and all(j["status"] == "cancelled" for j in jobs_after) and set(jobs_final) == {"cancelled"}
           and not leftover,
           created=created.get("status"), deployment=dep_id, jobsBefore=jobs_before,
           revoke=(rv.get("data") or {}).get("cancelledDeployments"), nextCall=st_next,
           www=h_next.get("www-authenticate"), newToken=(st_new, p_new.get("error")),
           deploymentAfter=(dep2.get("status"), (dep2.get("error") or {}).get("code")),
           jobsAfter=[(j["status"], (j.get("error") or {}).get("code")) for j in jobs_after],
           jobsFinal=jobs_final, containers=leftover)


# ---------------------------------------------------------------- host-key mismatch

def host_key():
    admin, op = ctx["admin"], ctx["op"]
    ag = L.Agent(L.NODE_S, "/etc/ppanel-agent/config.yaml")
    S.cleanups.append(ag.stop)
    sid = ag.enroll(admin, f"p14-faults-node-s-{L.TAG}", "uat")
    L.wait_online(admin, sid)
    eng = L.make_user(admin, "faults-engineer", [{"roleKey": "ops_admin", "scopeType": "server", "scopeId": sid}])
    L.call("PUT", f"/servers/{sid}/ssh/endpoints", op,
           [{"path": "public", "host": "127.0.0.1", "port": 52222, "allowedUsers": [L.SSH_USER]}], expect=200)
    L.ssh_credential(admin, op, sid, f"p14-faults-{L.TAG}")
    old = L.host_fps()
    L.ssh_scan_and_trust(op, sid, old)
    _, g = L.ssh_grant(eng, sid, "p14 faults baseline")
    _, s = L.ssh_session(eng, g["data"]["id"])
    ok = L.ws_run(s["data"], [{"waitMessage": "ready"}, {"text": {"type": "close"}}, {"waitClose": 10000}])
    L.sh(os.path.join(L.LAB, "p10-ssh.sh"), "rekey")
    new = L.host_fps()
    time.sleep(2)  # let sshd flush the baseline session's log lines
    auth_re = r"publickey|Accepted|Failed|authenticating user|Invalid user|Postponed"

    def auth_lines():
        out = L.sh("sh", "-c", f"docker logs {L.NODE_S} 2>&1", check=False)
        return [x for x in out.splitlines() if re.search(auth_re, x)]
    auth_before = len(auth_lines())
    _, g2 = L.ssh_grant(eng, sid, "p14 faults host key changed")
    _, s2 = L.ssh_session(eng, g2["data"]["id"])
    r = L.ws_run(s2["data"], [{"waitClose": 25000}], timeout_ms=30000)
    time.sleep(2)
    auth = auth_lines()[auth_before:]  # only lines written during the mismatching connection
    em = L.ws_msg(r, "error") or {}
    closing = (L.ws_msg(r, "closing") or {}).get("reason")
    S.step("P14-05 host-key mismatch: after `p10-ssh.sh rekey` the session is refused with 4409 "
           "SSH_HOST_KEY_MISMATCH before any authentication attempt (a baseline session worked before)",
           L.ws_msg(ok, "ready") is not None and not (old & new) and r.get("closeCode") == 4409
           and (em.get("code") == "SSH_HOST_KEY_MISMATCH" or closing == "host_key_mismatch") and not auth,
           baseline=L.ws_summary(ok)["closeCode"], ws=L.ws_summary(r), sshdAuthLines=auth[:3])


# ---------------------------------------------------------------- firewall lockout + watchdog

def firewall():
    admin, op = ctx["admin"], ctx["op"]
    a1 = L.Agent(L.F1, FW_CFG)
    S.cleanups.append(a1.stop)
    S.cleanups.append(lambda: L.sh(os.path.join(L.LAB, "p11-fw.sh"), "restore", "node-f1", check=False))
    s1 = a1.enroll(admin, f"p14-faults-node-f1-{L.TAG}", "uat")
    L.wait_online(admin, s1)
    L.call("PUT", f"/servers/{s1}/ssh/endpoints", op,
           [{"path": "public", "host": "127.0.0.1", "port": 52231, "allowedUsers": [L.SSH_USER]}], expect=200)

    def detected():
        v = L.get(f"/firewall/servers/{s1}", admin)
        return v if (v.get("backend") or {}).get("kind") == "nftables" and v.get("observation") else None
    try:
        L.poll(detected, 90, 3, "f1 nftables detected")
    except SystemExit:
        L.call("POST", f"/firewall/servers/{s1}/inspect", op, {}, expect=202)
        L.poll(detected, 90, 3, "f1 nftables detected after inspect")

    pid1, vdrop = L.fw_policy(op, f"p14-faults-lockout-{L.TAG}", [L.FW_WEB], L.FW_DROP_IN)
    a = L.fw_assign(op, pid1, "server", s1)
    table0, jobs0 = L.nft_table(L.F1), L.fw_jobs(s1)
    _, val = L.call("POST", "/firewall/validate", op, {"policyId": pid1, "versionId": vdrop["id"], "serverIds": [s1]},
                    expect=200)
    st, r = L.fw_rollout(op, pid1, vdrop["id"])
    codes = L.fw_lockout_codes(r)
    S.step("P14-05 firewall lockout blocked by the validator: inbound default drop without SSH from the Center -> "
           "422 LOCKOUT_SSH (validate shows it too); no firewall job queued; `inet ppanel` unchanged",
           st == 422 and "LOCKOUT_SSH" in codes and "LOCKOUT_SSH" in json.dumps(val.get("data") or {})
           and L.fw_jobs(s1) == jobs0 and L.nft_table(L.F1) == table0, status=st, codes=sorted(codes))
    L.call("DELETE", f"/firewall/assignments/{a}", op, expect=(200, 204))

    pid2, v1 = L.fw_policy(op, f"p14-faults-f1-{L.TAG}", [L.fw_ssh_rule("22,52231"), L.FW_WEB], L.FW_DROP_IN)
    L.fw_assign(op, pid2, "server", s1)
    _, cr = L.fw_rollout(op, pid2, v1["id"], expect=201)
    L.fw_start(op, cr["data"]["id"], cr["data"].get("requiredAcknowledgements"))
    fin = L.fw_wait(op, cr["data"]["id"], ("completed", "partially_applied", "failed", "restored"))
    base = L.nft_table(L.F1)
    marker = {"id": "p14-marker", "direction": "in", "action": "allow", "protocol": "tcp", "ports": "8443"}
    v2 = L.fw_version(op, pid2, [L.fw_ssh_rule("22,52231"), L.FW_WEB, marker], L.FW_DROP_IN)
    _, cr2 = L.fw_rollout(op, pid2, v2["id"], expect=201, rollback_after=30)
    rid = cr2["data"]["id"]
    L.fw_start(op, rid, cr2["data"].get("requiredAcknowledgements"))
    tv = L.poll(lambda: (lambda x: x if x and x.get("status") in ("verifying", "committed", "rolled_back", "failed")
                         else None)(L.fw_target(L.fw_get(op, rid), s1)), 120, 0.3, "target past applying")
    L.sh(os.path.join(L.LAB, "p11-fw.sh"), "cut", "node-f1")
    t_cut = time.time()
    applied = L.nft_rule_ids(L.F1)
    try:
        restored = L.poll(lambda: L.nft_table(L.F1) == base, 70, 2, "watchdog restore")
    except SystemExit:
        restored = False
    after_s = round(time.time() - t_cut, 1)
    oc = L.fw_outcome(L.F1, tv.get("applyId")) if tv.get("applyId") else None
    L.sh(os.path.join(L.LAB, "p11-fw.sh"), "restore", "node-f1")
    fin2 = L.fw_wait(op, rid, ("completed", "partially_applied", "failed", "restored"), 240)
    t2 = L.fw_target(fin2, s1)
    S.step("P14-05 firewall: on a simulated disconnect right after apply (p11-fw.sh cut node-f1) nothing confirms; "
           "the host watchdog restores the previous `inet ppanel` at the deadline; the agent reports rolled_back",
           fin["status"] == "completed" and tv.get("status") == "verifying" and "p14-marker" in applied and restored
           and (oc or {}).get("status") == "rolled_back" and (t2 or {}).get("status") == "rolled_back",
           firstApply=fin["status"], targetAtCut=L.fw_tsum(tv), appliedRules=applied, restoredAfterSec=after_s,
           outcome=oc, rollout=fin2["status"], target=L.fw_tsum(t2))


# ---------------------------------------------------------------- storage full

def storage_full():
    admin, op = ctx["admin"], ctx["op"]
    root = "/p14root"
    L.dx(L.NODE_D, f"rm -rf {root}/* && mkdir -p {root}/etc {root}/tmp {root}/var/lib/ppanel-agent {root}/var/log && "
                   f"cp /opt/ppanel-agent/ppanel-agent-linux-arm64 {root}/ppanel-agent && "
                   f"cp /etc/hosts /etc/resolv.conf /etc/os-release {root}/etc/ && "
                   f"(cp /etc/nsswitch.conf /etc/hostname /etc/machine-id {root}/etc/ 2>/dev/null; true)")
    ag = L.Agent(L.NODE_D, chroot=root)
    S.cleanups.append(ag.stop)
    sid = ag.enroll(admin, f"p14-faults-node-d-{L.TAG}", "uat")
    L.wait_online(admin, sid)
    name = f"p14faults-disk-{L.TAG}"
    _, a = L.call("POST", "/applications", admin, {"serverId": sid, "name": name, "environment": "uat",
                                                   "domains": [f"{name}.lab.test"], "containerPort": 8080,
                                                   "healthcheck": {"path": "/healthz"}}, expect=201)
    app = a["data"]["id"]
    image = ctx["img"]["PPANEL_LAB_IMAGE_WEB_V1"]

    def disk_check():
        _, pf = L.call("POST", f"/applications/{app}/deployments/preflight", admin, {"image": image}, expect=200)
        return next((c for c in pf["data"]["checks"] if c["check"] == "disk"), {}), pf["data"]["checks"]

    L.poll(lambda: (L.server(admin, sid).get("metrics") or {}).get("diskPct") is not None, 90, 3, "disk metric")
    before, _ = disk_check()
    free_kb = int(L.dx(L.NODE_D, f"df -k {root} | tail -1 | awk '{{print $4}}'"))
    L.dx(L.NODE_D, f"dd if=/dev/zero of={root}/filler bs=1024 count={max(free_kb - 1536, 0)} 2>/dev/null; sync; true")
    df = L.dx(L.NODE_D, f"df -k {root} | tail -1")
    t_full = time.time()
    srv = L.poll(lambda: (lambda s: s if ((s.get("metrics") or {}).get("diskPct") or 0) >= 90
                          and L.parse_ts_safe(s["metrics"]["sampledAt"]) > t_full else None)(L.server(admin, sid)),
                 120, 3, "heartbeat with diskPct >= 90")
    jobs0 = L.psql(f"select count(*) from jobs where server_id = '{sid}'")
    after, checks = disk_check()
    st, d = L.call("POST", f"/applications/{app}/deployments", admin, {"image": image},
                   {"Idempotency-Key": str(uuid.uuid4())})
    dep = (d.get("data") or {}).get("deployment") or {}
    dep = L.get(f"/deployments/{dep['id']}", admin) if dep.get("id") else {}
    jobs1 = L.psql(f"select count(*) from jobs where server_id = '{sid}'")
    dep_disk = next((c for c in dep.get("preflight") or [] if c.get("check") == "disk"), {})
    managed = L.dx(L.NODE_D, "ls /etc/nginx/ppanel-managed /etc/nginx/conf.d/ppanel-managed.conf 2>/dev/null || true",
                   check=False)
    S.step("P14-05 storage full (node-d root fs > 90 %): preflight refuses with DISK_LOW; the deployment fails at "
           "preflight with no job and nothing applied on the node (no managed route, no container)",
           before.get("ok") is True and after.get("ok") is False and after.get("code") == "DISK_LOW"
           and st in (200, 202, 409, 422) and dep.get("status") == "failed" and dep_disk.get("code") == "DISK_LOW"
           and not [s for s in dep.get("steps") or [] if s.get("jobId")] and jobs0 == jobs1 and not managed,
           df=df, diskPct=(srv.get("metrics") or {}).get("diskPct"), preflightBefore=before, preflightAfter=after,
           failingChecks=[c.get("code") for c in checks if not c.get("ok")], deployment=dep.get("status"),
           deploymentError=(dep.get("error") or {}).get("code"), jobsBefore=jobs0, jobsAfter=jobs1)
    L.dx(L.NODE_D, f"rm -f {root}/filler")
    t_free = time.time()
    L.poll(lambda: (lambda s: s if ((s.get("metrics") or {}).get("diskPct") or 100) < 90
                    and L.parse_ts_safe(s["metrics"]["sampledAt"]) > t_free else None)(L.server(admin, sid)),
           120, 3, "heartbeat with diskPct < 90")
    again, _ = disk_check()
    S.step("P14-05 storage freed: the next heartbeat reports the space and the disk preflight passes again",
           again.get("ok") is True, preflight=again)


def main(_):
    S.section("setup", setup)
    S.section("fleet", fleet, needs=("setup",), blocked_steps=["fleet: managed sites + gateway route"])
    S.section("center-down", center_down, needs=("fleet",),
              blocked_steps=["P14-T1 Center down: managed sites keep serving", "P14-05 Center down: reconnect"])
    S.section("agents-down", agents_down, needs=("fleet",),
              blocked_steps=["P14-05 agent offline (+ P14-T1 agent stopped)"])
    S.section("redelivery", redelivery, needs=("fleet",), blocked_steps=["P14-05 job redelivery / idempotency"])
    S.section("gateway-down", gateway_down, needs=("fleet",), blocked_steps=["P14-T2 gateway unavailable"])
    S.section("mcp-revoke", mcp_revoke, needs=("fleet",), blocked_steps=["P14-05 revoked MCP client"])
    S.section("host-key", host_key, needs=("setup",), blocked_steps=["P14-05 host-key mismatch"])
    S.section("firewall", firewall, needs=("setup",), blocked_steps=["P14-05 firewall lockout + watchdog"])
    S.section("storage-full", storage_full, needs=("setup",), blocked_steps=["P14-05 storage full"])


if __name__ == "__main__":
    L.run(S, main)
