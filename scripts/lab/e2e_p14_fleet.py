#!/usr/bin/env python3
"""pPanel P14-03 integrated fleet E2E (docs/P14_CERTIFICATION_CONTRACT.md §2). LAB ONLY.

ONE Center (apps/api/dist/main.js) started with the P9 (public :4443 + private :4444 listeners), P5 (Prometheus,
Loki) and P6 (backup report token, fast scheduler) environments; real Go agents on ppanel-lab-node-a/-b:

  1. enroll node-a and node-b over the PRIVATE path (P9 forwarder lab-center-private:4444, connection policy
     private_preferred): active path private, the agent's TCP session is to :4444;
  2. legacy Nginx discovery on node-a (read-only: config + master PID unchanged) + import as Observe (P3);
  3. a managed container deploy on node-b to UAT (no approval), then production (server flipped to production):
     awaiting_approval -> the creator cannot approve -> a second person approves with step-up -> deployed (P4);
  4. the production app's container logs are searchable (Loki through GET /logs/query) and a metric is visible
     (GET /metrics/series app `up` + server `cpu` from Prometheus) (P5);
  5. backup policy on node-b -> run -> uploaded -> restore_test verification -> restore_verified (P6).

Prereqs: dev compose up + prisma migrate deploy; scripts/lab/up.sh + scripts/lab/images.sh +
scripts/lab/backup-images.sh; `pnpm --filter @ppanel/api build`. Nothing on :4000/:4443/:4444. The script brings
up p9 (scripts/lab/p9-net.sh up) and observability (scripts/observability/up.sh) when they are down and leaves them
up (certify.sh takes profiles down).
Run: python3 -I scripts/lab/e2e_p14_fleet.py [--out docs/evidence/<date>/certification/p14-fleet.json]
"""
import json
import os
import sys
import time
import urllib.parse
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _p14 as L  # noqa: E402

S = L.Suite("fleet", "docs/P14_CERTIFICATION_CONTRACT.md §2 P14-03")
ctx = {}
REPORT_TOKEN = L.secrets.token_hex(24)
L.SENSITIVE.append(REPORT_TOKEN)


def setup():
    for c in (L.NODE_A, L.NODE_B, "ppanel-lab-dind", "ppanel-lab-registry", "ppanel-lab-backup"):
        if not L.running(c):
            raise SystemExit(f"{c} not running: scripts/lab/up.sh first")
    L.require_builds("apps/api/dist/main.js", ".lab/images.env", ".lab/backup.env")
    L.require_free_ports(4000, 4443, 4444)
    L.p9_up()
    L.observability_up()
    for n in ("node-a", "node-b"):  # idempotent: an existing repo answers "config file already exists"
        L.sh(os.path.join(L.ROOT, "scripts/backup/maintenance.sh"), "--lab", "init", n, check=False, timeout=300)
    removed = L.node_b_reset()
    env = L.center_env(PPANEL_BACKUP_REPORT_TOKEN=REPORT_TOKEN, PPANEL_BACKUP_SCHEDULER_INTERVAL_MS="5000",
                       **L.P9_ENV, **L.OBS_ENV)
    boot = L.start_center("fleet", env, ports=(4443, 4444))
    admin = L.owner()
    op = L.ops_admin(admin, "fleet-operator")
    approver = L.ops_admin(admin, "fleet-approver")
    retired = L.retire_servers(admin, op, ("p14-fleet-",))
    ctx.update(admin=admin, op=op, approver=approver, img=L.images())
    S.meta["center"] = {"env": sorted(k for k in env if k.startswith("PPANEL_")), "bootSec": boot}
    S.step("setup: Center up (listeners public :4443 + private :4444, Prometheus/Loki, backups); operator + "
           "approver with TOTP; node-b cleaned", True, retiredServers=retired, removedManagedContainers=removed,
           vmDiskPct=L.vm_disk_pct())


def enroll_private():
    admin = ctx["admin"]
    a = L.Agent(L.NODE_A)
    b = L.Agent(L.NODE_B)
    S.cleanups += [a.stop, b.stop]
    sa = a.enroll(admin, f"p14-fleet-node-a-{L.TAG}", "uat")
    sb = b.enroll(admin, f"p14-fleet-node-b-{L.TAG}", "uat")
    ctx.update(sa=sa, sb=sb, agent_a=a, agent_b=b)
    for sid in (sa, sb):
        L.wait_online(admin, sid)
    cj = json.loads(L.dx(L.NODE_A, "cat /var/lib/ppanel-agent/connection.json"))
    for sid in (sa, sb):
        L.call("PATCH", f"/servers/{sid}", admin, {"connectionPolicy": "private_preferred"}, expect=200)

    def private(sid):
        s = L.server(admin, sid)
        c = s.get("connection") or {}
        eps = {e["path"]: e for e in c.get("endpoints", [])}
        return s if (s.get("connectionPolicy") == "private_preferred" and c.get("activePath") == "private"
                     and eps.get("private", {}).get("ok")) else None

    srv = {k: L.poll(lambda: private(v), 240, 5, f"{k} on the private path") for k, v in (("node-a", sa),
                                                                                        ("node-b", sb))}
    socks = {}
    for k, c in (("node-a", L.NODE_A), ("node-b", L.NODE_B)):
        socks[k] = L.poll(lambda: L.dx(c, "ss -Htn state established '( dport = :4444 )'", check=False), 90, 3,
                          f"{k} TCP session to :4444")
    S.step("P14-03.1 node-a + node-b enrolled; enrollment advertised public + private endpoints; policy "
           "private_preferred -> active path private; the agents' TCP sessions go to lab-center-private:4444",
           sorted(e["path"] for e in cj["endpoints"]) == ["private", "public"]
           and all(srv[k]["connection"]["activePath"] == "private" for k in srv)
           and all(":4444" in v for v in socks.values()),
           servers={"node-a": sa, "node-b": sb},
           connection={k: {"activePath": v["connection"]["activePath"], "policy": v["connectionPolicy"]}
                       for k, v in srv.items()},
           tcpTo4444={k: " ".join(v.split()[3:5]) for k, v in socks.items()})


def nginx_state():
    return {"configHash": L.dx(L.NODE_A, "find /etc/nginx -type f -o -type l | sort | xargs sha256sum 2>/dev/null | "
                                         "sha256sum | cut -c1-16"),
            "masterPid": L.dx(L.NODE_A, "cat /run/nginx.pid")}


def discovery():
    admin, sa = ctx["admin"], ctx["sa"]
    base = nginx_state()
    _, sc = L.call("POST", f"/servers/{sa}/discovery-scans", admin, {}, expect=202)
    scan = L.poll_get(f"/discovery-scans/{sc['data']['scanId']}", admin, lambda d: d["status"] != "running", 120)
    after = nginx_state()
    _, f = L.call("GET", f"/discovery-scans/{scan['id']}/findings?limit=100", admin, expect=200)
    target = next((x for x in L.data_list(f) if x["kind"] == "nginx_server"
                   and "static.example.lab" in x.get("domains", [])), None)
    S.step("P14-03.2 legacy Nginx discovery over the private path: scan completed, static.example.lab found, "
           "nginx config + master PID unchanged",
           scan["status"] == "completed" and target is not None and after == base,
           summary=scan.get("summary"), before=base, after=after)
    _, im = L.call("POST", f"/discovery-scans/{scan['id']}/import", admin,
                   {"findingIds": [target["id"]], "mode": "observed"}, expect=201)
    app = im["data"]["applications"][0]
    code, _ = L.site(L.NODE_A, "static.example.lab")
    S.step("P14-03.2 import as Observe: application ownershipMode observed; host unchanged; site still 200",
           app["ownershipMode"] == "observed" and nginx_state() == base and code == "200",
           appId=app["id"], site=code)


def deploys():
    admin, approver, sb, img = ctx["admin"], ctx["approver"], ctx["sb"], ctx["img"]
    mr = L.enable_managed_routing(admin, approver, sb)
    uat_name = f"p14fleet-uat-{L.TAG}"
    _, a = L.call("POST", "/applications", admin, {"serverId": sb, "name": uat_name, "environment": "uat",
                                                   "domains": [f"{uat_name}.lab.test"], "containerPort": 8080,
                                                   "healthcheck": {"path": "/healthz"}}, expect=201)
    d1 = L.deploy(admin, a["data"]["id"], img["PPANEL_LAB_IMAGE_WEB_V1"])
    code, body = L.site(L.NODE_B, f"{uat_name}.lab.test")
    S.step("P14-03.3 UAT: managed routing on node-b; container deploy (no approval) -> succeeded, route serves v1",
           mr["enabled"] and d1["status"] == "succeeded" and not (d1.get("approval") or {}).get("required")
           and "v1" in body,
           deployment=d1["id"], status=d1["status"], site=(code, body[:40]))

    L.set_env(ctx["op"], sb, "production")
    prod_name = f"p14fleet-prod-{L.TAG}"
    domain = f"{prod_name}.lab.test"
    # envecho prints its (plain, non-secret here) APP_SECRET env at boot: a known container log line for step 4
    marker = f"p14fleet-marker-{L.TAG}"
    _, p = L.call("POST", "/applications", admin, {"serverId": sb, "name": prod_name, "environment": "production",
                                                   "domains": [domain], "containerPort": 8080,
                                                   "healthcheck": {"path": "/healthz"},
                                                   "env": {"APP_SECRET": marker}}, expect=201)
    prod_app = p["data"]["id"]
    d2 = L.deploy(admin, prod_app, img["PPANEL_LAB_IMAGE_ENVECHO"], reason="P14 fleet production")
    st_self, p_self = L.call("POST", f"/deployments/{d2['id']}/approve", admin, {"planHash": d2.get("planHash")})
    st_ok, _ = L.call("POST", f"/deployments/{d2['id']}/approve", approver, {"planHash": d2.get("planHash")},
                      step_up=True)
    d3 = L.poll_get(f"/deployments/{d2['id']}", admin, lambda x: x["status"] in L.DEPLOY_DONE, 300)
    code, body = L.site(L.NODE_B, domain)
    S.step("P14-03.3 production: deployment awaiting_approval; creator cannot approve (403); second person approves "
           "with step-up -> succeeded with the approved digest, route serves it",
           d2["status"] == "awaiting_approval" and st_self == 403 and st_ok in (200, 202)
           and d3["status"] == "succeeded" and d3["image"] == d2["image"] and "envecho" in body,
           created=d2["status"], creatorApprove=(st_self, L.err(p_self)), approve=st_ok, final=d3["status"],
           site=(code, body[:40]))
    ctx.update(prod_app=prod_app, prod_domain=domain, marker=marker)


def observability():
    admin, app, sb = ctx["admin"], ctx["prod_app"], ctx["sb"]
    marker = ctx["marker"]

    def found():
        q = urllib.parse.urlencode({"appId": app, "source": "container", "q": marker, "limit": 50})
        st, r = L.call("GET", f"/logs/query?{q}", admin)
        return L.data_list(r) if st == 200 and L.data_list(r) else None

    entries = L.poll(found, 180, 5, "container log line in Loki (GET /logs/query)")
    S.step("P14-03.4 the production app's container logs are searchable: its boot line with the marker found via "
           "GET /logs/query (appId, source=container)",
           any(marker in (e.get("line") or "") for e in entries) and all(e.get("appId") == app for e in entries),
           entries=len(entries), sample=(entries[0].get("line") or "")[:120])

    def series(scope, sid, metric):
        st, r = L.call("GET", f"/metrics/series?scope={scope}&id={sid}&metric={metric}&range=1h", admin)
        pts = [p for p in ((r.get("data") or {}).get("points") or []) if p[1] is not None]
        return (r["data"], pts) if st == 200 and pts else None

    app_up = L.poll(lambda: series("app", app, "up"), 240, 10, "app `up` series from Prometheus")
    cpu = L.poll(lambda: series("server", sb, "cpu"), 180, 10, "server cpu series from Prometheus")
    S.step("P14-03.4 a metric is visible: app `up` and server `cpu` series with real points (Prometheus scrape of "
           "the Center)", app_up[1][-1][1] in (1, 1.0, "1") and len(cpu[1]) > 0,
           appUpLast=app_up[1][-1], appUpPoints=len(app_up[1]), cpuPoints=len(cpu[1]), unit=cpu[0].get("unit"))


def backups():
    admin, sb = ctx["admin"], ctx["sb"]
    bk = L.env_file(os.path.join(L.ROOT, ".lab/backup.env"))
    cr = L.env_file(os.path.join(L.ROOT, ".lab/backup/servers/node-b.env"))
    L.SENSITIVE.extend([cr["PPANEL_LAB_BK_REST_PASSWORD"], cr["PPANEL_LAB_BK_REPO_PASSWORD"]])
    L.poll_get(f"/servers/{sb}", admin, lambda d: "backup" in d.get("capabilities", []), 60)
    _, repo = L.call("POST", "/backup-repositories", admin,
                     {"name": f"p14-fleet-{L.TAG}", "kind": "rest",
                      "baseUrl": bk.get("PPANEL_LAB_BACKUP_REPO_BASE", "http://lab-backup:8000")}, expect=201)
    rid = repo["data"]["id"]
    L.call("PUT", f"/backup-repositories/{rid}/servers/{sb}", admin,
           {"restUser": cr["PPANEL_LAB_BK_USER"], "restPassword": cr["PPANEL_LAB_BK_REST_PASSWORD"],
            "repoPassword": cr["PPANEL_LAB_BK_REPO_PASSWORD"]}, expect=(200, 201))
    L.call("POST", f"/backup-repositories/{rid}/servers/{sb}/initialized", admin, {"initialized": True},
           expect=(200, 201))
    data_dir = f"/var/lib/p14-fleet-{L.TAG}"
    L.dx(L.NODE_B, f"mkdir -p {data_dir}/sub && for i in $(seq 1 12); do head -c $((i*700)) /dev/urandom > "
                   f"{data_dir}/f$i.bin; done && echo p14 > {data_dir}/sub/note.txt")
    S.cleanups.append(lambda: L.dx(L.NODE_B, f"rm -rf {data_dir}", check=False))
    _, pol = L.call("POST", "/backup-policies", admin, {
        "name": f"p14-fleet-{L.TAG}", "serverId": sb, "repositoryId": rid,
        "targets": [{"type": "paths", "paths": [data_dir]}],
        "schedule": {"cron": "0 3 * * *", "timezone": "UTC"}, "verify": {"afterBackup": "none"}}, expect=201)
    _, r = L.call("POST", f"/backup-policies/{pol['data']['id']}/run", admin, None,
                  {"Idempotency-Key": str(uuid.uuid4())}, expect=(200, 202))
    run = L.poll_get(f"/backup-runs/{r['data']['run']['id']}", admin,
                     lambda d: d["status"] in ("uploaded", "failed", "expired", "cancelled"), 600, 3)
    S.step("P14-03.5 backup policy (paths) on node-b -> run -> uploaded with a snapshot; verification honestly none",
           run["status"] == "uploaded" and bool(run.get("snapshots")) and run.get("verification") == "none",
           run=run["id"], status=run["status"], error=run.get("error"), snapshots=len(run.get("snapshots") or []))
    L.call("POST", f"/backup-runs/{run['id']}/verify", admin, {"level": "restore_test"}, expect=202)
    v = L.poll_get(f"/backup-runs/{run['id']}", admin,
                   lambda d: d["verification"] in ("restore_verified", "verify_failed"), 600, 3)
    leak = any(s in json.dumps(v) for s in (cr["PPANEL_LAB_BK_REST_PASSWORD"], cr["PPANEL_LAB_BK_REPO_PASSWORD"]))
    S.step("P14-03.5 restore_test verification -> restore_verified; repository passwords never returned",
           v["verification"] == "restore_verified" and not leak, verification=v["verification"],
           lastVerification=v.get("lastVerification") or v.get("verificationResult"))


def main(_):
    S.section("setup", setup)
    S.section("enroll", enroll_private, needs=("setup",),
              blocked_steps=["P14-03.1 private-path enrollment"])
    S.section("discovery", discovery, needs=("enroll",), blocked_steps=["P14-03.2 discovery + import Observe"])
    S.section("deploy", deploys, needs=("enroll",), blocked_steps=["P14-03.3 UAT + production deploy"])
    S.section("observability", observability, needs=("deploy",),
              blocked_steps=["P14-03.4 logs searchable + metric visible"])
    S.section("backup", backups, needs=("enroll",), blocked_steps=["P14-03.5 backup -> restore_test"])


if __name__ == "__main__":
    L.run(S, main)
