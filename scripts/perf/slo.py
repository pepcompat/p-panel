#!/usr/bin/env python3
"""pPanel P14-06 SLO measurement (LAB ONLY) against the P8 Ubuntu substitute Center (docs/SLO.md).

Runs after `scripts/lab/e2e_p8_install.py --keep-creds` (fresh 0.9.0-rc.1 install with MCP, two agents) and
measures inside the lab, through `docker exec` only (no host ports): requests go from ppanel-lab-ubuntu-node-1
through the Center's TLS proxy (https://center.ppanel.lab), database timings come from the Center's
PostgreSQL. Tokens travel to curl via stdin config (`curl -K -`), never in argv.

Measured:
  api_read_p95          key read routes, 100 sequential requests each over one keep-alive connection
  heartbeat_freshness   age of every server's last heartbeat, sampled every 2 s for 60 s (DB clock)
  job_dispatch          inventory.collect jobs: created → leased (dispatch) and created → finished
  uat_deploy            BLOCKED on the substitute (its nodes have no Docker Engine)
  backup                Center DB dump duration (backup-center.sh dump) and restore_test of that dump into a
                        scratch database (RTO of the Center database); managed-host restic backup BLOCKED here
  mcp_tools_call_p95    tools/call w3_servers_list through the proxy (one MCP session, client_credentials)
  center_restart        `docker compose restart api` → API healthy → every agent heartbeating again

Run: python3 -I scripts/perf/slo.py [--out docs/evidence/2026-12-01/certification/slo.json]
     [--upgrade-evidence docs/evidence/2026-12-01/certification/p8-upgrade.json]
     python3 -I scripts/perf/slo.py --out <slo.json> --attach-upgrade <p8-upgrade.json>   # add the rollback RTO later
Lab only. Never point it at a real Center.
"""
import importlib.util
import json
import os
import statistics
import sys
import time
import uuid

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LAB = os.path.join(ROOT, "scripts", "lab")


def _load(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(LAB, name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


P8I = _load("e2e_p8_install")
sh, api, raw, poll, totp = P8I.sh, P8I.api, P8I.raw, P8I.poll, P8I.totp
CENTER, NODES, DOMAIN, CACERT = P8I.CENTER, P8I.NODES, P8I.DOMAIN, P8I.CACERT
CC = "docker compose --project-directory /opt/ppanel -f /opt/ppanel/compose.yml --env-file /opt/ppanel/.env"
BASE = f"https://{DOMAIN}"
VIA = NODES[0]

# Targets for ONE Center (docs/SLO.md §2). Keep both files in sync.
TARGETS = {
    "api_read_p95_ms": 300,
    "heartbeat_age_p95_sec": 30,
    "job_dispatch_p95_ms": 2000,
    "job_complete_p95_ms": 10000,
    "uat_deploy_p95_sec": 180,
    "center_backup_sec": 120,
    "center_restore_test_rto_sec": 900,
    "mcp_tools_call_p95_ms": 1000,
    "center_restart_fleet_reconnected_sec": 120,
}
report = {"lab": True, "labOnly": "LAB ONLY — P8 Ubuntu substitute (containers on one Docker Desktop VM), "
          "not production hardware; numbers are indicative, see docs/SLO.md", "targets": TARGETS, "slos": {}}


def pct(values, p):
    if not values:
        return None
    s = sorted(values)
    k = max(0, min(len(s) - 1, int(round(p / 100.0 * len(s) + 0.5)) - 1))
    return s[k]


def summary(values, unit="ms", digits=1):
    if not values:
        return {"n": 0}
    return {"n": len(values), "unit": unit, "p50": round(pct(values, 50), digits), "p95": round(pct(values, 95), digits),
            "p99": round(pct(values, 99), digits), "max": round(max(values), digits),
            "mean": round(statistics.mean(values), digits)}


def verdict(value, target):
    if value is None:
        return "BLOCKED"
    return "MET" if value <= target else "MISSED"


def dx(container, cmd, check=True, timeout=900, stdin=None):
    argv = ["docker", "exec"] + (["-i"] if stdin is not None else []) + [container, "bash", "-c", cmd]
    return sh(*argv, check=check, timeout=timeout, stdin=stdin)


def sql(q):
    return dx(CENTER, f"{CC} exec -T postgres psql -U ppanel -d ppanel -At -v ON_ERROR_STOP=1", stdin=q).stdout.strip()


def dx_in(container, cmd, stdin, timeout=900):
    return sh("docker", "exec", "-i", container, "bash", "-c", cmd, stdin=stdin, timeout=timeout)


def cfg_str(v):
    return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'


def curl_batch(blocks):
    """One curl process, keep-alive across transfers; returns [(http_code, seconds)]. Config on stdin."""
    lines = []
    for i, b in enumerate(blocks):
        if i:
            lines.append("next")
        lines += [f"url = {cfg_str(b['url'])}", f"request = {cfg_str(b.get('method', 'GET'))}",
                  f"cacert = {cfg_str(CACERT)}", "silent", "show-error", 'output = "/dev/null"',
                  'write-out = "%{http_code} %{time_total}\\n"', f"header = {cfg_str('X-Request-ID: ' + str(uuid.uuid4()))}"]
        for k, v in (b.get("headers") or {}).items():
            lines.append(f"header = {cfg_str(f'{k}: {v}')}")
        if b.get("body") is not None:
            lines.append(f"header = {cfg_str('Content-Type: application/json')}")
            lines.append(f"data-binary = {cfg_str(json.dumps(b['body']))}")
    p = dx_in(VIA, "curl -K -", "\n".join(lines) + "\n")
    out = []
    for ln in p.stdout.split("\n"):
        parts = ln.split()
        if len(parts) == 2:
            out.append((int(parts[0]), float(parts[1])))
    return out


def login():
    cred = json.load(open(os.path.join(ROOT, ".lab", "p8", "owner.json")))
    time.sleep(31 - (time.time() % 30))
    _, lg = api("POST", "/auth/login", body={"email": cred["email"], "password": cred["password"]})
    d = lg.get("data") or {}
    st, mv = api("POST", "/auth/mfa/verify", body={"mfaToken": d.get("mfaToken"), "code": totp(cred["totpSecret"])})
    tok = (mv.get("data") or {}).get("accessToken")
    if not tok:
        raise SystemExit(f"login failed ({st}) — run scripts/lab/e2e_p8_install.py --keep-creds first")
    return tok, cred


def attach_upgrade(out, up_path):
    """Adds the rollback (pre-upgrade dump restore) timing of an e2e_p14_upgrade.py run to an existing slo.json."""
    rep_ = json.load(open(out))
    ev = json.load(open(up_path))
    rep_["slos"]["backup"]["rollbackRestore"] = {
        "file": os.path.relpath(up_path, ROOT), "result": ev.get("result"), "ranAt": ev.get("ranAt"),
        "rollbackSec": (ev.get("rollback") or {}).get("sec"), "upgradeSec": (ev.get("upgrade") or {}).get("sec"),
        "note": "rollback.sh = safety dump + stop + restore of the pre-upgrade dump + previous images + healthy: the "
                "Center's full database-restore RTO on the substitute"}
    with open(out, "w") as fh:
        json.dump(rep_, fh, indent=2)
        fh.write("\n")
    print("attached", up_path)


def main():
    if "--attach-upgrade" in sys.argv:
        return attach_upgrade(sys.argv[sys.argv.index("--out") + 1], sys.argv[sys.argv.index("--attach-upgrade") + 1])
    started = time.time()
    tok, cred = login()
    auth = {"Authorization": "Bearer " + tok}
    sids = cred["serverIds"]
    st, ver = api("GET", "/version")
    report["center"] = {"version": (ver.get("data") or {}).get("version"), "url": BASE,
                        "agents": len(sids), "mcp": cred.get("mcp")}
    report["commit"] = sh("git", "-C", ROOT, "rev-parse", "--short", "HEAD", check=False).stdout.strip()
    report["dirtyTree"] = bool(sh("git", "-C", ROOT, "status", "--porcelain", check=False).stdout.strip())
    report["ranAt"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    # ------------------------------------------------------------ 1. API p95 for key reads
    routes = {
        "GET /servers?limit=20": "/api/v1/servers?limit=20",
        "GET /servers/:id": f"/api/v1/servers/{sids[0]}",
        # /metrics/* is rate limited per user (60/min, 429 beyond): stay under it
        "GET /metrics/fleet": ("/api/v1/metrics/fleet", 50),
        "GET /applications?limit=20": "/api/v1/applications?limit=20",
        "GET /audit-events?limit=20": "/api/v1/audit-events?limit=20",
        "GET /servers/:id/jobs?limit=20": f"/api/v1/servers/{sids[0]}/jobs?limit=20",
    }
    per_route, all_ms, errors = {}, [], {}
    for name, path in routes.items():
        path, n = path if isinstance(path, tuple) else (path, 100)
        res = curl_batch([{"url": BASE + path, "headers": auth}] * n)
        ok = [t * 1000 for c, t in res[1:] if c == 200]  # first transfer pays the TLS handshake
        errors[name] = sum(1 for c, _ in res if c != 200)
        per_route[name] = summary(ok)
        all_ms += ok
    p95 = pct(all_ms, 95)
    report["slos"]["api_read_p95"] = {
        "target": f"p95 ≤ {TARGETS['api_read_p95_ms']} ms per key read (authenticated, through the proxy)",
        "measured": summary(all_ms), "perRoute": per_route, "non200": errors,
        "worstRouteP95": max(r["p95"] for r in per_route.values() if r.get("n")),
        "verdict": "MET" if all(r.get("n") and r["p95"] <= TARGETS["api_read_p95_ms"] for r in per_route.values())
        and not any(errors.values()) else "MISSED",
        "method": "100 sequential requests per route (50 for the rate-limited /metrics/fleet) over one keep-alive "
                  "TLS connection from a lab node (curl time_total; the handshake request is excluded)"}
    print("api_read_p95", round(p95, 1), "ms", flush=True)

    # ------------------------------------------------------------ 2. heartbeat freshness
    ages = []
    ids = ",".join(f"'{s}'" for s in sids)
    for _ in range(30):
        rows = sql(f"SELECT extract(epoch FROM now() - last_heartbeat_at) FROM servers WHERE id IN ({ids});")
        ages += [float(x) for x in rows.split() if x]
        time.sleep(2)
    hb = summary(ages, "s")
    report["slos"]["heartbeat_freshness"] = {
        "target": f"p95 heartbeat age ≤ {TARGETS['heartbeat_age_p95_sec']} s (interval 15 s; stale at 45 s, "
                  "offline at 120 s)", "measured": hb, "verdict": verdict(hb.get("p95"), TARGETS["heartbeat_age_p95_sec"]),
        "method": "now() − servers.last_heartbeat_at for every agent, every 2 s for 60 s (Center DB clock)"}
    print("heartbeat p95", hb.get("p95"), "s", flush=True)

    # ------------------------------------------------------------ 3. job dispatch latency
    jids = []
    for i in range(20):
        sid = sids[i % len(sids)]
        st, j = api("POST", f"/servers/{sid}/jobs", tok, {"type": "inventory.collect", "params": {}},
                    {"Idempotency-Key": str(uuid.uuid4())})
        jid = (j.get("data") or {}).get("jobId")
        if jid:
            jids.append(jid)
            poll(lambda: sql(f"SELECT status FROM jobs WHERE id = '{jid}';") in ("succeeded", "failed", "expired",
                                                                                 "cancelled"), 60, 0.5)
    rows = sql("SELECT extract(epoch FROM leased_at - created_at) * 1000, extract(epoch FROM finished_at - created_at) "
               "* 1000, status FROM jobs WHERE id IN (" + ",".join(f"'{j}'" for j in jids) + ");").splitlines()
    disp = [float(r.split("|")[0]) for r in rows if r.split("|")[0]]
    comp = [float(r.split("|")[1]) for r in rows if r.split("|")[1]]
    succeeded = sum(1 for r in rows if r.endswith("|succeeded"))
    report["slos"]["job_dispatch"] = {
        "target": f"p95 created → leased by the agent ≤ {TARGETS['job_dispatch_p95_ms']} ms; created → finished "
                  f"(inventory.collect) ≤ {TARGETS['job_complete_p95_ms']} ms",
        "dispatch": summary(disp), "complete": summary(comp), "jobs": len(jids), "succeeded": succeeded,
        "verdict": "MET" if (pct(disp, 95) or 1e9) <= TARGETS["job_dispatch_p95_ms"]
        and (pct(comp, 95) or 1e9) <= TARGETS["job_complete_p95_ms"] and succeeded == len(jids) == 20 else "MISSED",
        "method": "20 sequential inventory.collect jobs over both agents; jobs.leased_at/finished_at − created_at"}
    print("job dispatch p95", pct(disp, 95), "ms", flush=True)

    # ------------------------------------------------------------ 4. UAT deploy (not on this substitute)
    report["slos"]["uat_deploy"] = {
        "target": f"p95 UAT container deploy (pull cached image → healthy → switched) ≤ {TARGETS['uat_deploy_p95_sec']} s",
        "verdict": "BLOCKED",
        "reason": "the P8 Ubuntu substitute nodes run no Docker Engine (infra/lab/ubuntu/README.md), so no container "
                  "deploy can run against this Center",
        "nextAction": "measure on the P4 lab (lab-node-b + lab-dind): the deploy timing of scripts/lab/e2e_p14_fleet.py "
                      "step 3 (workstream A) or scripts/lab/e2e_p4.py; then on a real VM"}

    # ------------------------------------------------------------ 5. Center backup + restore_test RTO
    ts = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    f = f"/opt/ppanel/backups/slo-{ts}.sql.gz"
    t0 = time.time()
    p = dx(CENTER, f"PPANEL_DIR=/opt/ppanel /opt/ppanel/backup-center.sh dump {f}", check=False, timeout=900)
    dump_sec = round(time.time() - t0, 2)
    size = dx(CENTER, f"stat -c %s {f}", check=False).stdout.strip()
    t0 = time.time()
    r = dx(CENTER, f"{CC} exec -T postgres psql -U ppanel -d postgres -q -c 'DROP DATABASE IF EXISTS ppanel_restore_test' "
                   f"-c 'CREATE DATABASE ppanel_restore_test' && gzip -dc {f} | {CC} exec -T postgres psql -U ppanel "
                   "-d ppanel_restore_test -q -v ON_ERROR_STOP=1 --single-transaction >/dev/null", check=False, timeout=900)
    restore_sec = round(time.time() - t0, 2)
    q = ("SELECT (SELECT count(*) FROM servers) || ',' || (SELECT count(*) FROM users) || ',' || "
         "(SELECT count(*) FROM mcp_clients) || ',' || (SELECT max(migration_name) FROM _prisma_migrations);")
    live = sql(q)
    restored = dx(CENTER, f"{CC} exec -T postgres psql -U ppanel -d ppanel_restore_test -At", stdin=q, check=False).stdout.strip()
    dx(CENTER, f"{CC} exec -T postgres psql -U ppanel -d postgres -q -c 'DROP DATABASE IF EXISTS ppanel_restore_test'; "
               f"rm -f {f}", check=False)
    verified = r.returncode == 0 and p.returncode == 0 and restored == live
    up = {}
    up_path = sys.argv[sys.argv.index("--upgrade-evidence") + 1] if "--upgrade-evidence" in sys.argv else None
    if up_path and os.path.exists(up_path):
        ev = json.load(open(up_path))
        up = {"file": os.path.relpath(up_path, ROOT), "result": ev.get("result"),
              "rollbackSec": (ev.get("rollback") or {}).get("sec"), "upgradeSec": (ev.get("upgrade") or {}).get("sec")}
    report["slos"]["backup"] = {
        "target": f"Center DB backup ≤ {TARGETS['center_backup_sec']} s; restore_test RTO (restore + verify) ≤ "
                  f"{TARGETS['center_restore_test_rto_sec']} s",
        "centerDump": {"sec": dump_sec, "bytes": int(size or 0)},
        "centerRestoreTest": {"sec": restore_sec, "verified": verified, "liveCounts": live, "restoredCounts": restored},
        "rollbackRestore": up or None,
        "managedHostBackup": {"verdict": "BLOCKED", "reason": "the substitute nodes have no restic / rest-server",
                              "nextAction": "P6 lab (lab-backup + lab-node-a/b) timing from scripts/lab/e2e_p14_fleet.py "
                                            "step 5 (backup policy → run → restore_test) or scripts/lab/e2e_p6.py"},
        "verdict": ("MET" if verified and dump_sec <= TARGETS["center_backup_sec"]
                    and restore_sec <= TARGETS["center_restore_test_rto_sec"] else "MISSED") + " (Center DB); "
                   "managed-host backup BLOCKED",
        "method": "backup-center.sh dump (pg_dump | gzip) then restore of that file into a scratch database "
                  "ppanel_restore_test (single transaction) and row-count/schema comparison; dropped afterwards"}
    print("backup", dump_sec, "s restore_test", restore_sec, "s", verified, flush=True)

    # ------------------------------------------------------------ 6. MCP tools/call p95
    mcp = {"verdict": "BLOCKED", "reason": "MCP not enabled on this Center"}
    if cred.get("mcp"):
        time.sleep(31 - (time.time() % 30))
        _, su = api("POST", "/auth/step-up", tok, {"code": totp(cred["totpSecret"])})
        client, access, st_t = P8I.mcp_client_token(tok, (su.get("data") or {}).get("stepUpToken"),
                                                    f"slo-{uuid.uuid4().hex[:6]}")
        st_i, sid, _ = P8I.mcp_session(access) if access else (0, None, None)
        if sid:
            hdr = {**P8I.MCP_HDRS, "Authorization": "Bearer " + access, "Mcp-Session-Id": sid}
            n = 40  # stays under the default 60 calls/min/client MCP rate limit
            res = curl_batch([{"url": P8I.MCP_URL, "method": "POST", "headers": hdr,
                               "body": {"jsonrpc": "2.0", "id": i + 10, "method": "tools/call",
                                        "params": {"name": "w3_servers_list", "arguments": {}}}} for i in range(n)])
            ms = [t * 1000 for c, t in res[1:] if c == 200]
            m = summary(ms)
            mcp = {"target": f"p95 tools/call (read tool) ≤ {TARGETS['mcp_tools_call_p95_ms']} ms end to end "
                             "(MCP server → token exchange → Center API)",
                   "measured": m, "non200": sum(1 for c, _ in res if c != 200),
                   "verdict": verdict(m.get("p95"), TARGETS["mcp_tools_call_p95_ms"]) if m.get("n") else "MISSED",
                   "method": f"{n} sequential tools/call w3_servers_list in one MCP session over one keep-alive "
                             "connection; each call performs its own RFC 8693 exchange (contract §10)"}
            print("mcp tools/call p95", m.get("p95"), "ms", flush=True)
        else:
            mcp = {"verdict": "MISSED", "reason": f"no MCP session (token {st_t}, initialize {st_i})"}
    report["slos"]["mcp_tools_call_p95"] = mcp

    # ------------------------------------------------------------ 7. Center restart → fleet reconnected
    t_db = sql("SELECT to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS');")
    t0 = time.time()
    dx(CENTER, f"{CC} restart api", timeout=300)
    t_restart = time.time() - t0
    healthy = poll(lambda: (lambda r: time.time() if r[0] == 200 else None)(api("GET", "/health")), 300, 0.5)
    t_healthy = (healthy - t0) if healthy else None

    def reconnected():
        n = sql(f"SELECT count(*) FROM servers WHERE id IN ({ids}) AND last_heartbeat_at > '{t_db}'::timestamp "
                "AT TIME ZONE 'UTC';")
        return time.time() if n == str(len(sids)) else None
    done = poll(reconnected, 300, 0.5)
    t_fleet = (done - t0) if done else None
    report["slos"]["center_restart"] = {
        "target": f"Center (api) restart → every agent heartbeating again ≤ {TARGETS['center_restart_fleet_reconnected_sec']} s",
        "measured": {"restartCommandSec": round(t_restart, 1), "apiHealthySec": t_healthy and round(t_healthy, 1),
                     "fleetReconnectedSec": t_fleet and round(t_fleet, 1), "agents": len(sids)},
        "verdict": verdict(t_fleet, TARGETS["center_restart_fleet_reconnected_sec"]),
        "method": "`docker compose restart api`; health polled through the proxy; reconnection = every server has a "
                  "heartbeat newer than the restart (DB clock)"}
    print("restart → fleet", t_fleet, "s", flush=True)

    report["durationSec"] = round(time.time() - started, 1)
    vs = [s["verdict"] for s in report["slos"].values()]
    report["summary"] = {"met": sum(v.startswith("MET") for v in vs), "missed": sum(v.startswith("MISSED") for v in vs),
                         "blocked": sum(v.startswith("BLOCKED") for v in vs), "partial": [k for k, s in
                                                                                         report["slos"].items()
                                                                                         if "BLOCKED" in s["verdict"]
                                                                                         and not s["verdict"].startswith("BLOCKED")]}
    out = sys.argv[sys.argv.index("--out") + 1] if "--out" in sys.argv else None
    if out:
        os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
        with open(out, "w") as fh:
            json.dump(report, fh, indent=2)
            fh.write("\n")
    print(json.dumps(report["summary"]))


if __name__ == "__main__":
    main()
