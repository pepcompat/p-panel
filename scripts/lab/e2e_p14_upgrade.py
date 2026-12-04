#!/usr/bin/env python3
"""pPanel P14-06 (LAB SUBSTITUTE): upgrade 0.8.0-rc.1 -> 0.9.0-rc.1 (P9-P13 migrations, MCP enabled) -> rollback.

No VMs are available (docs/RELEASE_CONTRACT.md §6): the hosts are the Ubuntu 24.04 systemd containers of
compose profile `ubuntu` (infra/lab/ubuntu). Results are reported as PASS (lab substitute).

"0.8.0-rc.1" = the released tag v0.8.0-rc.1, built from a temporary `git worktree` OUTSIDE the repository with
that tag's own scripts/release/build.sh (images + agents + bundle, signed with the lab key). The main tree is
never switched.

Journey: 0.8.0-rc.1 artifacts verified -> fresh ubuntu lab -> install 0.8.0-rc.1 with ITS bundle's install.sh
-> owner + ops admin with TOTP -> two 0.8.0-rc.1 agents -> data (nginx import -> application, e-mail channel,
alert rule, backup repository + access + 2 policies + 1 run) -> checksums of 16 key tables + API listings ->
forced failures stop upgrade.sh before anything changes (missing api/web tag; MCP requested but its image
missing) -> upgrade.sh 0.9.0-rc.1 --with-mcp -> the five P9-P13 migrations applied, schema = p13_mcp,
everything retained (ids, counts, checksums, 2FA login, agents reconnect), MCP state pinned and the service
secret never printed -> agent version policy for 0.8.0-rc.1 agents recorded (+ runbook mitigation) ->
mutating job accepted -> MCP smoke on the upgraded Center (metadata, client_credentials, initialize,
tools/list, tools/call) -> re-run no-op, downgrade refused -> one agent to 0.9.0-rc.1 (no re-enroll) ->
post-upgrade writes (marker alert rule, MCP client) -> rollback.sh <pre-upgrade dump> 0.8.0-rc.1 -> database
== pre-upgrade snapshot (P9-P13 tables gone), MCP container removed and the routes no longer answer, Center
reports 0.8.0-rc.1, both agents online, 2FA login works.

Run: python3 -I scripts/lab/e2e_p14_upgrade.py --old-dist <dist of 0.8.0-rc.1>
     | --worktree <dir outside the repo>   (builds v0.8.0-rc.1 there first; the worktree is removed)
     [--out docs/evidence/2026-12-01/certification/p8-upgrade.json] [--down]
Needs dist-release/<VERSION> from scripts/release/build.sh --save-images --sign-key .lab/p8/lab-release-signing.key
(e2e_p8_install.py builds it). Lab only: talks to the ppanel-lab-ubuntu-* containers via `docker exec`.
"""
import importlib.util
import json
import os
import re
import secrets
import shutil
import sys
import time
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))


def _load(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


P8U = _load("e2e_p8_upgrade")   # data helpers: api, sql, checksums (16 tables), listings, 2FA login, ...
P8I = _load("e2e_p8_install")   # MCP smoke (raw curl through the proxy)
sh, dx, api, data, poll, sql = P8U.sh, P8U.dx, P8U.api, P8U.data, P8U.poll, P8U.sql
totp, login_2fa, checksums, listings, diff = P8U.totp, P8U.login_2fa, P8U.checksums, P8U.listings, P8U.diff
env_lines, containers, backups_list, wait_systemd = P8U.env_lines, P8U.containers, P8U.backups_list, P8U.wait_systemd

NEW = open(os.path.join(ROOT, "VERSION")).read().strip()
OLD, OLD_TAG = "0.8.0-rc.1", "v0.8.0-rc.1"
DIST_NEW = os.path.join(ROOT, "dist-release", NEW)
WORK = os.path.join(ROOT, ".lab", "p8")
LAB_KEY = os.path.join(WORK, "lab-release-signing.key")
COMPOSE, CENTER, NODES, DOMAIN = P8U.COMPOSE, P8U.CENTER, P8U.NODES, P8U.DOMAIN
CACERT, CC, CONNECTED, RUN_DONE, JOB_DONE = P8U.CACERT, P8U.CC, P8U.CONNECTED, P8U.RUN_DONE, P8U.JOB_DONE
BUNDLE_OLD = f"/root/release-old/ppanel-center-{OLD}"
BUNDLE_NEW = f"/root/release/ppanel-center-{NEW}"
NEW_MIGRATIONS = ["20261129100000_p9_network", "20261130100000_p10_ssh", "20261201100000_p11_firewall",
                  "20261202100000_p12_plugins", "20261203100000_p13_mcp"]
NEW_TABLES = ["server_connections", "gateways", "ssh_credentials", "ssh_host_keys", "firewall_policies",
              "firewall_rollouts", "plugin_installations", "managed_databases", "database_credential_refs",
              "mcp_clients", "mcp_signing_keys", "mcp_services", "approval_requests", "ai_automation_policies"]
results = []
started = time.time()
meta = {"findings": []}


def step(name, ok, **info):
    results.append({"step": name, "ok": bool(ok), **info})
    print(("PASS " if ok else "FAIL ") + name + ("  " + json.dumps(info)[:300] if info else ""), flush=True)
    if not ok:
        finish(1)


def finish(code):
    out = sys.argv[sys.argv.index("--out") + 1] if "--out" in sys.argv else None
    if out:
        os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
        with open(out, "w") as f:
            json.dump({
                "test": f"P8-T02 / P14-06 upgrade {OLD} -> {NEW} (P9-P13 migrations, MCP enabled) with data + "
                        "mixed fleet, then rollback",
                "result": ("PASS (lab substitute)" if code == 0 else "FAIL"),
                "labSubstitute": True,
                "note": f"Ubuntu 24.04 systemd containers (infra/lab/ubuntu), not VMs; {OLD} = tag {OLD_TAG} built "
                        "with its own scripts/release/build.sh in a temporary worktree",
                "from": OLD, "to": NEW,
                "commit": sh("git", "-C", ROOT, "rev-parse", "--short", "HEAD", check=False).stdout.strip(),
                "dirtyTree": bool(sh("git", "-C", ROOT, "status", "--porcelain", check=False).stdout.strip()),
                "ranAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "durationSec": round(time.time() - started, 1),
                **meta,
                "steps": results,
            }, f, indent=2)
            f.write("\n")
    print(f"\n{sum(r['ok'] for r in results)}/{len(results)} steps passed")
    sys.exit(code)


def build_old(wt_parent, out):
    wt = os.path.join(wt_parent, "v080rc1")
    if os.path.exists(wt):
        sh("git", "-C", ROOT, "worktree", "remove", "--force", wt, check=False)
    sh("git", "-C", ROOT, "worktree", "add", "--detach", wt, OLD_TAG)
    try:
        sh(os.path.join(wt, "scripts/release/build.sh"), "--save-images", "--sign-key", LAB_KEY, "--out", out,
           timeout=3600)
        for svc in ("api", "web"):
            sh("docker", "rmi", f"ppanel-{svc}:{OLD}", check=False)  # the tars are what the lab center loads
    finally:
        sh("git", "-C", ROOT, "worktree", "remove", "--force", wt, check=False)
        sh("git", "-C", ROOT, "worktree", "prune", check=False)


def env_hash():
    return dx(CENTER, "sha256sum /opt/ppanel/.env | cut -c1-64").stdout.strip()


def table_count():
    return int(sql("SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public';"))


def migrations():
    return sql("SELECT migration_name FROM _prisma_migrations WHERE finished_at IS NOT NULL AND rolled_back_at "
               "IS NULL ORDER BY migration_name;").split()


def mcp_container():
    return dx(CENTER, f"{CC} ps -a -q mcp 2>/dev/null; docker ps -a -q --filter name=ppanel-mcp",
              check=False).stdout.split()


def main():
    os.makedirs(WORK, mode=0o700, exist_ok=True)
    for n in ("install-agent.sh", "ppanel-release.pub", f"ppanel-center-{NEW}.tar.gz", "images"):
        if not os.path.exists(os.path.join(DIST_NEW, n)):
            raise SystemExit(f"{DIST_NEW}/{n} missing: run scripts/release/build.sh --save-images --sign-key {LAB_KEY}")
    if "--old-dist" in sys.argv:
        dist_old = os.path.abspath(sys.argv[sys.argv.index("--old-dist") + 1])
        built = "provided (--old-dist)"
    else:
        wt_parent = sys.argv[sys.argv.index("--worktree") + 1] if "--worktree" in sys.argv else None
        if not wt_parent or os.path.abspath(wt_parent).startswith(ROOT + os.sep):
            raise SystemExit("--worktree <dir outside the repository> (or --old-dist DIR) is required")
        dist_old = os.path.join(os.path.abspath(wt_parent), "dist-" + OLD)
        t0 = time.time()
        build_old(wt_parent, dist_old)
        built = f"built from {OLD_TAG} in {round(time.time() - t0)} s"

    # ------------------------------------------------------------ 1. both releases' artifacts
    tag_commit = sh("git", "-C", ROOT, "rev-list", "-n1", OLD_TAG).stdout.strip()[:7]
    sig = []
    for d in (dist_old, DIST_NEW):
        sig.append("Verified" in sh("openssl", "pkeyutl", "-verify", "-pubin", "-inkey",
                                    os.path.join(d, "ppanel-release.pub"), "-rawin", "-in", os.path.join(d, "SHA256SUMS"),
                                    "-sigfile", os.path.join(d, "SHA256SUMS.sig")).stdout)
        sh("bash", "-c", f"cd '{d}' && shasum -a 256 -c SHA256SUMS >/dev/null")
    old_imgs = sorted(os.listdir(os.path.join(dist_old, "images")))
    new_imgs = sorted(os.listdir(os.path.join(DIST_NEW, "images")))
    meta["old"] = {"tag": OLD_TAG, "commit": tag_commit, "artifacts": built}
    step(f"{OLD} ({OLD_TAG} = {tag_commit}) and {NEW} artifacts: SHA256SUMS + ed25519 signatures verified; "
         f"{NEW} ships the mcp image",
         all(sig) and old_imgs == [f"ppanel-api-{OLD}.tar", f"ppanel-web-{OLD}.tar"]
         and f"ppanel-mcp-{NEW}.tar" in new_imgs, oldImages=old_imgs, newImages=new_imgs, old=built)

    # ------------------------------------------------------------ 2. fresh ubuntu lab, install 0.8.0-rc.1 (its own bundle)
    svcs = ["ubuntu-center"] + [n.replace("ppanel-lab-", "") for n in NODES]
    sh(*COMPOSE, "rm", "-sfv", *svcs, check=False)
    for v in ("ppanel-lab_ubuntu-center-docker", "ppanel-lab_ubuntu-center-containerd"):
        sh("docker", "volume", "rm", v, check=False)
    sh(*COMPOSE, "up", "-d", "--build", "--no-deps", *svcs)
    step("fresh Ubuntu systemd hosts up, nothing pPanel installed",
         all(wait_systemd(c) for c in [CENTER] + NODES)
         and dx(CENTER, "test ! -e /opt/ppanel", check=False).returncode == 0)

    dx(CENTER, "mkdir -p /root/release-old /root/release /root/imgs-old")
    for n in [f"ppanel-center-{OLD}.tar.gz", "SHA256SUMS", "SHA256SUMS.sig", "ppanel-release.pub"]:
        sh("docker", "cp", os.path.join(dist_old, n), f"{CENTER}:/root/release-old/")
    for n in [f"ppanel-center-{NEW}.tar.gz", "SHA256SUMS", "SHA256SUMS.sig", "ppanel-release.pub"]:
        sh("docker", "cp", os.path.join(DIST_NEW, n), f"{CENTER}:/root/release/")
    for n in old_imgs:
        sh("docker", "cp", os.path.join(dist_old, "images", n), f"{CENTER}:/root/imgs-old/")
    for d, v in (("/root/release-old", OLD), ("/root/release", NEW)):
        dx(CENTER, "sha256sum -c --ignore-missing SHA256SUMS >/dev/null && openssl pkeyutl -verify -pubin -inkey "
                   f"ppanel-release.pub -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig && tar xzf ppanel-center-{v}.tar.gz",
           workdir=d)
    t0 = time.time()
    p = dx(CENTER, f"./install.sh --domain {DOMAIN} --tls internal --image-prefix '' --images-dir /root/imgs-old",
           check=False, timeout=1200, workdir=BUNDLE_OLD)
    install_sec = round(time.time() - t0)
    out = p.stdout + p.stderr
    m = re.search(r"one-time setup token \(shown once\):\s+([0-9a-f]{48})", out)
    setup_token = m.group(1) if m else None
    dx(CENTER, "rm -rf /root/imgs-old")
    ca_local = os.path.join(WORK, "caddy-root-p14.crt")
    sh("docker", "cp", f"{CENTER}:/opt/ppanel/secrets/caddy-root.crt", ca_local)
    for node in NODES:
        dx(node, "mkdir -p /root/agent")
        sh("docker", "cp", ca_local, f"{node}:{CACERT}")
    os.remove(ca_local)
    st_v, ver0 = api("GET", "/version")
    pins_old = env_lines(["PPANEL_VERSION", "PPANEL_API_IMAGE", "PPANEL_WEB_IMAGE", "PPANEL_API_IMAGE_ID",
                          "PPANEL_WEB_IMAGE_ID"])
    schema_old = data(ver0).get("schemaVersion")
    step(f"{OLD} installed with its own bundle's install.sh; /version through the TLS proxy reports {OLD}",
         p.returncode == 0 and setup_token and st_v == 200 and data(ver0).get("version") == OLD
         and pins_old["PPANEL_VERSION"] == OLD, installSec=install_sec, version=data(ver0), pins=pins_old,
         tail=None if p.returncode == 0 else out[-1500:])

    # ------------------------------------------------------------ 3. first boot, users with 2FA
    owner, opw = "owner@ppanel.lab", "P14u-" + secrets.token_urlsafe(18)
    st, _ = api("POST", "/setup/bootstrap", body={"email": owner, "password": opw, "displayName": "Owner",
                                                  "setupToken": setup_token})
    _, lg = api("POST", "/auth/login", body={"email": owner, "password": opw})
    tok = data(lg)["accessToken"]
    _, su = api("POST", "/auth/mfa/totp/setup", tok)
    osecret = re.search(r"secret=([A-Z2-7]+)", data(su)["otpauthUrl"]).group(1)
    st_c, _ = api("POST", "/auth/mfa/totp/confirm", tok, {"code": totp(osecret)})
    ops, ppw = "ops@ppanel.lab", "P14u-" + secrets.token_urlsafe(18)
    # SEC-P14-01: from 0.9.0-rc.1 on, POST /users needs X-Step-Up (older releases ignore the header). The confirm
    # above used this window's code: step up with the next window's.
    time.sleep(31 - time.time() % 30)
    _, sup = api("POST", "/auth/step-up", tok, {"code": totp(osecret)})
    st_u, _ = api("POST", "/users", tok, {"email": ops, "password": ppw, "displayName": "Ops admin",
                                          "bindings": [{"roleKey": "ops_admin", "scopeType": "global"}]},
                  {"X-Step-Up": (data(sup) or {}).get("stepUpToken", "")})
    _, lg = api("POST", "/auth/login", body={"email": ops, "password": ppw})
    otok = data(lg)["accessToken"]
    _, su = api("POST", "/auth/mfa/totp/setup", otok)
    psecret = re.search(r"secret=([A-Z2-7]+)", data(su)["otpauthUrl"]).group(1)
    st_c2, _ = api("POST", "/auth/mfa/totp/confirm", otok, {"code": totp(psecret)})
    time.sleep(31 - time.time() % 30)  # the owner's step-up code above is single-use: log in with the next window's
    tok, info = login_2fa(owner, opw, osecret)
    step(f"{OLD}: owner (setup token) + ops admin, both with TOTP; login requires the second factor",
         st == 201 and st_c == 200 and st_u == 201 and st_c2 == 200 and tok, login=info)

    # ------------------------------------------------------------ 4. two 0.8.0-rc.1 agents
    for node in NODES:
        dx(node, "mkdir -p /root/agent-old")
        for n in ["install-agent.sh", "ppanel-agent-linux-arm64", "ppanel-agent-linux-amd64", "SHA256SUMS",
                  "SHA256SUMS.sig", "ppanel-release.pub"]:
            sh("docker", "cp", os.path.join(dist_old, n), f"{node}:/root/agent-old/")
    server_ids = []
    for node in NODES:
        _, e = api("POST", "/enrollments", tok, {"name": f"p14u-{node[-6:]}", "environment": "uat", "ttlMinutes": 15})
        p = dx(node, f"bash /root/agent-old/install-agent.sh --center-url https://{DOMAIN} --token {data(e)['token']} "
                     f"--from-dir /root/agent-old --pubkey /root/agent-old/ppanel-release.pub --ca-file {CACERT} 2>&1",
               check=False, timeout=180)
        m = re.search(r"serverId=([0-9a-f-]{36})", p.stdout)
        server_ids.append(m.group(1) if m else None)
        if not m:
            step(f"install-agent.sh {OLD} on {node}", False, tail=p.stdout[-1200:])

    def all_online(want_version=None, newer_than=None):
        out_ = []
        for sid in server_ids:
            st_, s_ = api("GET", f"/servers/{sid}", tok)
            d = data(s_)
            if st_ != 200 or d.get("status") not in CONNECTED:
                return None
            if want_version and d.get("agentVersion") != want_version.get(sid, d.get("agentVersion")):
                return None
            if newer_than and (d.get("lastHeartbeatAt") or "") <= newer_than:
                return None
            out_.append(d)
        return out_
    srv = poll(all_online, 90)
    step(f"two {OLD} agents enrolled with the {OLD} install-agent.sh, online over mTLS",
         srv and all(s["agentVersion"] == OLD for s in srv),
         agents=[(s["hostname"], s["agentVersion"], s["status"]) for s in srv or []])

    # ------------------------------------------------------------ 5. data (same set as P8-T02)
    st, sc = api("POST", f"/servers/{server_ids[0]}/discovery-scans", tok, {})
    scan = poll(lambda: (lambda d: d if d.get("status") not in (None, "running", "queued") else None)(
        data(api("GET", f"/discovery-scans/{data(sc)['scanId']}", tok)[1])), 120)
    _, fnd = api("GET", f"/discovery-scans/{scan['id']}/findings?limit=100", tok)
    target = next(f for f in fnd["data"] if "lab-site.example.lab" in (f.get("domains") or []))
    st_i, im = api("POST", f"/discovery-scans/{scan['id']}/import", tok, {"findingIds": [target["id"]], "mode": "observed"})
    st_ch, ch = api("POST", "/notification-channels", tok, {"type": "email", "name": "p14u-oncall-mail",
                                                            "config": {"to": ["oncall@ppanel.lab"]}})
    st_r, _ = api("POST", "/alert-rules", tok, {"name": "p14u node-2 offline", "kind": "server_offline",
                                                "scopeType": "server", "scopeId": server_ids[1], "severity": "critical",
                                                "forSec": 300, "channelIds": [data(ch)["id"]]})
    st_repo, repo = api("POST", "/backup-repositories", tok, {"name": "p14u-repo", "kind": "rest",
                                                              "baseUrl": "https://backup.ppanel.lab:8000"})
    repo_id = data(repo).get("id")
    acc = []
    for sid in server_ids:
        acc.append(api("PUT", f"/backup-repositories/{repo_id}/servers/{sid}", tok, {
            "restUser": "p14u-" + sid[-8:], "restPassword": secrets.token_hex(16), "repoPassword": secrets.token_hex(16)})[0])
        acc.append(api("POST", f"/backup-repositories/{repo_id}/servers/{sid}/initialized", tok, {"initialized": True})[0])
    pols = []
    for i, sid in enumerate(server_ids):
        st_p, pol = api("POST", "/backup-policies", tok, {
            "name": f"p14u-site-{i + 1}", "serverId": sid, "repositoryId": repo_id,
            "targets": [{"type": "paths", "paths": ["/var/www/lab-site"]}],
            "schedule": {"cron": "0 3 * * *", "timezone": "Asia/Bangkok"}, "verify": {"afterBackup": "none"}})
        pols.append(data(pol).get("id") if st_p == 201 else None)

    def run_policy(pid):
        return api("POST", f"/backup-policies/{pid}/run", tok, None, {"Idempotency-Key": str(uuid.uuid4())})

    def wait_run(rid):
        return poll(lambda: (lambda d: d if d.get("status") in RUN_DONE else None)(
            data(api("GET", f"/backup-runs/{rid}", tok)[1])), 180, 3)

    def job(sid, typ, params):
        st_, j = api("POST", f"/servers/{sid}/jobs", tok, {"type": typ, "params": params},
                     {"Idempotency-Key": str(uuid.uuid4())})
        jid = data(j).get("jobId")
        done = poll(lambda: (lambda d: d if d.get("status") in JOB_DONE else None)(
            data(api("GET", f"/servers/{sid}/jobs/{jid}", tok)[1])), 120) if jid else None
        return st_, (done or {}).get("status"), data(j).get("error") or j.get("error", {}).get("code")

    st_run, r = run_policy(pols[0])
    run_done = wait_run(data(r).get("run", {}).get("id"))
    step(f"{OLD} data: nginx import -> application, e-mail channel, alert rule, backup repository + access, "
         "2 policies, 1 run record",
         st_i == 201 and st_ch == 201 and st_r == 201 and st_repo == 201 and all(c in (200, 201) for c in acc)
         and all(pols) and st_run in (200, 202) and run_done,
         statuses={"import": st_i, "channel": st_ch, "rule": st_r, "repo": st_repo, "access": acc, "policies": pols,
                   "run": st_run}, runStatus=(run_done or {}).get("status"),
         note="no restic on the lab nodes: the terminal run record (with its job) is the backup data carried through")

    # ------------------------------------------------------------ 6. snapshot
    snap0 = checksums()
    list0 = listings(tok)
    mig0, tables0 = migrations(), table_count()
    env0, ids0, bk0 = env_hash(), containers(), backups_list()
    meta["preUpgradeSnapshot"] = {"tables": snap0, "listingCounts": {k: len(v) for k, v in list0.items()},
                                  "migrations": len(mig0), "publicTables": tables0}
    step("pre-upgrade snapshot: checksums of 16 key tables + 8 API listings + migration list",
         all(isinstance(v, list) and v for v in list0.values()) and mig0[-1] == schema_old,
         counts={k: v.split(":")[0] for k, v in snap0.items()}, schema=schema_old, migrations=len(mig0))

    # ------------------------------------------------------------ 7. forced failures: nothing changes
    dx(CENTER, "mkdir -p /root/imgs-new")
    for n in new_imgs:
        sh("docker", "cp", os.path.join(DIST_NEW, "images", n), f"{CENTER}:/root/imgs-new/")
    dx(CENTER, "mkdir -p /root/imgs-nomcp && cp /root/imgs-new/ppanel-api-*.tar /root/imgs-new/ppanel-web-*.tar "
               "/root/imgs-nomcp/")
    bad = []
    for case, cmd in (
        ("api/web tag missing", f"rm -rf /root/bad && cp -a {BUNDLE_NEW} /root/bad && echo 0.9.0-rc.99 > "
                                "/root/bad/VERSION && /root/bad/upgrade.sh 0.9.0-rc.99"),
        ("MCP requested, ppanel-mcp image missing", f"{BUNDLE_NEW}/upgrade.sh {NEW} --with-mcp --images-dir "
                                                    "/root/imgs-nomcp"),
    ):
        p = dx(CENTER, cmd, check=False, timeout=900)
        st_h, h = api("GET", "/version")
        bad.append({"case": case, "exit": p.returncode,
                    "error": next((ln for ln in p.stderr.splitlines() if "ERROR" in ln), "")[:220],
                    "envUnchanged": env_hash() == env0, "containersUnchanged": containers() == ids0,
                    "noNewDump": backups_list() == bk0, "stillServing": st_h == 200 and data(h).get("version") == OLD})
    dx(CENTER, "rm -rf /root/bad /root/imgs-nomcp")
    step(f"forced failures (api/web tag missing; MCP requested but its image missing) stop upgrade.sh BEFORE "
         f"stopping, dumping or migrating; {OLD} keeps running untouched",
         all(b["exit"] != 0 and "nothing changed" in b["error"] and b["envUnchanged"] and b["containersUnchanged"]
             and b["noNewDump"] and b["stillServing"] for b in bad), cases=bad)

    # ------------------------------------------------------------ 8. upgrade with MCP
    hb_before = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())
    t0 = time.time()
    p = dx(CENTER, f"./upgrade.sh {NEW} --with-mcp --images-dir /root/imgs-new", check=False, timeout=1800,
           workdir=BUNDLE_NEW)
    upgrade_sec = round(time.time() - t0)
    dx(CENTER, "rm -rf /root/imgs-new")
    summary = next((json.loads(ln) for ln in p.stdout.splitlines() if ln.startswith("{")), {})
    dump = summary.get("dump", "")
    rb_cmd = re.search(r"rollback\.sh \S+ \S+", p.stderr)
    st_v, ver = api("GET", "/version")
    v = data(ver)
    pins_new = env_lines(["PPANEL_VERSION", "PPANEL_API_IMAGE", "PPANEL_WEB_IMAGE", "PPANEL_MCP_IMAGE",
                          "PPANEL_ENABLE_MCP", "COMPOSE_PROFILES"])
    has_secret = dx(CENTER, "grep -cE '^PPANEL_MCP_SERVICE_SECRET=ppmss_[0-9a-f]{64}$' /opt/ppanel/.env",
                    check=False).stdout.strip() == "1"
    secret_val = dx(CENTER, "awk -F= '/^PPANEL_MCP_SERVICE_SECRET=/{print $2}' /opt/ppanel/.env").stdout.strip()
    leaked = bool(secret_val) and secret_val in (p.stdout + p.stderr)
    mcp_health = dx(CENTER, f"{CC} ps --format '{{{{.Service}}}} {{{{.Health}}}}' mcp", check=False).stdout.strip()
    meta["upgrade"] = {"sec": upgrade_sec, "dump": dump, "rollbackCommand": rb_cmd.group(0) if rb_cmd else None,
                       "version": v}
    step(f"upgrade.sh {NEW} --with-mcp: pre-flight, images (api/web/mcp) loaded + label-checked, pre-upgrade dump "
         "+ release snapshot, pins, PPANEL_MCP_SERVICE_SECRET generated (never printed), migrate deploy, healthy, "
         "/version reports the new release",
         p.returncode == 0 and summary.get("upgraded") and summary.get("from") == OLD and summary.get("mcp") is True
         and re.search(rf"/opt/ppanel/backups/pre-upgrade-{re.escape(OLD)}-{re.escape(NEW)}-\d{{8}}T\d{{6}}Z\.sql\.gz$", dump)
         and st_v == 200 and v.get("version") == NEW and v.get("agentProtocol") == "1"
         and pins_new.get("PPANEL_VERSION") == NEW and "@sha256:" in pins_new.get("PPANEL_MCP_IMAGE", "")
         and pins_new.get("PPANEL_ENABLE_MCP") == "1" and "mcp" in pins_new.get("COMPOSE_PROFILES", "").split(",")
         and has_secret and not leaked and mcp_health == "mcp healthy",
         sec=upgrade_sec, summary=summary, version=v, pins=pins_new, mcp=mcp_health, secretPrinted=leaked,
         rollbackCommand=meta["upgrade"]["rollbackCommand"], tail=None if p.returncode == 0 else p.stderr[-2500:])

    # 0.9.0-rc.5: upgrade.sh installs ppanel.service (the 0.8 install had none)
    unit = dx(CENTER, "systemctl is-enabled ppanel; systemctl is-active ppanel", check=False).stdout.split()
    step(f"upgrade.sh installs ppanel.service on an install that had none: enabled at boot, active",
         unit[:2] == ["enabled", "active"], unit=unit)

    mig1, tables1 = migrations(), table_count()
    present = sql("SELECT string_agg(table_name, ',' ORDER BY table_name) FROM information_schema.tables WHERE "
                  "table_schema = 'public' AND table_name IN (" + ",".join(f"'{t}'" for t in NEW_TABLES) + ");")
    step("the five P9-P13 migrations are applied in order (schemaVersion = p13_mcp); their tables exist",
         mig1 == mig0 + NEW_MIGRATIONS and v.get("schemaVersion") == NEW_MIGRATIONS[-1]
         and sorted(present.split(",")) == sorted(NEW_TABLES), added=mig1[len(mig0):], publicTables=[tables0, tables1])

    # ------------------------------------------------------------ 9. everything retained
    snap1 = checksums()
    tok, info = login_2fa(owner, opw, osecret)
    list1 = listings(tok) if tok else {}
    otok, oinfo = login_2fa(ops, ppw, psecret)
    step("data retained: same ids/counts/content (16 table checksums, 8 API listings)",
         {k: x for k, x in snap1.items() if k != "_prisma_migrations"}
         == {k: x for k, x in snap0.items() if k != "_prisma_migrations"} and list1 == list0,
         tableDiff=diff(snap0, snap1), listingDiff=diff(list0, list1))
    step("login with password + TOTP still works for both users after the upgrade", tok and otok,
         owner=info, ops=oinfo)
    srv = poll(lambda: all_online(newer_than=hb_before), 120)
    step(f"both {OLD} agents reconnected (fresh heartbeats over mTLS)", srv is not None,
         agents=[(s["hostname"], s["agentVersion"], s.get("agentOutdated"), s["lastHeartbeatAt"]) for s in srv or []])

    # agent version policy: RELEASE_CONTRACT §2 says Center N supports agents N-1 minor
    derived = v.get("minAgentVersion")
    outdated = [s.get("agentOutdated") for s in srv or []]
    if any(outdated):
        meta["findings"].append({
            "id": "P14-B-01",
            "summary": f"{NEW} derives minAgentVersion={derived} (N-1 minor .0); SemVer ranks {OLD} below it, so "
                       f"{OLD} agents are flagged outdated and mutating jobs get 409 AGENT_OUTDATED",
            "owner": "apps/api/src/version/build-info.ts deriveMinAgentVersion (suggested: '<major>.<minor-1>.0-0')",
            "mitigation": f"UPGRADE_RUNBOOK §5: set PPANEL_MIN_AGENT_VERSION={OLD} until the agents are upgraded"})
        st_o, r_o = run_policy(pols[1])
        step(f"FINDING P14-B-01 recorded: with the derived minAgentVersion {derived} the {OLD} agents are outdated "
             "(mutating job 409 AGENT_OUTDATED); runbook mitigation applied next",
             st_o == 409 and r_o.get("error", {}).get("code") == "AGENT_OUTDATED", derived=derived,
             agentOutdated=outdated, status=st_o)
        dx(CENTER, f"sed -i 's/^PPANEL_MIN_AGENT_VERSION=.*/PPANEL_MIN_AGENT_VERSION={OLD}/' /opt/ppanel/.env && "
                   f"{CC} up -d --wait --wait-timeout 300 api mcp proxy", timeout=600)
        srv = poll(lambda: (lambda x: x if x and not any(s.get("agentOutdated") for s in x) else None)(all_online()), 60)
    st_m, r = run_policy(pols[1])
    mrun = wait_run(data(r).get("run", {}).get("id")) if st_m in (200, 202) else None
    _, ver_m = api("GET", "/version")
    step(f"{OLD} agents not outdated (minAgentVersion {data(ver_m).get('minAgentVersion')}); a mutating job "
         "(backup.run) is accepted and executed by a 0.8.0-rc.1 agent on the 0.9.0-rc.1 Center",
         srv is not None and st_m == 202 and mrun is not None, status=st_m, runStatus=(mrun or {}).get("status"))

    # ------------------------------------------------------------ 10. MCP on the upgraded Center
    _, su = api("POST", "/auth/step-up", tok, {"code": totp(osecret)})
    checks, sess = P8I.mcp_smoke(tok, (su.get("data") or {}).get("stepUpToken"), [s["hostname"] for s in srv],
                                 label="p14u")
    for name, ok_, inf in checks:
        step(name + " (upgraded Center)", ok_, **inf)

    ids1, env1, bk1 = containers(), env_hash(), backups_list()
    p = dx(CENTER, f"./upgrade.sh {NEW}", check=False, timeout=300, workdir=BUNDLE_NEW)
    step("upgrade.sh re-run on the installed version is a no-op (exit 0, no dump, .env + containers untouched; "
         "MCP pins included)",
         p.returncode == 0 and "nothing to do" in p.stderr and bk1 == backups_list() and containers() == ids1
         and env_hash() == env1, out=p.stderr.strip()[-200:])
    dx(CENTER, f"rm -rf /root/old && cp -a {BUNDLE_NEW} /root/old && echo {OLD} > /root/old/VERSION")
    p = dx(CENTER, f"/root/old/upgrade.sh {OLD}", check=False, timeout=300)
    dx(CENTER, "rm -rf /root/old")
    st_v, ver = api("GET", "/version")
    step(f"downgrade with upgrade.sh {OLD} is refused (points to rollback.sh); {NEW} keeps running",
         p.returncode != 0 and "refusing to downgrade" in p.stderr and "rollback.sh" in p.stderr
         and data(ver).get("version") == NEW, error=p.stderr.strip().splitlines()[-1][:200])

    # ------------------------------------------------------------ 11. one agent to the new release (no re-enroll)
    n1, s1 = NODES[0], server_ids[0]
    cert0 = sql(f"SELECT serial FROM agent_certificates WHERE server_id = '{s1}' AND revoked_at IS NULL "
                "ORDER BY created_at DESC LIMIT 1;")
    dx(n1, "mkdir -p /root/agent-new")
    for n in ["install-agent.sh", "ppanel-agent-linux-arm64", "ppanel-agent-linux-amd64", "SHA256SUMS",
              "SHA256SUMS.sig", "ppanel-release.pub"]:
        sh("docker", "cp", os.path.join(DIST_NEW, n), f"{n1}:/root/agent-new/")
    p = dx(n1, "bash /root/agent-new/install-agent.sh --from-dir /root/agent-new --pubkey "
               "/root/agent-new/ppanel-release.pub 2>&1", check=False, timeout=180)
    srv = poll(lambda: all_online(want_version={s1: NEW}), 90)
    cert1 = sql(f"SELECT serial FROM agent_certificates WHERE server_id = '{s1}' AND revoked_at IS NULL "
                "ORDER BY created_at DESC LIMIT 1;")
    ro = [job(sid, "inventory.collect", {}) for sid in server_ids]
    step(f"node-1 agent upgraded to {NEW} (verified, not re-enrolled, same certificate); mixed fleet: read-only "
         "jobs succeed on both",
         p.returncode == 0 and "signature OK" in p.stdout and "not re-enrolling" in p.stdout and srv
         and cert0 == cert1 and all(x[0] == 202 and x[1] == "succeeded" for x in ro), readOnly=ro,
         agents=[(s["hostname"], s["agentVersion"], s.get("agentOutdated")) for s in srv or []])

    # post-upgrade writes that the rollback must discard
    st_mk, mk = api("POST", "/alert-rules", tok, {"name": "p14u post-upgrade marker", "kind": "server_offline",
                                                  "scopeType": "server", "scopeId": server_ids[0], "severity": "warning",
                                                  "forSec": 600, "channelIds": []})
    marker = data(mk).get("id")
    n_clients = sql("SELECT count(*) FROM mcp_clients;")
    step("post-upgrade writes exist (marker alert rule, MCP client rows, new backup runs, agent version change)",
         st_mk == 201 and int(n_clients) >= 1 and checksums() != snap0, mcpClients=n_clients)

    # ------------------------------------------------------------ 12. rollback to 0.8.0-rc.1
    hb_before = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())
    t0 = time.time()
    p = dx(CENTER, f"/opt/ppanel/rollback.sh {dump} {OLD} --yes", check=False, timeout=1200)
    rollback_sec = round(time.time() - t0)
    rsum = next((json.loads(ln) for ln in p.stdout.splitlines() if ln.startswith("{")), {})
    snap2 = checksums()
    st_v, ver2 = api("GET", "/version")
    pins_back = env_lines(list(pins_old))
    mcp_env = env_lines(["PPANEL_ENABLE_MCP", "COMPOSE_PROFILES", "PPANEL_MCP_IMAGE"])
    meta["rollback"] = {"sec": rollback_sec, "summary": rsum}
    step(f"rollback.sh <pre-upgrade dump> {OLD}: safety dump, restore, previous pins + compose files; Center "
         f"reports {OLD}",
         p.returncode == 0 and rsum.get("rolledBack") and rsum.get("to") == OLD and rsum.get("mcp") is False
         and st_v == 200 and data(ver2).get("version") == OLD and data(ver2).get("schemaVersion") == schema_old
         and pins_back == pins_old, sec=rollback_sec, summary=rsum, version=data(ver2), pinsRestored=pins_back == pins_old,
         tail=None if p.returncode == 0 else p.stderr[-2500:])
    step("database equals the pre-upgrade snapshot (16 table checksums + migrations); P9-P13 tables and the "
         "post-upgrade marker are gone",
         snap2 == snap0 and migrations() == mig0 and table_count() == tables0
         and sql(f"SELECT count(*) FROM alert_rules WHERE id = '{marker}';") == "0",
         tableDiff=diff(snap0, snap2), publicTables=table_count())
    st_prm, _, _ = P8I.raw("GET", f"https://{DOMAIN}/.well-known/oauth-protected-resource/mcp")
    step("MCP state restored to the previous release: mcp container removed, PPANEL_ENABLE_MCP=0, profile dropped, "
         "the MCP route is no longer served",
         not mcp_container() and mcp_env.get("PPANEL_ENABLE_MCP") == "0"
         and "mcp" not in mcp_env.get("COMPOSE_PROFILES", "").split(",") and not mcp_env.get("PPANEL_MCP_IMAGE")
         and st_prm != 200, env=mcp_env, protectedResourceStatus=st_prm)
    tok, info = login_2fa(owner, opw, osecret)
    list2 = listings(tok) if tok else {}
    step(f"{OLD} after rollback: 2FA login works, API listings equal the pre-upgrade ones", tok and list2 == list0,
         login=info, listingDiff=diff(list0, list2))
    srv = poll(lambda: all_online(newer_than=hb_before, want_version={server_ids[0]: NEW, server_ids[1]: OLD}), 120)
    step(f"both agents reconnect to the rolled-back {OLD} Center ({NEW} agent newer than the Center: same protocol "
         "major, accepted)", srv is not None,
         agents=[(s["hostname"], s["agentVersion"], s["status"]) for s in srv or []])

    du = dx(CENTER, "du -sh /var/lib/docker /var/lib/containerd 2>/dev/null | tr '\\t\\n' ': '; "
                    "ls -l /opt/ppanel/backups | tail -n +2 | awk '{print $1, $5, $9}' | tr '\\n' ';'").stdout.strip()
    step("lab disk used inside the center host + backups dir", True, du=du)

    if "--down" in sys.argv:
        sh(*COMPOSE, "rm", "-sfv", *svcs, check=False)
        for vol in ("ppanel-lab_ubuntu-center-docker", "ppanel-lab_ubuntu-center-containerd"):
            sh("docker", "volume", "rm", vol, check=False)
    if "--old-dist" not in sys.argv:
        shutil.rmtree(os.path.join(dist_old, "images"), ignore_errors=True)
    finish(0)


if __name__ == "__main__":
    main()
