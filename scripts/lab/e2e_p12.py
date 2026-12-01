#!/usr/bin/env python3
"""pPanel P12 lab E2E: real Center API (signed plugin catalog, plans, operations, runtimes, managed databases) + real
Go agents on lab-node-p1 (Ubuntu 24.04, systemd, agent as the hardened ppanel-agent.service) and lab-node-p2
(Debian 12, agent run directly). Covers docs/P12_PLUGINS_CONTRACT.md §6:

  T1  catalog: a temp catalog signed at run time with a generated ed25519 key; unsupported entries listed but not
      installable; a manifest with a broken signature is `untrusted`. Fail2ban: plan -> preflight ok -> execute ->
      installed (adapter-exec ran as the transient unit ppanel-plugin-<operationId>); host: dpkg, systemctl,
      `fail2ban-client ping` -> pong, sshd jail; restart -> active again.
  T2  safe failures: Debian node -> UNSUPPORTED_OS (dpkg unchanged); a listener on 5432 -> PostgreSQL PORT_IN_USE;
      docker-engine with a conflicting `podman-docker` installed (lab stub .deb) -> PACKAGE_CONFLICT; php-fpm with the
      lab-only verify hook (infra/lab/node/agent-config/p12-node-p1.yaml) -> rolled_back, dpkg state identical,
      recovery text present.
  T3  injection: hostile options (`; rm -rf /`, `$(id)`, `--config=`, newline, package names via options, unknown
      keys) -> 422 at the API; a signed manifest with an unknown adapter -> not installable; an artifact URL off the
      trust list -> manifest untrusted; a sha256 mismatch on a Node tarball -> agent UNTRUSTED_SOURCE. Nothing ran:
      /var/log/dpkg.log unchanged and the canary file absent.
  RT  runtimes: nodejs-system (archive) + nodejs-app 22.23.5 side by side; host `node -v` unchanged by the app
      runtime; binding recorded; uninstalling the bound runtime -> 409 RUNTIME_IN_USE.
  T4  PostgreSQL: install (bind localhost) -> `ss` shows no public listener -> database + role created (password
      never in an API response or job record; role has no SUPERUSER/CREATEDB) -> Docker Engine via the plugin flow
      -> `p12-plugins.sh backup-up` (lab-backup-p12, helper image in lab-registry, restic, backup.enabled) -> backup
      policy (POST /managed-databases/:id/backup-policy) -> run -> isolated restore test (scratch DB container on
      p1) verified -> restored rows match. `--no-backup` skips the chain (reported BLOCKED).

Prereqs: dev compose up + prisma migrations applied (incl. 20261202100000_p12_plugins); agent built
(make -C apps/agent build, copied to .lab/agent-bin); Center API built (pnpm --filter @ppanel/api build, or pass
--build); NOTHING listening on :4000/:4443. lab-node-p1/p2 are RESET (fresh dpkg state) by this script unless
--no-reset. Packages come from the live Ubuntu archive; Node tarballs from nodejs.org.
Run: python3 -I scripts/lab/e2e_p12.py [--build] [--no-reset] [--no-backup] [--out docs/evidence/<date>/p12-e2e.json]
Lab only: talks to localhost, the ppanel-lab containers and the dev Postgres container (read-only queries).
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _labauth  # noqa: E402 - SEC-P14-01: lab owner login with TOTP + step-up for user creation

ROOT = os.path.abspath(os.path.dirname(os.path.abspath(__file__)) + "/../..")
API = "http://localhost:4000/api/v1"
P1, P2 = "ppanel-lab-node-p1", "ppanel-lab-node-p2"
LAB = f"{ROOT}/scripts/lab/p12-plugins.sh"
PG = os.environ.get("PPANEL_E2E_PG_CONTAINER", "ppanel-dev-postgres-1")
TAG = str(int(time.time()) % 100000)
NODE_APP_VERSION = "22.23.5"

results = []
api_proc = None
catalog_tmp = None
responses = []  # every API response body (secret leak checks)


def step(name, ok, fatal=False, **info):
    results.append({"step": name, "ok": bool(ok), **info})
    print(("PASS " if ok else "FAIL ") + name + ("  " + json.dumps(info, default=str)[:700] if info else ""), flush=True)
    if not ok and fatal:
        finish(1)
    return ok


def blocked(name, reason):
    results.append({"step": name, "ok": None, "blocked": reason})
    print(f"BLOCKED {name}  ({reason})", flush=True)


def finish(code):
    cleanup()
    out = sys.argv[sys.argv.index("--out") + 1] if "--out" in sys.argv else \
        f"{ROOT}/docs/evidence/{time.strftime('%Y-%m-%d', time.gmtime())}/p12-e2e.json"
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    with open(out, "w") as f:
        json.dump({"ranAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "suite": "p12-e2e",
                   "contract": "docs/P12_PLUGINS_CONTRACT.md §6", "hosts": host_versions(), "steps": results}, f,
                  indent=2, default=str)
    failed = [r["step"] for r in results if r["ok"] is False]
    nblocked = sum(1 for r in results if r["ok"] is None)
    print(f"\n{sum(1 for r in results if r['ok'])}/{len(results)} steps passed, {nblocked} blocked" +
          (f"; FAILED: {failed}" if failed else "") + f"\nevidence: {out}", flush=True)
    sys.exit(1 if failed else code)


# ---------------------------------------------------------------- helpers

def http(method, url, body=None, headers=None, timeout=60):
    h = {"Content-Type": "application/json", "Accept": "application/json"}
    h.update(headers or {})
    req = urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None, method=method,
                                 headers=h)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()
    except (urllib.error.URLError, ConnectionError, TimeoutError):
        return 0, ""


def totp(secret_b32, step_offset=0):
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8), casefold=True)
    counter = int(time.time()) // 30 + step_offset
    d = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = d[-1] & 0x0F
    return f"{(struct.unpack('>I', d[o:o + 4])[0] & 0x7FFFFFFF) % 1000000:06d}"


class User:
    def __init__(self, email, password, totp_secret=None, code_fn=None):
        self.code_fn = code_fn  # lab owner: cross-process single-use codes (_labauth)
        self.email, self.password, self.totp_secret = email, password, totp_secret
        self.token, self.last_step = None, 0
        self._step_up, self._step_up_at = None, 0
        self.login()

    def login(self):
        st, text = http("POST", API + "/auth/login", {"email": self.email, "password": self.password})
        if st != 200:
            raise SystemExit(f"login {self.email} -> {st}: {text[:300]}")
        data = json.loads(text)["data"]
        if "accessToken" not in data and data.get("mfaToken") and self.totp_secret:
            st, text = http("POST", API + "/auth/mfa/verify", {"mfaToken": data["mfaToken"], "code": self.code()})
            if st != 200:
                raise SystemExit(f"mfa verify {self.email} -> {st}: {text[:300]}")
            data = json.loads(text)["data"]
        self.token = data["accessToken"]
        self._step_up = None

    def code(self):
        if self.code_fn:
            return self.code_fn()
        if time.time() // 30 == self.last_step // 30:
            time.sleep(31 - (time.time() % 30))
        self.last_step = time.time()
        return totp(self.totp_secret)

    def step_up(self, fresh=False):
        if fresh or not self._step_up or time.time() - self._step_up_at > 240:
            _, r = call("POST", "/auth/step-up", self, {"code": self.code()}, expect=200)
            self._step_up, self._step_up_at = r["data"]["stepUpToken"], time.time()
        return {"X-Step-Up": self._step_up}


def call(method, path, user=None, body=None, headers=None, expect=None, step_up=False):
    for attempt in (0, 1, 2):
        h = {"X-Request-ID": str(uuid.uuid4())}
        if user:
            h["Authorization"] = "Bearer " + user.token
            if step_up and user.totp_secret:
                h.update(user.step_up(fresh=attempt > 0))
        h.update(headers or {})
        st, text = http(method, API + path, body, h)
        if st == 401 and user and attempt == 0:
            user.login()
            continue
        if step_up and st == 403 and "STEP_UP_REQUIRED" in text and attempt < 2:
            continue
        break
    responses.append(text)
    try:
        payload = json.loads(text) if text else {}
    except ValueError:
        payload = {"raw": text[:300]}
    if expect is not None and st not in (expect if isinstance(expect, tuple) else (expect,)):
        raise SystemExit(f"{method} {path} -> {st} (expected {expect}): {text[:900]}")
    return st, payload


def err(payload):
    return (payload.get("error") or {}).get("code") if isinstance(payload, dict) else None


def data_list(payload, *keys):
    d = payload.get("data")
    if isinstance(d, dict):
        for k in keys:
            if isinstance(d.get(k), list):
                return d[k]
    return d if isinstance(d, list) else []


def sh(*argv, check=True, timeout=600, stdin=None, env=None):
    p = subprocess.run(list(argv), capture_output=True, text=True, timeout=timeout, input=stdin,
                       env=dict(os.environ, **env) if env else None)
    if check and p.returncode != 0:
        raise SystemExit(f"command failed: {argv}: {(p.stderr or p.stdout)[:600]}")
    return p.stdout.strip()


def node(c, cmd, check=True, timeout=300):
    return sh("docker", "exec", c, "sh", "-c", cmd, check=check, timeout=timeout)


def psql(sql):
    return sh("docker", "exec", PG, "psql", "-U", "ppanel", "-d", "ppanel", "-v", "ON_ERROR_STOP=1", "-Atc", sql)


def poll(fn, timeout, every=3, what="condition", fatal=True):
    end = time.time() + timeout
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(every)
    if fatal:
        raise SystemExit(f"timeout waiting for {what}")
    return None


def listening(port):
    return sh("lsof", "-ti", f"tcp:{port}", "-sTCP:LISTEN", check=False).split()


def dpkg_state(c):
    return node(c, "dpkg-query -W -f='${Package} ${Version} ${db:Status-Abbrev}\\n' | sort", check=False)


def dpkg_installed(c, pkg):
    return node(c, f"dpkg-query -W -f='${{db:Status-Abbrev}}' {pkg} 2>/dev/null || true", check=False).startswith("ii")


def host_versions():
    out = {}
    for c in (P1, P2):
        out[c] = sh("docker", "exec", c, "sh", "-c", ". /etc/os-release; echo $PRETTY_NAME $(uname -m)", check=False)
    return out


# ---------------------------------------------------------------- Center

def start_api(catalog_dir, pubkey):
    global api_proc
    env = dict(os.environ,
               API_HOST="0.0.0.0",
               PPANEL_PUBLIC_GATEWAY_URL="https://host.docker.internal:4443",
               PPANEL_GATEWAY_HOSTNAMES="localhost,host.docker.internal",
               PPANEL_PUBLIC_API_URL="http://host.docker.internal:4000",
               PPANEL_CATALOG_DIR=catalog_dir,
               PPANEL_CATALOG_TRUSTED_KEYS=pubkey,
               PPANEL_BACKUP_REPORT_TOKEN=secrets.token_hex(24))
    os.makedirs(f"{ROOT}/.lab/evidence", exist_ok=True)
    log = open(f"{ROOT}/.lab/evidence/e2e-p12-api.log", "a")
    log.write(f"\n=== start {time.strftime('%H:%M:%S')}\n")
    log.flush()
    api_proc = subprocess.Popen(["node", "--enable-source-maps", "apps/api/dist/main.js"], cwd=ROOT, env=env,
                                stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    poll(lambda: http("GET", API + "/setup/status")[0] == 200, 90, 1, "API start")
    poll(lambda: listening(4443), 30, 1, "gateway listener :4443")


def stop_api():
    global api_proc
    if api_proc and api_proc.poll() is None:
        os.killpg(api_proc.pid, signal.SIGTERM)
        try:
            api_proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            os.killpg(api_proc.pid, signal.SIGKILL)
    api_proc = None


def cleanup():
    try:
        sh(LAB, "stop-agents", check=False)
        node(P1, "systemctl stop lab-port-squatter 2>/dev/null || true", check=False)
    except Exception:  # noqa: BLE001 - best effort
        pass
    stop_api()
    if catalog_tmp:
        shutil.rmtree(catalog_tmp, ignore_errors=True)
    print("cleanup: agents stopped, Center stopped", flush=True)


def make_user(admin, label, bindings):
    pw = secrets.token_urlsafe(18)
    email = f"p12-{label}-{TAG}@ppanel.local"
    call("POST", "/users", admin, {"email": email, "password": pw, "displayName": f"P12 {label}",
                                   "bindings": bindings}, step_up=True, expect=201)
    u = User(email, pw)
    _, s = call("POST", "/auth/mfa/totp/setup", u, expect=200)
    u.totp_secret = urllib.parse.parse_qs(urllib.parse.urlparse(s["data"]["otpauthUrl"]).query)["secret"][0]
    call("POST", "/auth/mfa/totp/confirm", u, {"code": u.code()}, expect=200)
    return u


def enroll(admin, which, name, environment):
    _, e = call("POST", "/enrollments", admin, {"name": name, "environment": environment, "ttlMinutes": 10},
                expect=201)
    # token via the environment, never argv (it would show up in error messages / evidence)
    out = sh(LAB, "enroll", which, timeout=180, env={"PPANEL_ENROLL_TOKEN": e["data"]["token"]})
    _, ss = call("GET", "/servers?limit=100", admin, expect=200)
    for s in data_list(ss, "items"):
        if s["name"] == name:
            return s["id"]
    raise SystemExit(f"enrolled {name} not found: {out[-300:]}")


def retire_previous(admin):
    page, n = 1, 0
    while True:
        _, ss = call("GET", f"/servers?limit=100&page={page}", admin, expect=200)
        data = data_list(ss, "items")
        for s in data:
            if s["name"].startswith("p12-") and s["status"] != "revoked":
                call("POST", f"/servers/{s['id']}/revoke", admin, None, step_up=True)
                n += 1
        if len(data) < 100:
            break
        page += 1
    return n


# ---------------------------------------------------------------- catalog

def build_catalog():
    """Signed temp catalog: the repo manifests + hostile extras, signed with a key generated now."""
    global catalog_tmp
    catalog_tmp = tempfile.mkdtemp(prefix="ppanel-p12-catalog-")
    src = os.path.join(catalog_tmp, "src")
    out = os.path.join(catalog_tmp, "catalog")
    shutil.copytree(f"{ROOT}/catalog/plugins", src, ignore=shutil.ignore_patterns("README*", "*.md"))
    key = os.path.join(catalog_tmp, "lab-catalog.key")
    sh("node", f"{ROOT}/scripts/catalog/sign.mjs", "--gen-key", key)
    pub = open(key + ".pub").read().strip()

    def variant(base, new_id, mutate):
        with open(os.path.join(src, f"{base}.json")) as f:
            m = json.load(f)
        m["id"] = new_id
        m["name"] = m["name"] + " (P12 E2E " + new_id + ")"
        mutate(m)
        with open(os.path.join(src, f"{new_id}.json"), "w") as f:
            json.dump(m, f)

    # T3: a signed manifest naming an adapter no agent has
    variant("fail2ban", "e2e-unknown-adapter", lambda m: m.update(adapter="evil-adapter"))

    # T3: a signed nodejs-app manifest whose pinned sha256 is wrong (the agent must refuse the tarball)
    def bad_sha(m):
        for v in m["versions"]:
            for a in (v.get("artifacts") or {}).values():
                a["sha256"] = "0" * 64
        m["versions"] = [v for v in m["versions"] if v["id"] == NODE_APP_VERSION]
    variant("nodejs-app", "e2e-node-badsha", bad_sha)

    # T3: an artifact URL off the trust list (schema-invalid -> untrusted even though signed)
    def off_list(m):
        for v in m["versions"]:
            for a in (v.get("artifacts") or {}).values():
                a["url"] = a["url"].replace("https://nodejs.org/", "https://evil.example/")
    variant("nodejs-app", "e2e-node-offlist", off_list)

    sh("node", f"{ROOT}/scripts/catalog/sign.mjs", "--key", key, "--out", out, "--src", src)
    # T1: a broken signature (content changed after signing)
    tam = os.path.join(out, "redis.json")
    m = json.load(open(tam))
    m["summary"] = m["summary"] + " (tampered)"
    with open(tam, "w") as f:
        json.dump(m, f)
    os.remove(key)  # the private key never outlives the signing step
    return out, pub


# ---------------------------------------------------------------- plans / operations

TERMINAL_OP = {"succeeded", "failed", "rolled_back", "requires_manual_recovery"}


def create_plan(user, plugin, sid, options=None, version=None, action="install", expect=(201,)):
    body = {"serverIds": [sid], "action": action, "options": options or {}}
    if version:
        body["versionId"] = version
    return call("POST", f"/plugins/{plugin}/plans", user, body, expect=expect)


def wait_plan(user, plan_id, timeout=300):
    return poll(lambda: (lambda p: p if p["status"] != "preflighting" else None)(
        call("GET", f"/plugin-plans/{plan_id}", user, expect=200)[1]["data"]), timeout, 2, f"plan {plan_id} preflight")


def plan_findings(plan):
    out = []
    for t in plan.get("targets") or []:
        out += [f.get("code") for f in ((t.get("preflight") or {}).get("findings") or [])]
    return out


def execute(user, approver, plan, timeout=1500):
    if plan["status"] == "awaiting_approval":
        call("POST", f"/plugin-plans/{plan['planId']}/approve", approver, {"planHash": plan["planHash"]},
             step_up=True, expect=200)
        plan = call("GET", f"/plugin-plans/{plan['planId']}", user, expect=200)[1]["data"]
    st, ex = call("POST", f"/plugin-plans/{plan['planId']}/execute", user, {"planHash": plan["planHash"]},
                  step_up=True)
    if st != 202:
        return st, ex, None
    pv = ex["data"]
    op_id = next((t.get("operationId") for t in pv.get("targets") or [] if t.get("operationId")), None)
    if not op_id:
        pv = call("GET", f"/plugin-plans/{plan['planId']}", user, expect=200)[1]["data"]
        op_id = next((t.get("operationId") for t in pv.get("targets") or [] if t.get("operationId")), None)
    op = poll(lambda: (lambda o: o if o["status"] in TERMINAL_OP else None)(
        call("GET", f"/plugin-operations/{op_id}", user, expect=200)[1]["data"]), timeout, 3, f"operation {op_id}")
    return st, ex, op


def run_plugin(op, approver, plugin, sid, options=None, version=None, action="install"):
    _, p = create_plan(op, plugin, sid, options, version, action)
    plan = wait_plan(op, p["data"]["planId"])
    if plan["status"] not in ("ready", "awaiting_approval"):
        return plan, None, None
    st, ex, operation = execute(op, approver, plan)
    return plan, (st, ex), operation


def server_plugins(user, sid):
    return data_list(call("GET", f"/servers/{sid}/plugins", user, expect=200)[1], "items", "installations")


def transient_unit_ran(op_id):
    j = node(P1, f"journalctl --no-pager -u ppanel-plugin-{op_id}.service 2>/dev/null | head -50", check=False)
    return "adapter-exec" in j or "pPanel plugin operation" in j


# ---------------------------------------------------------------- lab setup

def preflight_lab():
    for p in ("4000", "4443"):
        if listening(p):
            raise SystemExit(f"something is already listening on :{p}; stop it first")
    if not os.path.exists(f"{ROOT}/apps/api/dist/main.js"):
        raise SystemExit("apps/api/dist/main.js missing: pnpm --filter @ppanel/api build (or pass --build)")
    if psql("select to_regclass('plugin_plans') is not null") != "t":
        raise SystemExit("P12 migration not applied: pnpm --filter @ppanel/api prisma migrate deploy")
    if "--no-reset" in sys.argv:
        state = sh("docker", "exec", P1, "systemctl", "is-system-running", check=False)
        if state not in ("running", "degraded"):
            sh(LAB, "up", timeout=1800)
    else:
        sh(LAB, "reset", timeout=1800)


def install_conflict_stub():
    """LAB stub: a minimal .deb named podman-docker (dpkg-deb, no download) = a conflicting package installed."""
    node(P1, "set -e; d=$(mktemp -d); mkdir -p $d/DEBIAN; printf 'Package: podman-docker\\nVersion: 0.0-p12lab\\n"
             "Architecture: all\\nMaintainer: pPanel lab <lab@ppanel.invalid>\\nDescription: P12 lab conflict stub\\n'"
             " > $d/DEBIAN/control; dpkg-deb --build $d /tmp/podman-docker-stub.deb >/dev/null;"
             " dpkg -i /tmp/podman-docker-stub.deb >/dev/null; rm -rf $d /tmp/podman-docker-stub.deb")


# ---------------------------------------------------------------- main

def main():
    if "--build" in sys.argv:
        sh("pnpm", "--filter", "@ppanel/api", "build", timeout=900)
    preflight_lab()
    catalog_dir, pub = build_catalog()
    start_api(catalog_dir, pub)
    admin = User("superadmin@ppanel.local", "password", _labauth.owner_secret(), _labauth.next_code)
    op = make_user(admin, "operator", [{"roleKey": "ops_admin", "scopeType": "global"}])
    approver = make_user(admin, "approver", [{"roleKey": "ops_admin", "scopeType": "global"}])
    retired = retire_previous(admin)
    s1 = enroll(admin, "p1", f"p12-node-p1-{TAG}", "uat")
    s2 = enroll(admin, "p2", f"p12-node-p2-{TAG}", "uat")
    for sid in (s1, s2):
        poll(lambda: call("GET", f"/servers/{sid}", admin, expect=200)[1]["data"]["status"] == "online", 120, 3,
             f"{sid} online")
    unit = node(P1, "systemctl is-active ppanel-agent.service; systemctl show -p FragmentPath,DropInPaths ppanel-agent",
                check=False)
    step("Center up with a catalog signed at run time; p1 agent = hardened ppanel-agent.service (+ firewall drop-in), "
         "p2 agent run directly; both online", unit.startswith("active") and "firewall.conf" in unit, fatal=True,
         retired=retired, unit=unit.replace("\n", " | "))

    rt = poll(lambda: (lambda d: d if d.get("factsReportedAt") else None)(
        call("GET", f"/servers/{s1}/runtimes", admin, expect=200)[1]["data"]), 120, 3, "p1 plugin facts", fatal=False)
    step("p1 heartbeat carries the P12 facts (adapters / runtimes / databases)", bool(rt),
         factsReportedAt=(rt or {}).get("factsReportedAt"))

    # ================================================================ T1 catalog + fail2ban
    _, cat = call("GET", "/plugins?limit=100", op, expect=200)
    entries = {e["id"]: e for e in data_list(cat, "items")}
    f2b, redis, nginx = entries.get("fail2ban", {}), entries.get("redis", {}), entries.get("nginx", {})
    step("T1 catalog: fail2ban trusted + installable; unsupported entries (nginx) listed but not installable",
         f2b.get("trust") == "trusted" and f2b.get("installable") is True and nginx and nginx.get("installable") is False
         and nginx.get("support") == "unsupported", fail2ban=f2b.get("installable"), nginx=nginx.get("notInstallableReason"))
    step("T1 a manifest with a broken signature is untrusted and not installable",
         redis.get("trust") == "untrusted" and redis.get("installable") is False, trustError=redis.get("trustError"))

    plan, ex, opr = run_plugin(op, approver, "fail2ban", s1, {"sshJail": True, "banTime": "1h", "maxRetry": "5"})
    step("T1 fail2ban plan: preflight ok on p1", plan["status"] in ("ready", "awaiting_approval") or opr is not None,
         status=plan["status"], findings=plan_findings(plan))
    res = (opr or {}).get("result") or {}
    pong = node(P1, "fail2ban-client ping 2>&1", check=False)
    jails = node(P1, "fail2ban-client status 2>&1 | tail -1", check=False)
    step("T1 fail2ban installed + verified (dpkg ii, service active, ping -> pong, sshd jail)",
         opr and opr["status"] == "succeeded" and res.get("status") == "installed" and dpkg_installed(P1, "fail2ban")
         and node(P1, "systemctl is-active fail2ban", check=False) == "active" and "pong" in pong and "sshd" in jails,
         op=(opr or {}).get("status"), result=res.get("status"), checks=(res.get("verify") or {}).get("checks"))
    step("T1 package operations ran in the transient unit ppanel-plugin-<operationId> (privilege separation)",
         opr and transient_unit_ran(opr["id"]), operationId=(opr or {}).get("id"))
    _, _, ropr = run_plugin(op, approver, "fail2ban", s1, action="restart")
    rres = (ropr or {}).get("result") or {}
    step("T1 fail2ban restart -> restarted, active again",
         ropr and rres.get("status") == "restarted" and node(P1, "systemctl is-active fail2ban", check=False) == "active",
         result=rres.get("status"))

    # ================================================================ T2 safe failures
    pre2 = dpkg_state(P2)
    plan, _, _ = run_plugin(op, approver, "fail2ban", s2)
    step("T2 Debian 12 node -> UNSUPPORTED_OS, nothing installed",
         plan["status"] == "blocked" and "UNSUPPORTED_OS" in plan_findings(plan) and dpkg_state(P2) == pre2,
         findings=plan_findings(plan))

    node(P1, "systemd-run --unit=lab-port-squatter --quiet --collect /usr/bin/systemd-socket-activate "
             "-l 0.0.0.0:5432 /bin/cat")
    time.sleep(1)
    plan, _, _ = run_plugin(op, approver, "postgresql", s1, {"bind": "localhost", "port": 5432}, "16")
    node(P1, "systemctl stop lab-port-squatter", check=False)
    step("T2 a listener already on 5432 -> PostgreSQL PORT_IN_USE (blocked, nothing installed)",
         plan["status"] == "blocked" and "PORT_IN_USE" in plan_findings(plan) and not dpkg_installed(P1, "postgresql-16"),
         findings=plan_findings(plan))

    install_conflict_stub()
    plan, _, _ = run_plugin(op, approver, "docker-engine", s1, {}, "archive")
    node(P1, "dpkg --purge podman-docker >/dev/null", check=False)
    step("T2 docker-engine with podman-docker installed -> PACKAGE_CONFLICT (blocked)",
         plan["status"] == "blocked" and "PACKAGE_CONFLICT" in plan_findings(plan) and not dpkg_installed(P1, "docker.io"),
         findings=plan_findings(plan))

    pre1 = dpkg_state(P1)
    plan, _, popr = run_plugin(op, approver, "php-fpm", s1, {"extMbstring": True, "extXml": True}, "8.3")
    pres = (popr or {}).get("result") or {}
    inst = [i for i in server_plugins(op, s1) if i.get("pluginId") == "php-fpm"]
    step("T2 forced verify failure (lab hook) -> rolled_back, dpkg state identical, recovery text present",
         popr and popr["status"] == "rolled_back" and pres.get("status") == "rolled_back" and dpkg_state(P1) == pre1
         and bool(popr.get("recovery") or pres.get("recovery")) and not dpkg_installed(P1, "php8.3-fpm")
         and (not inst or inst[0].get("state") == "rolled_back"),
         op=(popr or {}).get("status"), state=inst[0].get("state") if inst else None,
         recovery=(popr or {}).get("recovery") or pres.get("recovery"))

    # ================================================================ T3 injection
    node(P1, "rm -f /tmp/p12-canary")
    dpkg_log = node(P1, "wc -l < /var/log/dpkg.log", check=False)
    hostile = {
        "shell in enum": ("postgresql", {"bind": "; rm -rf / ; touch /tmp/p12-canary"}),
        "command substitution": ("postgresql", {"bind": "$(touch /tmp/p12-canary)"}),
        "option flag": ("postgresql", {"bind": "--config=/etc/shadow"}),
        "newline": ("postgresql", {"bind": "localhost\n0.0.0.0"}),
        "public bind": ("postgresql", {"bind": "any"}),
        "package via option": ("php-fpm", {"extMbstring": True, "packages": "netcat-openbsd"}),
        "port string": ("postgresql", {"port": "5432; id"}),
        "enum outside values": ("fail2ban", {"banTime": "1h; reboot"}),
    }
    bad = {}
    for name, (plugin, opts) in hostile.items():
        st, r = create_plan(op, plugin, s1, opts, expect=None)
        bad[name] = (st, err(r))
    step("T3 hostile options -> 422 INVALID_OPTION at the API (no plan)",
         all(v == (422, "INVALID_OPTION") for v in bad.values()), results=bad)
    st, r = create_plan(op, "postgresql", s1, {}, "../../etc", expect=None)
    step("T3 hostile versionId refused", st in (404, 409, 422), status=st, code=err(r))
    unk = entries.get("e2e-unknown-adapter", {})
    st, r = create_plan(op, "e2e-unknown-adapter", s1, {}, expect=None)
    step("T3 signed manifest with an unknown adapter -> not installable (ADAPTER_MISSING), plan refused",
         unk.get("installable") is False and st in (409, 422), reason=unk.get("notInstallableReason"), status=st,
         code=err(r))
    off = entries.get("e2e-node-offlist", {})
    step("T3 artifact URL off the trust list -> manifest untrusted", off.get("trust") == "untrusted",
         trustError=off.get("trustError"), detail=(off.get("trustDetail") or "")[:200])
    plan, ex, bopr = run_plugin(op, approver, "e2e-node-badsha", s1, {}, NODE_APP_VERSION)
    bres = (bopr or {}).get("result") or {}
    berr = ((bopr or {}).get("error") or {}).get("code") or ((bres.get("error") or {}).get("code"))
    left = node(P1, f"ls /opt/ppanel/runtimes/node/ 2>/dev/null | grep -c {NODE_APP_VERSION} || true", check=False)
    step("T3 sha256 mismatch on the Node tarball -> UNTRUSTED_SOURCE at the agent, nothing extracted",
         bopr and bopr["status"] == "failed" and berr == "UNTRUSTED_SOURCE" and left.strip() in ("", "0"),
         op=(bopr or {}).get("status"), code=berr, plan=plan["status"])
    step("T3 nothing executed: canary absent, dpkg.log unchanged",
         node(P1, "test -e /tmp/p12-canary && echo yes || echo no", check=False) == "no"
         and node(P1, "wc -l < /var/log/dpkg.log", check=False) == dpkg_log, dpkgLogLines=dpkg_log)

    # ================================================================ runtimes
    _, _, nsys = run_plugin(op, approver, "nodejs-system", s1, {}, "archive")
    host_node = node(P1, "node -v", check=False)
    _, _, napp = run_plugin(op, approver, "nodejs-app", s1, {}, NODE_APP_VERSION)
    app_node = node(P1, f"/opt/ppanel/runtimes/node/{NODE_APP_VERSION}/bin/node -v", check=False)
    step("RT nodejs-system (archive) + nodejs-app side by side; host node unchanged by the app runtime",
         nsys and nsys["status"] == "succeeded" and napp and napp["status"] == "succeeded"
         and app_node == f"v{NODE_APP_VERSION}" and host_node.startswith("v18.") and node(P1, "node -v") == host_node,
         hostNode=host_node, appNode=app_node, nsys=(nsys or {}).get("status"), napp=(napp or {}).get("status"))
    rtv = poll(lambda: (lambda d: d if any(n.get("scope") == "app" for n in d.get("node") or []) else None)(
        call("GET", f"/servers/{s1}/runtimes", op, expect=200)[1]["data"]), 150, 5, "runtimes fact", fatal=False) or {}
    step("RT GET /servers/:id/runtimes lists system + app node", bool(rtv),
         node=[(n.get("version"), n.get("scope"), n.get("managedBy")) for n in rtv.get("node") or []])
    st, a = call("POST", "/applications", op, {"serverId": s1, "name": f"p12-app-{TAG}", "environment": "uat",
                                               "domains": [f"p12-{TAG}.lab.test"], "containerPort": 8080})
    app_id = (a.get("data") or {}).get("id")
    if app_id:
        _, b = call("POST", f"/applications/{app_id}/runtime-binding", op,
                    {"runtime": "node", "version": NODE_APP_VERSION, "scope": "app"}, expect=(200, 201))
        step("RT runtime binding recorded (host untouched)", (b.get("data") or {}).get("version") == NODE_APP_VERSION
             and node(P1, "node -v") == host_node, binding=b.get("data"))
        st, r = create_plan(op, "nodejs-app", s1, {}, NODE_APP_VERSION, action="uninstall", expect=None)
        code = err(r)
        if st == 201:
            plan = wait_plan(op, r["data"]["planId"])
            st, ex, _ = execute(op, approver, plan) if plan["status"] in ("ready", "awaiting_approval") else (0, {}, None)
            code = err(ex)
        step("RT removing a bound runtime -> 409 RUNTIME_IN_USE; runtime still there",
             st == 409 and code == "RUNTIME_IN_USE" and node(P1, f"test -x /opt/ppanel/runtimes/node/{NODE_APP_VERSION}/bin/node && echo ok", check=False) == "ok",
             status=st, code=code)
    else:
        step("RT application for the binding created", False, status=st, error=a.get("error"))

    # ================================================================ T4 PostgreSQL
    _, _, pg = run_plugin(op, approver, "postgresql", s1, {"bind": "localhost", "port": 5432}, "16")
    ss = node(P1, "ss -Htln 'sport = :5432'", check=False)
    addrs = sorted({ln.split()[3].rsplit(":", 1)[0] for ln in ss.splitlines() if ln.strip()})
    step("T4 PostgreSQL installed (bind localhost); ss: only 127.0.0.1 / [::1] on 5432",
         pg and pg["status"] == "succeeded" and addrs and all(a in ("127.0.0.1", "[::1]") for a in addrs),
         listeners=addrs, conf=node(P1, "cat /etc/postgresql/16/main/conf.d/ppanel.conf", check=False))
    dbs = poll(lambda: (lambda d: d if d.get("instances") and d["instances"][0].get("status") == "active" else None)(
        call("GET", f"/servers/{s1}/databases", op, expect=200)[1]["data"]), 60, 3, "database instance", fatal=False) or {}
    inst = (dbs.get("instances") or [{}])[0]
    step("T4 DatabaseInstance recorded (postgresql 16, localhost)", inst.get("bind") == "localhost" and inst.get("port") == 5432,
         instance={k: inst.get(k) for k in ("id", "version", "port", "bind", "listenAddress", "status")})
    mdb = None
    if inst.get("id"):
        _, acc = call("POST", f"/database-instances/{inst['id']}/databases", op, {"name": "shop", "ownerRole": "shop_app"},
                      step_up=True, expect=202)
        dop = acc["data"]["operation"]
        dop = poll(lambda: (lambda o: o if o["status"] in ("succeeded", "failed") else None)(
            call("GET", f"/database-operations/{dop['id']}", op, expect=200)[1]["data"]), 180, 3, "db create")
        mdb = acc["data"]["database"]
        roles = node(P1, "runuser -u postgres -- psql -Atc \"select rolname, rolsuper, rolcreatedb, rolcreaterole from "
                         "pg_roles where rolname='shop_app'\"", check=False)
        owner = node(P1, "runuser -u postgres -- psql -Atc \"select pg_get_userbyid(datdba) from pg_database where "
                         "datname='shop'\"", check=False)
        step("T4 database + role created; role has no SUPERUSER/CREATEDB/CREATEROLE; role owns the database",
             dop["status"] == "succeeded" and roles == "shop_app|f|f|f" and owner == "shop_app",
             op=dop["status"], role=roles, error=dop.get("error"))
        params = psql("select coalesce(params::text,'') from jobs where type = 'db.postgres.create' "
                      f"and server_id = '{s1}' order by created_at desc limit 1")
        stored = node(P1, "runuser -u postgres -- psql -Atc \"select rolpassword from pg_authid where "
                          "rolname='shop_app'\"", check=False)
        api_text = "\n".join(responses)
        step("T4 password never in an API response or the job record (params redacted; server stores a SCRAM verifier)",
             "[REDACTED]" in params and stored.startswith("SCRAM-SHA-256$") and '"password"' not in api_text,
             jobParams=params[:200])
        node(P1, "runuser -u postgres -- psql -d shop -v ON_ERROR_STOP=1 -qc \"set role shop_app; create table "
                 "customers(id int primary key, name text); insert into customers select g, 'c'||g from "
                 "generate_series(1,42) g;\"")
        step("T4 seeded shop.customers (42 rows) as the owner role",
             node(P1, "runuser -u postgres -- psql -d shop -Atc 'select count(*) from customers'", check=False) == "42")

    # backup -> run -> scratch restore (P6 machinery; managed_database target)
    if "--no-backup" in sys.argv:
        for n in ("T4 backup policy via POST /managed-databases/:id/backup-policy",
                  "T4 backup run uploaded (managed_database target, helper on the host network)",
                  "T4 isolated scratch restore verified; restored rows match"):
            blocked(n, "needs the P6 lab on p1 (lab-backup rest-server, lab-registry helper image, host restic, "
                       "agent backup.enabled) — skipped with --no-backup")
    elif mdb:
        backup_part(op, approver, admin, s1, mdb)
    else:
        step("T4 backup chain", False, reason="no managed database")
    finish(0)


def read_env(path):
    out = {}
    with open(path) as f:
        for ln in f:
            if "=" in ln and not ln.startswith("#"):
                k, v = ln.strip().split("=", 1)
                out[k] = v
    return out


def find_rows(obj, table):
    """Row count of <schema>.<table> anywhere in a verification result."""
    if isinstance(obj, dict):
        n = obj.get("name")
        if isinstance(n, str) and n.split(".")[-1] == table and isinstance(obj.get("rows"), int):
            return obj["rows"]
        for v in obj.values():
            r = find_rows(v, table)
            if r is not None:
                return r
    elif isinstance(obj, list):
        for v in obj:
            r = find_rows(v, table)
            if r is not None:
                return r
    return None


def backup_part(op, approver, admin, sid, mdb):
    """T4 backup chain on p1 (P6 machinery, `source: managed_database` target):
    1. Docker Engine on p1 through the plugin flow (docker-engine is high risk -> second-person approval);
    2. `p12-plugins.sh backup-up`: lab-backup-p12 (rest-server, append-only, per-node user generated now),
       helper image in lab-registry, restic on p1, backup.enabled in p1's agent config, repo init;
    3. repository + access via the API, POST /managed-databases/:id/backup-policy, run, isolated restore test."""
    _, _, dk = run_plugin(op, approver, "docker-engine", sid, {}, "archive")
    step("T4 prerequisite: Docker Engine on p1 through the plugin flow (high risk -> approved by a second person)",
         dk and dk["status"] == "succeeded" and node(P1, "systemctl is-active docker", check=False) == "active",
         op=(dk or {}).get("status"))
    sh(LAB, "backup-up", timeout=1800)
    srv = poll(lambda: (lambda d: d if d["status"] == "online" and "backup" in (d.get("capabilities") or []) else None)(
        call("GET", f"/servers/{sid}", admin, expect=200)[1]["data"]), 180, 3, "p1 online with backup capability",
        fatal=False)
    step("T4 prerequisite: p1 agent restarted with backup.enabled (restic + helper image), capability `backup`",
         bool(srv), capabilities=(srv or {}).get("capabilities"))
    creds = read_env(f"{ROOT}/.lab/backup-p12/node-p1.env")
    _, repo = call("POST", "/backup-repositories", admin, {"name": f"p12-{TAG}", "kind": "rest",
                                                           "baseUrl": "http://lab-backup-p12:8000"}, expect=201)
    rid = repo["data"]["id"]
    call("PUT", f"/backup-repositories/{rid}/servers/{sid}", admin,
         {"restUser": creds["PPANEL_LAB_P12_BK_USER"], "restPassword": creds["PPANEL_LAB_P12_BK_REST_PASSWORD"],
          "repoPassword": creds["PPANEL_LAB_P12_BK_REPO_PASSWORD"]}, expect=(200, 201))
    call("POST", f"/backup-repositories/{rid}/servers/{sid}/initialized", admin, {"initialized": True},
         expect=(200, 201))
    _, pol = call("POST", f"/managed-databases/{mdb['id']}/backup-policy", op,
                  {"repositoryId": rid, "schedule": {"cron": "30 2 * * *", "timezone": "Asia/Bangkok"}},
                  step_up=True, expect=201)
    pdata = pol.get("data") or {}
    pid = pdata.get("id") or (pdata.get("policy") or {}).get("id")
    tg = (pdata.get("targets") or (pdata.get("policy") or {}).get("targets") or [{}])[0]
    step("T4 backup policy via POST /managed-databases/:id/backup-policy (postgres, source managed_database)",
         bool(pid) and tg.get("source") == "managed_database", target=tg)
    _, r = call("POST", f"/backup-policies/{pid}/run", op, None, {"Idempotency-Key": str(uuid.uuid4())},
                expect=(200, 201, 202))
    rd = r.get("data") or {}
    run_id = (rd.get("run") or {}).get("id") or rd.get("id")
    run = poll(lambda: (lambda d: d if d["status"] in ("uploaded", "failed", "expired", "cancelled") else None)(
        call("GET", f"/backup-runs/{run_id}", op, expect=200)[1]["data"]), 900, 5, "backup run")
    step("T4 backup run uploaded (managed_database target, pg_dump helper on p1's host network)",
         run["status"] == "uploaded", status=run["status"], error=run.get("error"))
    if run["status"] != "uploaded":
        return
    # managed dumps are restored ONLY by the isolated restore test (scratch DB container, never in place)
    call("POST", f"/backup-runs/{run_id}/verify", op, {"level": "restore_test"}, expect=(201, 202))
    ver = poll(lambda: (lambda d: next((v for v in d.get("verifications") or [] if v["level"] == "restore_test"
                                         and v["status"] != "running"), None))(
        call("GET", f"/backup-runs/{run_id}", op, expect=200)[1]["data"]), 900, 5, "restore test")
    res = ver.get("result") or {}
    rows = find_rows(res, "customers")
    left = node(P1, "docker ps -aq --filter name=ppanel-restore-", check=False)
    orig = node(P1, "runuser -u postgres -- psql -d shop -Atc 'select count(*) from customers'", check=False)
    step("T4 isolated scratch restore verified (scratch DB container, never in place); restored rows match",
         ver["status"] == "passed" and rows == 42 and orig == "42" and not left,
         status=ver["status"], restoredRows=rows, originalRows=orig, error=ver.get("error"))


if __name__ == "__main__":
    try:
        main()
    except SystemExit as e:
        if isinstance(e.code, str):
            print("ERROR " + e.code, flush=True)
            results.append({"step": "aborted", "ok": False, "error": e.code})
            finish(1)
        raise
    except Exception as e:  # noqa: BLE001
        results.append({"step": "aborted", "ok": False, "error": repr(e)})
        print("ERROR " + repr(e), flush=True)
        finish(1)
