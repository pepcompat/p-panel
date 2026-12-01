#!/usr/bin/env python3
"""pPanel P11 lab E2E: real Center API (firewall policies + rollouts) + real Go agents on lab-node-f1 (nftables)
and lab-node-f2 (UFW active) + lab-do-fake (DigitalOcean Cloud Firewalls).

Covers docs/P11_FIREWALL_CONTRACT.md §8:
  T1  a version without inbound SSH from the Center (default drop) -> 422 MANAGEMENT_LOCKOUT / LOCKOUT_SSH, nothing
      created, no firewall job queued, the node's table unchanged; same for an egress default-drop that cuts the Center
      gateway (LOCKOUT_CENTER_PATH).
  T2  valid apply on f1 (committed), then a second version + `p11-fw.sh cut node-f1` right after pending_confirm ->
      no confirm -> the host watchdog restores the previous `inet ppanel` table at the deadline (checked with nft in
      the node) -> `restore` -> the agent reports outcome rolled_back -> target rolled_back. Variant: kill the agent
      right after apply -> the detached watchdog still restores; the restarted agent reports the outcome.
  T3  production shared (group) policy on f1+f2 -> awaiting_approval; start before approval refused; self-approval
      403 SELF_APPROVAL_FORBIDDEN; second person approves with step-up -> canary (f1) committed before f2 starts ->
      completed with per-target verification. Then a failing second target -> partially_applied -> retry -> completed.
  T4  external rules added by hand (`nft add table inet p11external ...`, an untagged UFW rule) are reported as
      external and still present after an apply; an edit inside `inet ppanel` -> drift -> rollout 422
      DRIFT_UNREVIEWED until reviewed; then the apply replaces only pPanel's table.
  DO  cloud firewall listed from lab-do-fake; write refused until firewallWrite; apply (PUT) + Center-side rollback
      (PUT of the previous rules) on simulated verification failure (agents stopped -> no heartbeats).

Prereqs: dev compose up + prisma migrations applied (incl. 20261201100000_p11_firewall); agent built
(make -C apps/agent build); Center API built (pnpm --filter @ppanel/api build, or pass --build); NOTHING listening on
:4000/:4443. lab-node-f1/f2 + lab-do-fake are started by this script if needed (scripts/lab/p11-fw.sh up).
Run: python3 -I scripts/lab/e2e_p11.py [--build] [--partial-mode backend|agent-stop] [--skip-do]
                                        [--out docs/evidence/<date>/p11-e2e.json]
Lab only: talks to localhost, the ppanel-lab containers, lab-do-fake and the dev Postgres container (read-only
queries). Never touches a real host firewall or a real DigitalOcean account.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import signal
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _labauth  # noqa: E402 - SEC-P14-01: lab owner login with TOTP + step-up for user creation

ROOT = os.path.abspath(os.path.dirname(os.path.abspath(__file__)) + "/../..")
API = "http://localhost:4000/api/v1"
AGENT = "/opt/ppanel-agent/ppanel-agent-linux-arm64"
AGENT_CFG = "/etc/ppanel-agent/config.yaml"
F1, F2 = "ppanel-lab-node-f1", "ppanel-lab-node-f2"
SSH_PORT = {F1: 52231, F2: 52232}
SSH_USER = "ops"
FW = f"{ROOT}/scripts/lab/p11-fw.sh"
DO_BASE = "http://127.0.0.1:58090"
DO_WRITE_TOKEN = os.environ.get("LAB_DO_WRITE_TOKEN", "lab-do-write-token-not-a-secret")
DO_FW_ID = "fb6045f1-0000-4000-8000-00000000f001"  # lab-p11-web (droplets lab-node-f1 / f2)
PG = os.environ.get("PPANEL_E2E_PG_CONTAINER", "ppanel-dev-postgres-1")
TAG = str(int(time.time()) % 100000)
ROLLBACK_SEC = 45      # committed paths: verification must finish before deadline - 15 s
ROLLBACK_SEC_FAIL = 30  # T2 restore paths
PARTIAL_MODE = sys.argv[sys.argv.index("--partial-mode") + 1] if "--partial-mode" in sys.argv else "backend"
results = []
api_proc = None
agents_started = set()
LABNET_GW = None
CENTER_DEST = None


def step(name, ok, fatal=False, **info):
    results.append({"step": name, "ok": bool(ok), **info})
    print(("PASS " if ok else "FAIL ") + name + ("  " + json.dumps(info, default=str)[:600] if info else ""),
          flush=True)
    if not ok and fatal:
        finish(1)
    return ok


def finish(code):
    cleanup()
    out = sys.argv[sys.argv.index("--out") + 1] if "--out" in sys.argv else \
        f"{ROOT}/docs/evidence/{time.strftime('%Y-%m-%d', time.gmtime())}/p11-e2e.json"
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    with open(out, "w") as f:
        json.dump({"ranAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "suite": "p11-e2e",
                   "contract": "docs/P11_FIREWALL_CONTRACT.md §8", "labnetGateway": LABNET_GW,
                   "centerDestCidr": CENTER_DEST, "partialMode": PARTIAL_MODE, "steps": results}, f, indent=2,
                  default=str)
    failed = [r["step"] for r in results if not r["ok"]]
    print(f"\n{sum(r['ok'] for r in results)}/{len(results)} steps passed" +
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
        self.token, self.id, self.last_step = None, None, 0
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
        self.id = (data.get("user") or {}).get("id") or self.id
        self._step_up = None

    def code(self):
        """A TOTP code from a window not used before (codes are single-use per 30 s window)."""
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
    try:
        payload = json.loads(text) if text else {}
    except ValueError:
        payload = {"raw": text[:300]}
    if expect is not None and st not in (expect if isinstance(expect, tuple) else (expect,)):
        raise SystemExit(f"{method} {path} -> {st} (expected {expect}): {text[:900]}")
    return st, payload


def err(payload):
    return (payload.get("error") or {}).get("code") if isinstance(payload, dict) else None


def err_details(payload):
    return (payload.get("error") or {}).get("details") if isinstance(payload, dict) else None


def data_list(payload, *keys):
    d = payload.get("data")
    if isinstance(d, dict):
        for k in keys:
            if isinstance(d.get(k), list):
                return d[k]
    return d if isinstance(d, list) else []


def sh(*argv, check=True, timeout=300, stdin=None):
    p = subprocess.run(list(argv), capture_output=True, text=True, timeout=timeout, input=stdin)
    if check and p.returncode != 0:
        raise SystemExit(f"command failed: {argv}: {(p.stderr or p.stdout)[:400]}")
    return p.stdout.strip()


def node(c, cmd, check=True, timeout=120):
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


def nft_table(c):
    """`nft list table inet ppanel` inside the node ('' when absent)."""
    return node(c, "nft list table inet ppanel 2>/dev/null || true", check=False)


def nft_rule_ids(c):
    return sorted(set(re.findall(r'comment "ppanel:rule:([a-z0-9-]+)', nft_table(c))))


def ufw_status(c):
    return node(c, "ufw status numbered 2>&1 || true", check=False)


def ufw_tagged_ids(c):
    return sorted(set(re.findall(r"# ppanel:([a-z0-9-]+):[0-9a-f]{8}", ufw_status(c))))


def outcome_file(c, apply_id):
    raw = node(c, f"cat /var/lib/ppanel-agent/firewall/{apply_id}/outcome.json 2>/dev/null || true", check=False)
    try:
        return json.loads(raw) if raw else None
    except ValueError:
        return None


def ssh_banner(port, timeout=4):
    import socket
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        s.settimeout(timeout)
        return s.recv(32).startswith(b"SSH-2.0-")
    except OSError:
        return False


def firewall_jobs(sid):
    return int(psql(f"select count(*) from jobs where server_id = '{sid}' and type like 'firewall.%'") or 0)


# ---------------------------------------------------------------- Center + agents

def start_api(**extra):
    global api_proc
    env = dict(os.environ,
               API_HOST="0.0.0.0",
               PPANEL_PUBLIC_GATEWAY_URL="https://host.docker.internal:4443",
               PPANEL_GATEWAY_HOSTNAMES="localhost,host.docker.internal",
               PPANEL_PUBLIC_API_URL="http://host.docker.internal:4000",
               PPANEL_SSH_LAB_ENDPOINTS=f"127.0.0.1:{SSH_PORT[F1]},127.0.0.1:{SSH_PORT[F2]}",
               PPANEL_CENTER_SOURCE_CIDRS=f"{LABNET_GW}/32",
               PPANEL_CENTER_DEST_CIDRS=f"{CENTER_DEST}/32",
               PPANEL_DO_API_BASE=DO_BASE,
               PPANEL_FIREWALL_SWEEP_INTERVAL_MS="2000",
               **extra)
    os.makedirs(f"{ROOT}/.lab/evidence", exist_ok=True)
    log = open(f"{ROOT}/.lab/evidence/e2e-p11-api.log", "a")
    log.write(f"\n=== start {time.strftime('%H:%M:%S')} extra={extra}\n")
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
    time.sleep(1)


def stop_agent(c, sig="TERM"):
    node(c, f"pkill -{sig} -f '[p]panel-agent-linux-arm64 run' || true", check=False)


def kill_agent(c):
    stop_agent(c, "KILL")


def start_agent(c):
    sh("docker", "exec", "-d", c, "sh", "-c", f"{AGENT} run --config {AGENT_CFG} >> /var/log/ppanel-agent.log 2>&1")
    agents_started.add(c)


def attached(c):
    return "yes" in sh("docker", "inspect", "-f", "{{if index .NetworkSettings.Networks \"ppanel-lab-net\"}}yes{{end}}",
                       c, check=False)


def watchdogs(c):
    return [x for x in node(c, "ps -eo pid,args | grep '[f]irewall-watchdog' || true", check=False).splitlines() if x]


def cleanup():
    for c in list(agents_started):
        try:
            stop_agent(c)
        except Exception:  # noqa: BLE001 - best effort
            pass
    for c in (F1, F2):  # never leave a node cut off labnet
        try:
            if not attached(c):
                sh(FW, "restore", c.replace("ppanel-lab-", ""), check=False)
        except Exception:  # noqa: BLE001 - best effort
            pass
    stop_api()
    print("cleanup: agents stopped, Center stopped; listeners left: " +
          json.dumps({p: listening(p) for p in ("4000", "4443")}), flush=True)


def enroll(admin, c, name, environment):
    _, e = call("POST", "/enrollments", admin, {"name": name, "environment": environment, "ttlMinutes": 10},
                expect=201)
    stop_agent(c)
    node(c, "find /var/lib/ppanel-agent -mindepth 1 -delete")
    out = sh("docker", "exec", c, "env", "PPANEL_DEV_INSECURE_ENROLL=1", AGENT, "enroll", "--config", AGENT_CFG,
             "--center", "http://host.docker.internal:4000", "--token", e["data"]["token"])
    start_agent(c)
    return out.split("serverId=")[1].split()[0]


def server(admin, sid):
    return call("GET", f"/servers/{sid}", admin, expect=200)[1]["data"]


def fw_server(user, sid):
    return call("GET", f"/firewall/servers/{sid}", user, expect=200)[1]["data"]


def inspect_now(op, sid, after=None, timeout=90):
    """POST inspect and wait for an observation newer than `after` (ISO string)."""
    before = (fw_server(op, sid).get("observation") or {}).get("inspectedAt")
    call("POST", f"/firewall/servers/{sid}/inspect", op, {}, expect=202)

    def newer():
        obs = fw_server(op, sid).get("observation") or {}
        t = obs.get("inspectedAt")
        return obs if t and t != before and (after is None or t > after) else None

    return poll(newer, timeout, 2, "new firewall observation")


# ---------------------------------------------------------------- policies + rollouts

def policy(op, name, rules, defaults, target_kind="host"):
    _, p = call("POST", "/firewall/policies", op, {"name": name, "description": "p11 e2e", "targetKind": target_kind},
                expect=201)
    pid = p["data"]["id"]
    v = version(op, pid, rules, defaults)
    return pid, v


def version(op, pid, rules, defaults, note="p11 e2e"):
    _, v = call("POST", f"/firewall/policies/{pid}/versions", op, {"rules": rules, "defaults": defaults, "note": note},
                expect=201)
    return v["data"]


def assign(op, pid, scope_type, scope_id, priority=100):
    _, a = call("POST", f"/firewall/policies/{pid}/assignments", op,
                {"scopeType": scope_type, "scopeId": scope_id, "priority": priority}, expect=201)
    return a["data"]["id"]


def unassign(op, aid):
    call("DELETE", f"/firewall/assignments/{aid}", op, expect=(200, 204))


def create_rollout(op, pid, vid, expect=(201, 422), **kw):
    body = {"policyId": pid, "versionId": vid, "rollbackAfterSec": kw.pop("rollbackAfterSec", ROLLBACK_SEC)}
    body.update(kw)
    return call("POST", "/firewall/rollouts", op, body, expect=expect)


def rollout(user, rid):
    return call("GET", f"/firewall/rollouts/{rid}", user, expect=200)[1]["data"]


def start(op, rid, acks=None, expect=200):
    return call("POST", f"/firewall/rollouts/{rid}/start", op, {"acknowledgedRisks": acks or []}, expect=expect,
                step_up=True)


def wait_rollout(user, rid, statuses, timeout=240, every=2):
    return poll(lambda: (lambda r: r if r["status"] in statuses else None)(rollout(user, rid)), timeout, every,
                f"rollout {rid} in {statuses}")


def target_of(r, sid):
    return next((t for t in r.get("targets") or [] if t.get("serverId") == sid), None)


def tsum(t):
    return {k: (t or {}).get(k) for k in ("stage", "position", "status", "applyId", "errorCode", "error",
                                          "verification", "deadline")}


def lockout_codes(payload):
    codes = {err(payload)}
    for t in (err_details(payload) or {}).get("targets") or []:
        for f in t.get("findings") or []:
            codes.add(f.get("code"))
    return {c for c in codes if c}


def high_acks(r):
    return list(r.get("requiredAcknowledgements") or [])


def run_rollout(op, pid, vid, approver=None, timeout=300, **kw):
    """create -> (approve) -> start -> wait terminal; returns (create payload, final rollout)."""
    st, cr = create_rollout(op, pid, vid, expect=201, **kw)
    rid = cr["data"]["id"]
    if cr["data"]["status"] == "awaiting_approval" and approver:
        call("POST", f"/firewall/rollouts/{rid}/approve", approver, {"planHash": cr["data"].get("planHash")},
             expect=200, step_up=True)
    start(op, rid, high_acks(cr["data"]))
    final = wait_rollout(op, rid, ("completed", "partially_applied", "failed", "restored", "cancelled"), timeout)
    return cr["data"], final


# ---------------------------------------------------------------- preflight + earlier runs

def labnet_gateway():
    out = sh("docker", "network", "inspect", "-f", "{{range .IPAM.Config}}{{.Gateway}} {{end}}", "ppanel-lab-net")
    gw = out.split()[0] if out.split() else ""
    if not re.match(r"^\d+\.\d+\.\d+\.\d+$", gw):
        raise SystemExit(f"cannot determine the labnet gateway: {out!r}")
    return gw


def reset_node_firewalls():
    """Lab-only: pristine firewall state (no pending applies may exist: agents are stopped first)."""
    for c in (F1, F2):
        stop_agent(c)
        node(c, "pkill -f '[f]irewall-watchdog' || true", check=False)
        node(c, "nft delete table inet ppanel 2>/dev/null; nft delete table inet p11external 2>/dev/null; "
                "rm -rf /var/lib/ppanel-agent/firewall; true", check=False)
    # f2: only the operator's rule set: drop every pPanel-tagged rule and the e2e's own foreign rule
    for _ in range(50):
        m = re.findall(r"^\[\s*(\d+)\].*# (?:ppanel:|p11-e2e-foreign)", ufw_status(F2), re.M)
        if not m:
            break
        node(F2, f"ufw --force delete {m[-1]} >/dev/null", check=False)
    http("POST", DO_BASE + "/_lab/firewalls/reset")


def preflight():
    global LABNET_GW, CENTER_DEST
    healthy = all(sh("docker", "inspect", "-f", "{{.State.Health.Status}}", c, check=False) == "healthy"
                  for c in (F1, F2, "ppanel-lab-do-fake"))
    if not healthy:
        sh(FW, "up", timeout=1200)
    for c in (F1, F2):
        if not attached(c):
            sh(FW, "restore", c.replace("ppanel-lab-", ""))
    for p in ("4000", "4443"):
        if listening(p):
            raise SystemExit(f"something is already listening on :{p}; stop it first")
    if not os.path.exists(f"{ROOT}/apps/api/dist/main.js"):
        raise SystemExit("apps/api/dist/main.js missing: pnpm --filter @ppanel/api build (or pass --build)")
    if psql("select to_regclass('firewall_rollouts') is not null") != "t":
        raise SystemExit("P11 migration not applied (firewall_rollouts missing): "
                         "pnpm --filter @ppanel/api prisma migrate deploy")
    LABNET_GW = labnet_gateway()
    CENTER_DEST = node(F1, "getent ahostsv4 host.docker.internal | awk 'NR==1{print $1}'")
    if not re.match(r"^\d+\.\d+\.\d+\.\d+$", CENTER_DEST or ""):
        raise SystemExit(f"cannot resolve host.docker.internal inside {F1}: {CENTER_DEST!r}")
    status = ufw_status(F2)
    if not status.startswith("Status: active"):
        raise SystemExit(f"UFW is not active on {F2}: {status[:200]}")
    reset_node_firewalls()


def retire_previous(admin, op):
    page, old = 1, []
    while True:
        _, ss = call("GET", f"/servers?limit=100&page={page}", admin, expect=200)
        data = ss.get("data") or []
        old += [s for s in data if s["name"].startswith("p11-") and s["status"] != "revoked"]
        if len(data) < 100:
            break
        page += 1
    for s in old:
        call("POST", f"/servers/{s['id']}/revoke", op, None, step_up=True)
    _, ps = call("GET", "/firewall/policies?limit=100", admin, expect=200)
    archived = 0
    for p in data_list(ps, "items"):
        if p["name"].startswith("p11-e2e-") and not p.get("archivedAt"):
            call("POST", f"/firewall/policies/{p['id']}/archive", op, {}, expect=(200, 409, 422))
            archived += 1
    return {"servers": len(old), "policies": archived}


def make_user(admin, label, bindings):
    pw = secrets.token_urlsafe(18)
    email = f"p11-{label}-{TAG}@ppanel.local"
    call("POST", "/users", admin, {"email": email, "password": pw, "displayName": f"P11 {label}",
                                   "bindings": bindings}, step_up=True, expect=201)
    u = User(email, pw)
    _, s = call("POST", "/auth/mfa/totp/setup", u, expect=200)
    u.totp_secret = urllib.parse.parse_qs(urllib.parse.urlparse(s["data"]["otpauthUrl"]).query)["secret"][0]
    call("POST", "/auth/mfa/totp/confirm", u, {"code": u.code()}, expect=200)
    return u


# ---------------------------------------------------------------- rules

def center_src():
    return [{"kind": "center"}]


def ssh_rule(ports):
    # 22 = sshd inside the node; 52231/52232 = the lab's published ports, which is what the Center's protected SSH flow
    # (P10 endpoint 127.0.0.1:5223x) is evaluated against (lab port mapping, see infra/lab/README.md P11)
    return {"id": "ssh-center", "direction": "in", "action": "allow", "protocol": "tcp", "ports": ports,
            "sources": center_src(), "comment": "Center SSH gateway"}


WEB = {"id": "web", "direction": "in", "action": "allow", "protocol": "tcp", "ports": "80,443"}
DEFAULT_DROP_IN = {"inbound": "drop", "outbound": "accept"}
ACCEPT = {"inbound": "accept", "outbound": "accept"}


# ---------------------------------------------------------------- main

def main():
    if "--build" in sys.argv:
        sh("pnpm", "--filter", "@ppanel/api", "build", timeout=900)
    preflight()
    start_api()
    admin = User("superadmin@ppanel.local", "password", _labauth.owner_secret(), _labauth.next_code)
    op = make_user(admin, "operator", [{"roleKey": "ops_admin", "scopeType": "global"}])
    op2 = make_user(admin, "approver", [{"roleKey": "ops_admin", "scopeType": "global"}])
    retired = retire_previous(admin, op)
    step("Center up (PPANEL_CENTER_SOURCE_CIDRS = labnet gateway, PPANEL_CENTER_DEST_CIDRS = host.docker.internal "
         "as seen by the nodes, PPANEL_SSH_LAB_ENDPOINTS for both sshd ports); operator + approver (TOTP)", True,
         fatal=True, labnetGateway=LABNET_GW, centerDest=CENTER_DEST, retired=retired)

    s1 = enroll(admin, F1, f"p11-node-f1-{TAG}", "uat")
    s2 = enroll(admin, F2, f"p11-node-f2-{TAG}", "uat")
    for sid in (s1, s2):
        poll(lambda: server(admin, sid)["status"] == "online", 120, 3, f"{sid} online")
    for sid, c in ((s1, F1), (s2, F2)):
        call("PUT", f"/servers/{sid}/ssh/endpoints", op,
             [{"path": "public", "host": "127.0.0.1", "port": SSH_PORT[c], "allowedUsers": [SSH_USER]}], expect=200)

    def detected(sid, kind):
        v = fw_server(admin, sid)
        return v if (v.get("backend") or {}).get("kind") == kind and v.get("observation") else None

    v1 = poll(lambda: detected(s1, "nftables"), 120, 3, "f1 nftables backend + first observation", fatal=False)
    v2 = poll(lambda: detected(s2, "ufw"), 120, 3, "f2 ufw backend + first observation", fatal=False)
    if not v1:
        inspect_now(op, s1)
        v1 = detected(s1, "nftables")
    if not v2:
        inspect_now(op, s2)
        v2 = detected(s2, "ufw")
    step("enrolled f1 (nftables) + f2 (UFW active), SSH endpoints 127.0.0.1:52231/52232, first observations "
         "(enrollment inspect)", bool(v1 and v2), fatal=True, f1=(v1 or {}).get("detection"),
         f2=(v2 or {}).get("detection"),
         f2External=len(((v2 or {}).get("observation") or {}).get("external", {}).get("ufw") or []))

    # ================================================================ T1 lockout prevention
    pid1, ver_drop = policy(op, f"p11-e2e-lockout-{TAG}", [WEB], DEFAULT_DROP_IN)
    a1 = assign(op, pid1, "server", s1)
    table_before, jobs_before = nft_table(F1), firewall_jobs(s1)
    _, val = call("POST", "/firewall/validate", op, {"policyId": pid1, "versionId": ver_drop["id"], "serverIds": [s1]},
                  expect=200)
    st, r = create_rollout(op, pid1, ver_drop["id"])
    codes = lockout_codes(r)
    _, rl = call("GET", f"/firewall/rollouts?policy_id={pid1}", op, expect=200)
    step("T1 inbound default drop without SSH from the Center -> 422 MANAGEMENT_LOCKOUT/LOCKOUT_SSH; validate shows "
         "LOCKOUT_SSH; no rollout row, no firewall job, table unchanged",
         st == 422 and "LOCKOUT_SSH" in codes and not data_list(rl, "items") and firewall_jobs(s1) == jobs_before
         and nft_table(F1) == table_before
         and "LOCKOUT_SSH" in json.dumps((val.get("data") or {})),
         status=st, codes=sorted(codes), validateRisk=(val.get("data") or {}).get("risk"))
    ver_egress = version(op, pid1, [ssh_rule("22,52231")], {"inbound": "accept", "outbound": "drop"})
    st, r = create_rollout(op, pid1, ver_egress["id"])
    codes = lockout_codes(r)
    step("T1 egress default drop cutting the Center gateway -> 422 LOCKOUT_CENTER_PATH; nothing queued, table unchanged",
         st == 422 and "LOCKOUT_CENTER_PATH" in codes and firewall_jobs(s1) == jobs_before
         and nft_table(F1) == table_before, status=st, codes=sorted(codes))
    unassign(op, a1)

    # ================================================================ T2 timed rollback
    pid2, t2v1 = policy(op, f"p11-e2e-f1-{TAG}", [ssh_rule("22,52231"), WEB], DEFAULT_DROP_IN)
    a2 = assign(op, pid2, "server", s1)
    cr, fin = run_rollout(op, pid2, t2v1["id"])
    t = target_of(fin, s1)
    base_ids = nft_rule_ids(F1)
    step("T2 first apply on f1 (uat, no approval): canary committed, verification recorded, `inet ppanel` holds the "
         "policy, SSH banner still reachable",
         cr["status"] == "ready" and fin["status"] == "completed" and (t or {}).get("status") == "committed"
         and base_ids == ["ssh-center", "web"] and ssh_banner(SSH_PORT[F1]),
         rollout=fin["status"], target=tsum(t), nftRules=base_ids)
    base_table = nft_table(F1)

    marker = {"id": "t2-marker", "direction": "in", "action": "allow", "protocol": "tcp", "ports": "8443"}
    t2v2 = version(op, pid2, [ssh_rule("22,52231"), WEB, marker], DEFAULT_DROP_IN)
    _, cr2 = create_rollout(op, pid2, t2v2["id"], expect=201, rollbackAfterSec=ROLLBACK_SEC_FAIL)
    rid2 = cr2["data"]["id"]
    start(op, rid2)
    tv = poll(lambda: (lambda x: x if x and x.get("status") in ("verifying", "committed", "rolled_back", "failed")
                       else None)(target_of(rollout(op, rid2), s1)), 120, 0.3, "T2 target past applying")
    sh(FW, "cut", "node-f1")
    cut_at = time.time()
    applied_ids = nft_rule_ids(F1)
    restored = poll(lambda: nft_table(F1) == base_table, ROLLBACK_SEC_FAIL + 30, 2, "watchdog restore", fatal=False)
    restored_after = round(time.time() - cut_at, 1)
    oc = outcome_file(F1, tv.get("applyId")) if tv.get("applyId") else None
    sh(FW, "restore", "node-f1")
    fin2 = wait_rollout(op, rid2, ("completed", "partially_applied", "failed", "restored"), 240)
    t2 = target_of(fin2, s1)
    step("T2 apply v2 + `p11-fw.sh cut node-f1` right after pending_confirm -> no confirm -> watchdog restored the "
         "previous `inet ppanel` at the deadline (nft in the node) -> restore -> agent reported rolled_back -> target "
         "rolled_back",
         tv.get("status") == "verifying" and "t2-marker" in applied_ids and bool(restored)
         and (oc or {}).get("status") == "rolled_back" and (oc or {}).get("reason") == "WATCHDOG_DEADLINE"
         and (t2 or {}).get("status") == "rolled_back" and fin2["status"] in ("failed", "partially_applied"),
         targetAtCut=tsum(tv), appliedRules=applied_ids, restoredAfterSec=restored_after, outcome=oc,
         rollout=fin2["status"], target=tsum(t2))

    # variant: kill the agent right after apply
    poll(lambda: server(admin, s1)["status"] == "online", 120, 3, "f1 online after restore")
    _, cr3 = create_rollout(op, pid2, t2v2["id"], expect=201, rollbackAfterSec=ROLLBACK_SEC_FAIL)
    rid3 = cr3["data"]["id"]
    start(op, rid3)
    tv3 = poll(lambda: (lambda x: x if x and x.get("status") in ("verifying", "committed", "rolled_back", "failed")
                        else None)(target_of(rollout(op, rid3), s1)), 120, 0.3, "T2b target past applying")
    kill_agent(F1)
    killed_at = time.time()
    wd_alive = watchdogs(F1)
    restored3 = poll(lambda: nft_table(F1) == base_table, ROLLBACK_SEC_FAIL + 30, 2, "watchdog restore (agent killed)",
                     fatal=False)
    restored3_after = round(time.time() - killed_at, 1)
    oc3 = outcome_file(F1, tv3.get("applyId")) if tv3.get("applyId") else None
    start_agent(F1)
    fin3 = wait_rollout(op, rid3, ("completed", "partially_applied", "failed", "restored"), 240)
    t3 = target_of(fin3, s1)
    step("T2 variant: agent SIGKILLed right after apply -> the detached watchdog (own session) survived and restored; "
         "the restarted agent reported the outcome -> target rolled_back",
         tv3.get("status") == "verifying" and len(wd_alive) == 1 and bool(restored3)
         and (oc3 or {}).get("status") == "rolled_back" and (t3 or {}).get("status") == "rolled_back",
         targetAtKill=tsum(tv3), watchdogAfterKill=wd_alive, restoredAfterSec=restored3_after, outcome=oc3,
         rollout=fin3["status"], target=tsum(t3))
    unassign(op, a2)
    poll(lambda: server(admin, s1)["status"] == "online", 120, 3, "f1 online")

    # ================================================================ T3 production, approval, canary, partial
    for sid in (s1, s2):
        call("PATCH", f"/servers/{sid}", op, {"environment": "production"}, expect=200, step_up=True)
    _, g = call("POST", "/server-groups", op, {"name": f"p11-e2e-grp-{TAG}", "environment": "production"},
                expect=201)
    gid = g["data"]["id"]
    for sid in (s1, s2):
        call("PATCH", f"/servers/{sid}", op, {"groupId": gid}, expect=200, step_up=True)
    shared_rules = [ssh_rule("22,52231,52232"), WEB,
                    {"id": "deny-telnet", "direction": "in", "action": "deny", "protocol": "tcp", "ports": "23"}]
    pid3, t3v1 = policy(op, f"p11-e2e-shared-{TAG}", shared_rules, ACCEPT)
    assign(op, pid3, "group", gid)
    _, cr4 = create_rollout(op, pid3, t3v1["id"], expect=201, canaryServerIds=[s1])
    r4 = cr4["data"]
    rid4 = r4["id"]
    st_early, early = start(op, rid4, high_acks(r4), expect=None)
    st_self, self_ap = call("POST", f"/firewall/rollouts/{rid4}/approve", op, {"planHash": r4.get("planHash")},
                            step_up=True)
    st_ap, _ = call("POST", f"/firewall/rollouts/{rid4}/approve", op2, {"planHash": r4.get("planHash")}, step_up=True)
    step("T3 production shared policy -> awaiting_approval; start before approval refused; self-approval 403 "
         "SELF_APPROVAL_FORBIDDEN; second person approves with step-up",
         r4["status"] == "awaiting_approval" and st_early in (403, 409, 422) and st_self == 403
         and err(self_ap) == "SELF_APPROVAL_FORBIDDEN" and st_ap == 200,
         created=r4["status"], earlyStart=(st_early, err(early)), selfApproval=(st_self, err(self_ap)),
         approve=st_ap)
    start(op, rid4, high_acks(r4))
    order_ok, seen = True, []

    def progress():
        nonlocal order_ok
        r = rollout(op, rid4)
        c, o = target_of(r, s1), target_of(r, s2)
        seen.append(((c or {}).get("status"), (o or {}).get("status")))
        if (o or {}).get("status") not in ("pending", None) and (c or {}).get("status") != "committed":
            order_ok = False
        return r if r["status"] in ("completed", "partially_applied", "failed") else None

    fin4 = poll(progress, 300, 1, "T3 rollout terminal")
    c4, o4 = target_of(fin4, s1), target_of(fin4, s2)
    step("T3 canary f1 committed before f2 started -> completed; per-target verification recorded (probe, heartbeat "
         "after apply, SSH TCP)",
         fin4["status"] == "completed" and order_ok and (c4 or {}).get("stage") == "canary"
         and all((t or {}).get("status") == "committed" and (t or {}).get("verification") for t in (c4, o4))
         and nft_rule_ids(F1) == ["deny-telnet", "ssh-center", "web"]
         and ufw_tagged_ids(F2) == ["deny-telnet", "ssh-center", "web"],
         rollout=fin4["status"], canary=tsum(c4), other=tsum(o4), transitions=sorted(set(map(str, seen)))[:12],
         f1Rules=nft_rule_ids(F1), f2Tagged=ufw_tagged_ids(F2))

    t3v2 = version(op, pid3, shared_rules + [{"id": "metrics", "direction": "in", "action": "allow",
                                              "protocol": "tcp", "ports": "9100", "sources": center_src()}], ACCEPT)
    _, cr5 = create_rollout(op, pid3, t3v2["id"], expect=201, canaryServerIds=[s1])
    rid5 = cr5["data"]["id"]
    call("POST", f"/firewall/rollouts/{rid5}/approve", op2, {"planHash": cr5["data"].get("planHash")}, expect=200,
         step_up=True)
    if PARTIAL_MODE == "agent-stop":
        stop_agent(F2)  # the apply job then waits for its TTL (600 s) before the target fails
        partial_timeout = 720
    else:
        partial_timeout = 240
    start(op, rid5, high_acks(cr5["data"]))
    if PARTIAL_MODE != "agent-stop":
        # UFW off while the canary runs (after start: before start the plan would be PLAN_STALE): f2 is no longer
        # on its planned backend -> the target fails (Center BACKEND_CHANGED or agent BACKEND_UNAVAILABLE) and
        # nothing is applied to any other backend
        node(F2, "ufw --force disable >/dev/null")
    fin5 = wait_rollout(op, rid5, ("completed", "partially_applied", "failed"), partial_timeout)
    c5, o5 = target_of(fin5, s1), target_of(fin5, s2)
    step(f"T3 failing second target ({PARTIAL_MODE}) -> partially_applied (never completed with a non-committed target)",
         fin5["status"] == "partially_applied" and (c5 or {}).get("status") == "committed"
         and (o5 or {}).get("status") in ("failed", "rolled_back")
         and (PARTIAL_MODE == "agent-stop" or (o5 or {}).get("errorCode") in ("BACKEND_CHANGED", "BACKEND_UNAVAILABLE"))
         # never redirected to another backend: no pPanel nftables table appeared on the UFW node
         and "table inet ppanel" not in node(F2, "nft list tables 2>/dev/null || true", check=False),
         rollout=fin5["status"], canary=tsum(c5), other=tsum(o5),
         f2NftTables=node(F2, "nft list tables 2>/dev/null || true", check=False))
    if PARTIAL_MODE == "agent-stop":
        start_agent(F2)
    else:
        node(F2, "ufw --force enable >/dev/null")
    poll(lambda: server(admin, s2)["status"] == "online", 120, 3, "f2 online")
    inspect_now(op, s2)  # backend detected as UFW again before the retry
    call("POST", f"/firewall/rollouts/{rid5}/retry", op, {}, expect=200, step_up=True)
    fin5b = wait_rollout(op, rid5, ("completed", "partially_applied", "failed"), 300)
    step("T3 retry of the failed target -> completed (every target committed)",
         fin5b["status"] == "completed" and all(t["status"] == "committed" for t in fin5b.get("targets") or [])
         and "metrics" in ufw_tagged_ids(F2),
         rollout=fin5b["status"], targets=[tsum(t) for t in fin5b.get("targets") or []])

    # ================================================================ T4 external rules + drift
    node(F1, "nft add table inet p11external && nft add chain inet p11external input "
             "'{ type filter hook input priority 10; policy accept; }' && "
             "nft add rule inet p11external input tcp dport 7777 counter accept comment \\\"operator\\\"")
    node(F2, "ufw allow 7777/tcp comment 'p11-e2e-foreign' >/dev/null")
    o1, o2 = inspect_now(op, s1), inspect_now(op, s2)
    ext1 = [x for x in (o1.get("external") or {}).get("nftables") or [] if x.get("table") == "p11external"]
    ext2 = [x for x in (o2.get("external") or {}).get("ufw") or [] if "7777" in x.get("rule", "")]
    step("T4 hand-added external rules reported as external (nft table inet p11external; untagged UFW 7777), "
         "not drift",
         bool(ext1) and bool(ext2) and not o1.get("drift") and not o2.get("drift"),
         f1External=ext1, f2External=ext2[:2])

    node(F1, "nft add rule inet ppanel input tcp dport 6666 accept comment \\\"hand-edit\\\"")
    o1d = inspect_now(op, s1)
    st, r = create_rollout(op, pid3, t3v2["id"], canaryServerIds=[s1])
    codes = lockout_codes(r)
    step("T4 edit inside `inet ppanel` -> drift (firewall.drift.detected) -> rollout 422 DRIFT_UNREVIEWED",
         o1d.get("drift") is True and st == 422 and "DRIFT_UNREVIEWED" in codes,
         observation={k: o1d.get(k) for k in ("drift", "ppanelSha256")}, status=st, codes=sorted(codes))
    call("POST", f"/firewall/servers/{s1}/drift/review", op, {"note": "p11 e2e: hand edit reviewed, replace it"},
         expect=200, step_up=True)
    _, fin6 = run_rollout(op, pid3, t3v2["id"], approver=op2, canaryServerIds=[s1])
    tbl = nft_table(F1)
    ext_after = node(F1, "nft list table inet p11external 2>/dev/null || true", check=False)
    ufw_after = ufw_status(F2)
    step("T4 after review the apply replaced only pPanel's table: hand edit gone, external nft table and untagged UFW "
         "rules (operator SSH, 7777) still present",
         fin6["status"] == "completed" and "hand-edit" not in tbl and "dport 6666" not in tbl
         and "dport 7777" in ext_after and "p11-e2e-foreign" in ufw_after and "lab-operator-ssh" in ufw_after,
         rollout=fin6["status"], f1Rules=nft_rule_ids(F1), f2Tagged=ufw_tagged_ids(F2))

    # ================================================================ DO Cloud Firewall (Center-side)
    if "--skip-do" not in sys.argv:
        do_part(admin, op, op2, s1, s2)
    finish(0)


def do_part(admin, op, op2, s1, s2):
    st, pi = call("POST", "/provider-integrations", op, {"provider": "digitalocean", "name": f"p11-lab-do-{TAG}",
                                                         "token": DO_WRITE_TOKEN, "apiBase": DO_BASE}, step_up=True)
    if st not in (200, 201):
        step("DO integration created against lab-do-fake", False, status=st, error=err(pi))
        return
    iid = pi["data"]["id"]
    call("POST", f"/provider-integrations/{iid}/sync", admin, expect=(200, 202))

    def cloud():
        _, r = call("GET", "/firewall/cloud", op, expect=200)
        # this run's integration only (earlier runs' integrations can list the same fake firewall)
        fw = next((x for x in data_list(r, "items") if x.get("firewallId") == DO_FW_ID
                   and x.get("integrationId") == iid), None)
        return fw if fw and fw.get("servers") else None

    fw = poll(cloud, 120, 3, "DO firewall listed with droplet -> server mapping", fatal=False)
    step("DO cloud firewalls listed from lab-do-fake (paginated), droplets 910011/910012 mapped to f1/f2, read-only",
         bool(fw) and {s["serverId"] for s in fw.get("servers") or []} >= {s1, s2} and not fw.get("firewallWrite"),
         firewall={k: (fw or {}).get(k) for k in ("backendId", "name", "dropletIds", "servers", "firewallWrite")})
    if not fw:
        return
    rules = [{"id": "ssh-center", "direction": "in", "action": "allow", "protocol": "tcp", "ports": "22,52231,52232",
              "sources": center_src()},
             {"id": "web", "direction": "in", "action": "allow", "protocol": "tcp", "ports": "80,443"},
             {"id": "egress-tcp", "direction": "out", "action": "allow", "protocol": "tcp"},
             {"id": "egress-udp", "direction": "out", "action": "allow", "protocol": "udp"}]
    pid, v = policy(op, f"p11-e2e-cloud-{TAG}", rules, ACCEPT, target_kind="cloud")
    assign(op, pid, "cloud_firewall", fw["backendId"])
    st, r = create_rollout(op, pid, v["id"], expect=(201, 409, 422))
    rid = (r.get("data") or {}).get("id")
    st_start, rs = (None, {})
    if st == 201:
        if r["data"]["status"] == "awaiting_approval":
            call("POST", f"/firewall/rollouts/{rid}/approve", op2, {"planHash": r["data"].get("planHash")},
                 step_up=True)
        st_start, rs = start(op, rid, high_acks(r["data"]), expect=None)
    refused = (st in (409, 422) and err(r) == "CLOUD_WRITE_DISABLED") or (st_start in (403, 409, 422)
                                                                   and err(rs) == "CLOUD_WRITE_DISABLED")
    hist0 = json.loads(http("GET", f"{DO_BASE}/_lab/firewalls/{DO_FW_ID}/history")[1] or "{}").get("history", [])
    step("DO write refused until firewallWrite (CLOUD_WRITE_DISABLED); no PUT reached the fake",
         refused and not hist0, create=(st, err(r)), start=(st_start, err(rs)))
    if rid and st_start not in (None, 200):
        call("POST", f"/firewall/rollouts/{rid}/cancel", op, {}, step_up=True)
    call("POST", f"/provider-integrations/{iid}/firewall-write", op, {"enabled": True}, expect=200, step_up=True)
    original = json.loads(http("GET", f"{DO_BASE}/v2/firewalls/{DO_FW_ID}",
                               headers={"Authorization": f"Bearer {DO_WRITE_TOKEN}"})[1])["firewall"]
    # simulated verification failure: no heartbeats from the affected servers
    for c in (F1, F2):
        stop_agent(c)
    _, fin = run_rollout(op, pid, v["id"], approver=op2, timeout=300)
    hist = json.loads(http("GET", f"{DO_BASE}/_lab/firewalls/{DO_FW_ID}/history")[1] or "{}").get("history", [])
    now = json.loads(http("GET", f"{DO_BASE}/v2/firewalls/{DO_FW_ID}",
                          headers={"Authorization": f"Bearer {DO_WRITE_TOKEN}"})[1])["firewall"]
    t = (fin.get("targets") or [{}])[0]
    same = lambda a, b: json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)  # noqa: E731
    step("DO apply (PUT rendered rules, droplets/tags preserved) + Center-side rollback (PUT previous rules) when "
         "verification fails (agents stopped: no heartbeats)",
         len(hist) >= 2 and not same(hist[0]["firewall"]["inbound_rules"], original["inbound_rules"])
         and same(now["inbound_rules"], original["inbound_rules"])
         and same(now["droplet_ids"], original["droplet_ids"]) and t.get("status") == "rolled_back",
         puts=len(hist), rollout=fin["status"], target=tsum(t),
         appliedInbound=hist[0]["firewall"]["inbound_rules"] if hist else None)
    for c in (F1, F2):
        start_agent(c)


if __name__ == "__main__":
    os.chdir(ROOT)
    try:
        main()
    except SystemExit as e:
        if e.code not in (0, 1, None):
            results.append({"step": "aborted", "ok": False, "error": str(e.code)[:600]})
            print(f"ABORT {e.code}", flush=True)
            finish(1)
        raise
    except BaseException as e:  # noqa: BLE001 - always stop what we started
        results.append({"step": "aborted", "ok": False, "error": repr(e)[:600]})
        print(f"ABORT {e!r}", flush=True)
        finish(1)
