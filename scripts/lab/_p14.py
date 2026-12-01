"""Shared helpers for the P14 integrated lab E2E scripts (docs/P14_CERTIFICATION_CONTRACT.md §2). LAB ONLY.

Used by scripts/lab/e2e_p14_fleet.py, e2e_p14_privileged.py and e2e_p14_faults.py. Each of those scripts starts ONE
Center (apps/api/dist/main.js) with the union of the phase lab environments it needs, chains real Center APIs and
real Go agents in the ppanel-lab containers, and writes one evidence JSON:

  docs/evidence/<UTC date>/certification/p14-<suite>.json
  { suite, contract, ranAt, finishedAt, durationSec, commit, dirty, center: {...}, steps: [...],
    summary: {pass, fail, blocked, total} }

Every step is PASS / FAIL / BLOCKED. A FAIL never stops the run: a *section* that raises is recorded as a FAIL step
("<section>: aborted: …") and the sections that depend on it are recorded as BLOCKED with the missing prerequisite.
Secrets (passwords, TOTP seeds, tokens, client secrets) are generated per run, registered in SENSITIVE and redacted
from the evidence file. Talks only to localhost and the ppanel-lab containers (and the dev Postgres container for
read-only queries).
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import signal
import socket
import ssl
import struct
import subprocess
import sys
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _labauth  # noqa: E402 - SEC-P14-01: lab owner login with TOTP + step-up for user creation

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
CENTER = "http://localhost:4000"
API = CENTER + "/api/v1"
MCP_URL = "http://localhost:4200/mcp"
WEB_ORIGIN = "http://localhost:3100"
AGENT = "/opt/ppanel-agent/ppanel-agent-linux-arm64"
REG_PUSH = "127.0.0.1:55000"
PG = os.environ.get("PPANEL_E2E_PG_CONTAINER", "ppanel-dev-postgres-1")
DIND = ["docker", "exec", "ppanel-lab-dind", "docker", "-H", "unix:///run/dind/docker.sock"]
NODE_A, NODE_B, GW = "ppanel-lab-node-a", "ppanel-lab-node-b", "ppanel-lab-gateway"
NODE_S, F1, F2 = "ppanel-lab-node-s", "ppanel-lab-node-f1", "ppanel-lab-node-f2"
P1, P2 = "ppanel-lab-node-p1", "ppanel-lab-node-p2"
NODE_D = "ppanel-lab-node-d"
LAB = os.path.join(ROOT, "scripts", "lab")
TAG = str(int(time.time()) % 100000)
DATE = time.strftime("%Y-%m-%d", time.gmtime())
EVIDENCE_DIR = os.environ.get("PPANEL_CERT_EVIDENCE_DIR") or os.path.join(ROOT, "docs", "evidence", DATE,
                                                                         "certification")
DEPLOY_DONE = {"succeeded", "failed", "rolled_back", "requires_manual_recovery", "cancelled", "expired"}
SENSITIVE = []  # values that must never reach the evidence file
procs = {}


# ================================================================ evidence

class Suite:
    """Steps with PASS / FAIL / BLOCKED verdicts; sections that fail mark their dependents BLOCKED."""

    def __init__(self, name, contract):
        self.name, self.contract = name, contract
        self.t0 = time.time()
        self.steps = []
        self.failed_sections = {}
        self.out = (sys.argv[sys.argv.index("--out") + 1] if "--out" in sys.argv
                    else os.path.join(EVIDENCE_DIR, f"p14-{name}.json"))
        self.meta = {}
        self.cleanups = []

    # -- verdicts
    def step(self, name, ok, **info):
        v = "PASS" if ok else "FAIL"
        if "result" in info:  # never let a detail named `result` overwrite the verdict
            info["resultDetail"] = info.pop("result")
        self.steps.append({"step": name, **info, "result": v, "at": iso()})
        print(f"{v:7} {name}" + ("  " + json.dumps(info, default=str)[:600] if info else ""), flush=True)
        self.save()
        return bool(ok)

    def blocked(self, name, prerequisite, next_action, **info):
        self.steps.append({"step": name, "result": "BLOCKED", "at": iso(), "prerequisite": prerequisite,
                           "nextAction": next_action, **info})
        print(f"BLOCKED {name}  ({prerequisite})", flush=True)
        self.save()

    def section(self, name, fn, needs=(), blocked_steps=()):
        """Run fn(); an exception = FAIL step; a missing prerequisite section = BLOCKED (steps listed)."""
        only = sys.argv[sys.argv.index("--only") + 1].split(",") if "--only" in sys.argv else None
        if only and name != "setup" and name not in only:
            self.failed_sections[name] = "not selected (--only)"
            return None
        missing = [n for n in needs if n in self.failed_sections and self.failed_sections[n] != "not selected (--only)"]
        if missing:
            for s in (blocked_steps or [name]):
                self.blocked(s, f"prerequisite section failed: {', '.join(missing)}",
                             "fix the failing prerequisite and re-run the suite",
                             cause={m: self.failed_sections[m] for m in missing})
            self.failed_sections[name] = f"blocked by {missing}"
            return None
        before = sum(1 for s in self.steps if s["result"] == "FAIL")
        try:
            r = fn()
        except SystemExit as e:  # helpers raise SystemExit(str) on unexpected API answers / timeouts
            msg = str(e.code if e.code is not None else e)[:900]
            self.steps.append({"step": f"{name}: aborted", "result": "FAIL", "at": iso(), "error": msg})
            print(f"FAIL    {name}: aborted: {msg}", flush=True)
            self.failed_sections[name] = msg
            self.save()
            return None
        except Exception as e:  # noqa: BLE001 - recorded, never hides
            msg = f"{type(e).__name__}: {e}"[:900]
            self.steps.append({"step": f"{name}: aborted", "result": "FAIL", "at": iso(), "error": msg,
                               "trace": traceback.format_exc()[-1500:]})
            print(f"FAIL    {name}: aborted: {msg}\n{traceback.format_exc()[-700:]}", flush=True)
            self.failed_sections[name] = msg
            self.save()
            return None
        if sum(1 for s in self.steps if s["result"] == "FAIL") > before:
            self.failed_sections[name] = "a step failed"
        return r

    # -- output
    def summary(self):
        c = {"pass": 0, "fail": 0, "blocked": 0}
        for s in self.steps:
            c[s["result"].lower()] = c.get(s["result"].lower(), 0) + 1
        c["total"] = len(self.steps)
        return c

    def save(self, final=False):
        os.makedirs(os.path.dirname(os.path.abspath(self.out)), exist_ok=True)
        doc = {"suite": f"p14-{self.name}", "contract": self.contract, "lab": "LAB ONLY (containers, not VMs)",
               "ranAt": iso(self.t0), "updatedAt": iso(), "durationSec": round(time.time() - self.t0),
               "commit": git_commit(), "dirty": git_dirty(), "final": final, **self.meta,
               "steps": self.steps, "summary": self.summary()}
        text = json.dumps(doc, indent=2, default=str)
        for s in sorted({x for x in SENSITIVE if x and len(x) >= 6}, key=len, reverse=True):
            text = text.replace(s, "[REDACTED]")
        with open(self.out, "w") as f:
            f.write(text + "\n")

    def finish(self):
        for fn in reversed(self.cleanups):
            try:
                fn()
            except Exception as e:  # noqa: BLE001 - best effort
                print(f"cleanup error: {e}", flush=True)
        self.save(final=True)
        c = self.summary()
        print(f"\nSUMMARY p14-{self.name}: {c['pass']} pass, {c['fail']} fail, {c['blocked']} blocked "
              f"({c['total']} steps) -> {os.path.relpath(self.out, ROOT)}", flush=True)
        sys.exit(1 if c["fail"] else 0)


def parse_ts_safe(s):
    """ISO-8601 -> epoch seconds (0 when absent/unparseable)."""
    import datetime
    try:
        return datetime.datetime.fromisoformat(str(s).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0


def iso(t=None):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() if t is None else t))


_git = {}


def git_commit():
    if "c" not in _git:
        _git["c"] = sh("git", "-C", ROOT, "rev-parse", "HEAD", check=False)
    return _git["c"]


def git_dirty():
    if "d" not in _git:
        _git["d"] = sh("git", "-C", ROOT, "status", "--porcelain", "--", "apps", "packages", check=False).splitlines()
    return _git["d"]


# ================================================================ processes / shell

def sh(*argv, check=True, timeout=300, env=None, input_text=None):
    p = subprocess.run(list(argv), capture_output=True, text=True, timeout=timeout, env=env, input=input_text)
    if check and p.returncode != 0:
        raise SystemExit(f"command failed: {' '.join(map(str, argv[:4]))}: {(p.stderr or p.stdout)[-500:]}")
    return p.stdout.strip()


def dx(container, cmd, check=True, timeout=180):
    return sh("docker", "exec", container, "sh", "-c", cmd, check=check, timeout=timeout)


def running(container):
    return sh("docker", "inspect", "-f", "{{.State.Running}}", container, check=False) == "true"


def health(container):
    return sh("docker", "inspect", "-f", "{{if .State.Health}}{{.State.Health.Status}}{{end}}", container, check=False)


def poll(fn, timeout, every=2.0, what="condition"):
    end = time.time() + timeout
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(every)
    raise SystemExit(f"timeout ({timeout}s) waiting for {what}")


def listening(port):
    return sh("lsof", "-ti", f"tcp:{port}", "-sTCP:LISTEN", check=False).split()


def psql(sql):
    return sh("docker", "exec", PG, "psql", "-U", "ppanel", "-d", "ppanel", "-v", "ON_ERROR_STOP=1", "-Atc", sql)


def vm_disk_pct():
    out = sh("docker", "run", "--rm", "--network", "none", "alpine:3.20", "df", "-P", "/", check=False)
    m = re.search(r"(\d+)%", out.splitlines()[-1] if out else "")
    return int(m.group(1)) if m else None


def totp(secret_b32, offset=0):
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8), casefold=True)
    d = hmac.new(key, struct.pack(">Q", int(time.time()) // 30 + offset), hashlib.sha1).digest()
    o = d[-1] & 0x0F
    return f"{(struct.unpack('>I', d[o:o + 4])[0] & 0x7FFFFFFF) % 1000000:06d}"


def images():
    env = {}
    for line in open(os.path.join(ROOT, ".lab/images.env")):
        if "=" in line and not line.startswith("#"):
            k, v = line.strip().split("=", 1)
            env[k] = v.replace("lab-registry:5000", REG_PUSH)
    return env


def env_file(path):
    out = {}
    for line in open(path):
        if "=" in line and not line.startswith("#"):
            k, v = line.strip().split("=", 1)
            out[k] = v
    return out


# ================================================================ HTTP

def http(method, url, body=None, headers=None, form=None, timeout=60, ctx=None):
    h = {"X-Request-ID": str(uuid.uuid4()), "Accept": "application/json"}
    data = None
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        h["Content-Type"] = "application/x-www-form-urlencoded"
    elif body is not None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    h.update(headers or {})
    req = urllib.request.Request(url, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            status, text, rh = r.status, r.read().decode(), dict(r.headers)
    except urllib.error.HTTPError as e:
        status, text, rh = e.code, e.read().decode(), dict(e.headers)
    except (urllib.error.URLError, ConnectionError, socket.timeout, TimeoutError):
        return 0, {}, {}
    try:
        payload = json.loads(text) if text else {}
    except json.JSONDecodeError:
        payload = {"_raw": text[:500]}
        # streamable HTTP (MCP) may answer as an SSE stream: the last `data:` line is the JSON-RPC message
        datas = [ln[5:].strip() for ln in text.splitlines() if ln.startswith("data:")]
        for dline in reversed(datas):
            try:
                payload = json.loads(dline)
                break
            except json.JSONDecodeError:
                continue
    return status, payload, {k.lower(): v for k, v in rh.items()}


def err(p):
    e = p.get("error") if isinstance(p, dict) else None
    return e.get("code") if isinstance(e, dict) else e


def data_list(payload, *keys):
    d = payload.get("data") if isinstance(payload, dict) else None
    if isinstance(d, dict):
        for k in keys + ("items",):
            if isinstance(d.get(k), list):
                return d[k]
    return d if isinstance(d, list) else []


class User:
    """A Center user; TOTP-enabled users log in with MFA and can step up (single-use codes per 30 s window)."""

    def __init__(self, email, password, totp_secret=None, code_fn=None):
        self.code_fn = code_fn  # the lab owner: cross-process single-use codes (scripts/lab/_labauth.py)
        self.email, self.password, self.totp_secret = email, password, totp_secret
        self.token, self.id, self.last_code = None, None, 0
        self._su, self._su_at = None, 0
        self.login()

    def login(self):
        st, p, _ = http("POST", API + "/auth/login", {"email": self.email, "password": self.password})
        if st != 200:
            raise SystemExit(f"login {self.email} -> {st}: {json.dumps(p)[:300]}")
        d = p["data"]
        if "accessToken" not in d and d.get("mfaToken") and self.totp_secret:
            st, p, _ = http("POST", API + "/auth/mfa/verify", {"mfaToken": d["mfaToken"], "code": self.code()})
            if st != 200:
                raise SystemExit(f"mfa verify {self.email} -> {st}: {json.dumps(p)[:300]}")
            d = p["data"]
        self.token = d["accessToken"]
        SENSITIVE.append(self.token)
        self.id = (d.get("user") or {}).get("id") or self.id
        self._su = None

    def code(self):
        if self.code_fn:
            return self.code_fn()
        while int(time.time()) // 30 == int(self.last_code) // 30:
            time.sleep(1)
        self.last_code = time.time()
        return totp(self.totp_secret)

    def step_up(self, fresh=False):
        if fresh or not self._su or time.time() - self._su_at > 240:
            _, r = call("POST", "/auth/step-up", self, {"code": self.code()}, expect=200)
            self._su, self._su_at = r["data"]["stepUpToken"], time.time()
            SENSITIVE.append(self._su)
        return {"X-Step-Up": self._su}


def call(method, path, user=None, body=None, headers=None, expect=None, step_up=False, timeout=60):
    """Center API call. `user` is a User or a raw bearer token string. Retries once on 401 (re-login) and on
    STEP_UP_REQUIRED (fresh step-up)."""
    st, payload = 0, {}
    for attempt in (0, 1, 2):
        h = {}
        if isinstance(user, User):
            h["Authorization"] = "Bearer " + user.token
            if step_up:
                h.update(user.step_up(fresh=attempt > 0))
        elif user:
            h["Authorization"] = "Bearer " + user
        h.update(headers or {})
        st, payload, _ = http(method, API + path, body, h, timeout=timeout)
        if st == 401 and isinstance(user, User) and attempt == 0:
            user.login()
            continue
        if step_up and st == 403 and "STEP_UP" in json.dumps(payload) and attempt < 2:
            continue
        break
    if expect is not None and st not in (expect if isinstance(expect, tuple) else (expect,)):
        raise SystemExit(f"{method} {path} -> {st} (expected {expect}): {json.dumps(payload)[:700]}")
    return st, payload


def get(path, user):
    return call("GET", path, user, expect=200)[1]["data"]


def poll_get(path, user, done, timeout=240, every=2.0):
    box = {}

    def f():
        box["d"] = get(path, user)
        return done(box["d"])
    try:
        poll(f, timeout, every, path)
    except SystemExit:
        raise SystemExit(f"timeout on {path}: {json.dumps(box.get('d'), default=str)[:600]}")
    return box["d"]


def make_user(admin, label, bindings, prefix="p14"):
    pw = secrets.token_urlsafe(18)
    SENSITIVE.append(pw)
    email = f"{prefix}-{label}-{TAG}@ppanel.local"
    call("POST", "/users", admin, {"email": email, "password": pw, "displayName": f"P14 {label}",
                                   "bindings": bindings}, expect=201, step_up=True)  # SEC-P14-01
    u = User(email, pw)
    _, s = call("POST", "/auth/mfa/totp/setup", u, expect=200)
    u.totp_secret = urllib.parse.parse_qs(urllib.parse.urlparse(s["data"]["otpauthUrl"]).query)["secret"][0]
    SENSITIVE.append(u.totp_secret)
    call("POST", "/auth/mfa/totp/confirm", u, {"code": u.code()}, expect=200)
    return u


def owner():
    """The seeded lab owner (superadmin) with its lab TOTP factor (SEC-P14-01: user creation needs step-up)."""
    return User("superadmin@ppanel.local", "password", _labauth.owner_secret(), _labauth.next_code)


def ops_admin(admin, label):
    return make_user(admin, label, [{"roleKey": "ops_admin", "scopeType": "global"}])


# ================================================================ Center / MCP processes

def center_env(**extra):
    env = dict(os.environ,
               API_HOST="0.0.0.0",
               PPANEL_PUBLIC_GATEWAY_URL="https://host.docker.internal:4443",
               PPANEL_GATEWAY_HOSTNAMES="localhost,host.docker.internal",
               PPANEL_PUBLIC_API_URL=CENTER,
               PPANEL_PUBLIC_WEB_URL=WEB_ORIGIN,
               WEB_ORIGIN=WEB_ORIGIN)
    env.update({k: str(v) for k, v in extra.items()})
    return env


def start_center(suite_name, env, ports=(4443,)):
    log_path = os.path.join(ROOT, f".lab/evidence/e2e-p14-{suite_name}-api.log")
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    log = open(log_path, "a")
    log.write(f"\n=== start {iso()}\n")
    log.flush()
    procs["center"] = subprocess.Popen(["node", "--enable-source-maps", "apps/api/dist/main.js"], cwd=ROOT, env=env,
                                       stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    procs["center_env"] = env
    procs["center_log"] = log_path
    t0 = time.time()
    poll(lambda: http("GET", API + "/setup/status", timeout=3)[0] == 200, 90, 0.5, "Center start")
    for p in ports:
        poll(lambda: listening(p), 30, 0.5, f"gateway listener :{p}")
    return round(time.time() - t0, 2)


def stop_center(sig=signal.SIGTERM):
    p = procs.get("center")
    if p and p.poll() is None:
        os.killpg(p.pid, sig)
        try:
            p.wait(timeout=30)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
    procs.pop("center", None)
    time.sleep(1)


def restart_center(suite_name, ports=(4443,)):
    env = procs["center_env"]
    stop_center()
    return start_center(suite_name, env, ports)


def start_mcp(suite_name, service_secret):
    env = dict(os.environ, PPANEL_MCP_PORT="4200", PPANEL_MCP_HOST="127.0.0.1", PPANEL_MCP_RESOURCE_URL=MCP_URL,
               PPANEL_CENTER_URL=CENTER, PPANEL_MCP_SERVICE_SECRET=service_secret,
               PPANEL_MCP_ALLOWED_ORIGINS=WEB_ORIGIN, LOG_LEVEL="info")
    procs["mcp_log"] = os.path.join(ROOT, f".lab/evidence/e2e-p14-{suite_name}-mcp.log")
    log = open(procs["mcp_log"], "w")
    procs["mcp"] = subprocess.Popen(["node", "--enable-source-maps", "apps/mcp/dist/main.js"], cwd=ROOT, env=env,
                                    stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    poll(lambda: http("GET", "http://localhost:4200/readyz", timeout=3)[0] == 200, 45, 0.5, "MCP server ready")


def stop_mcp():
    p = procs.get("mcp")
    if p and p.poll() is None:
        os.killpg(p.pid, signal.SIGTERM)
        try:
            p.wait(timeout=20)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
    procs.pop("mcp", None)


def require_free_ports(*ports):
    busy = {p: listening(p) for p in ports if listening(p)}
    if busy:
        raise SystemExit(f"ports already in use (stop whatever listens there first): {busy}")


def require_builds(*files):
    for f in files:
        if not os.path.exists(os.path.join(ROOT, f)):
            raise SystemExit(f"{f} missing: pnpm --filter @ppanel/api build / pnpm --filter @ppanel/mcp build")


# ================================================================ agents

class Agent:
    """A pPanel agent inside a lab container (started with `docker exec -d`)."""

    def __init__(self, container, config=None, state_dir="/var/lib/ppanel-agent", chroot=None):
        self.c, self.config, self.state, self.chroot = container, config, state_dir, chroot
        self.started = False

    def _args(self):
        return f"--config {self.config}" if self.config else f"--state-dir {self.state}"

    def _bin(self):
        return f"chroot {self.chroot} /ppanel-agent" if self.chroot else AGENT

    def stop(self, sig="TERM"):
        pat = "[p]panel-agent run" if self.chroot else "[p]panel-agent-linux-arm64 run"
        dx(self.c, f"pkill -{sig} -f '{pat}' || true", check=False)
        for _ in range(40):
            if not dx(self.c, f"pgrep -f '{pat}' || true", check=False):
                return
            time.sleep(0.25)

    def alive(self):
        pat = "[p]panel-agent run" if self.chroot else "[p]panel-agent-linux-arm64 run"
        return bool(dx(self.c, f"pgrep -f '{pat}' || true", check=False))

    def start(self):
        sh("docker", "exec", "-d", self.c, "sh", "-c",
           f"{self._bin()} run {self._args()} >> /var/log/ppanel-agent.log 2>&1")
        self.started = True

    def enroll(self, admin, name, environment):
        _, e = call("POST", "/enrollments", admin, {"name": name, "environment": environment, "ttlMinutes": 10},
                    expect=201)
        tok = e["data"]["token"]
        SENSITIVE.append(tok)
        self.stop()
        root = self.chroot or ""
        dx(self.c, f"mkdir -p {root}{self.state} && find {root}{self.state} -mindepth 1 -delete")
        # the token goes through the environment (never argv, so never into an error message or the evidence)
        out = sh("docker", "exec", "-e", "PPANEL_ENROLL_TOKEN", "-e", "PPANEL_DEV_INSECURE_ENROLL=1", self.c,
                 "sh", "-c", f"{self._bin()} enroll {self._args()} --center http://host.docker.internal:4000 "
                             "--token \"$PPANEL_ENROLL_TOKEN\"", env=dict(os.environ, PPANEL_ENROLL_TOKEN=tok))
        self.start()
        return out.split("serverId=")[1].split()[0]


def server(admin, sid):
    return get(f"/servers/{sid}", admin)


def wait_online(admin, sid, timeout=150, caps=()):
    return poll_get(f"/servers/{sid}", admin,
                    lambda d: d["status"] == "online" and all(c in d.get("capabilities", []) for c in caps), timeout, 3)


def retire_servers(admin, op, prefixes):
    """Revoke servers left by earlier runs (names starting with one of `prefixes`) — lab DB hygiene."""
    page, old = 1, []
    while True:
        _, ss = call("GET", f"/servers?limit=100&page={page}", admin, expect=200)
        d = data_list(ss)
        old += [s for s in d if s["name"].startswith(tuple(prefixes)) and s["status"] != "revoked"]
        if len(d) < 100:
            break
        page += 1
    for s in old:
        call("POST", f"/servers/{s['id']}/revoke", op, None, step_up=True)
    return len(old)


def retire_gateways(admin, prefixes=("p14-gw-", "p9-gw-")):
    _, gws = call("GET", "/gateways?limit=100", admin, expect=200)
    n = 0
    for g in data_list(gws):
        if g["name"].startswith(prefixes):
            _, rs = call("GET", f"/gateways/{g['id']}/routes", admin)
            for r in data_list(rs):
                call("DELETE", f"/gateways/{g['id']}/routes/{r['id']}", admin)
            call("DELETE", f"/gateways/{g['id']}", admin)
            n += 1
    return n


def node_b_reset():
    """Remove pPanel artifacts left on node-b by earlier runs (managed containers + managed nginx routes)."""
    ids = sh(*DIND, "ps", "-aq", "--filter", "label=ppanel.managed=true", check=False).split()
    if ids:
        sh(*DIND, "rm", "-f", *ids, check=False)
    dx(NODE_B, "rm -rf /etc/nginx/ppanel-managed /etc/nginx/conf.d/ppanel-managed.conf && nginx -t -q && "
               "nginx -s reload")
    return len(ids)


def site(container, host, path="/", timeout=5):
    """(http code, body[:120]) of http://127.0.0.1<path> with a Host header, from inside `container`."""
    out = dx(container, f"curl -s -m {timeout} -o /tmp/p14-body -w '%{{http_code}}' -H 'Host: {host}' "
                        f"http://127.0.0.1{path}; printf '\\n'; head -c 120 /tmp/p14-body 2>/dev/null",
             check=False)
    code, _, body = out.partition("\n")
    return code.strip() or "000", body


def enable_managed_routing(admin, approver, sid):
    call("POST", f"/servers/{sid}/managed-routing", admin, expect=202)
    mr = poll_get(f"/servers/{sid}/managed-routing", admin,
                  lambda x: x["enabled"] or x["status"] in ("awaiting_approval", "failed"))
    if not mr["enabled"] and mr["status"] == "awaiting_approval":
        call("POST", f"/servers/{sid}/managed-routing/approve", approver, {"planHash": mr["planHash"]},
             expect=202, step_up=True)
        mr = poll_get(f"/servers/{sid}/managed-routing", admin, lambda x: x["enabled"] or x["status"] == "failed")
    return mr


def deploy(user, app_id, image, key=None, reason=None, env_done=DEPLOY_DONE | {"awaiting_approval"}, timeout=300):
    body = {"image": image}
    if reason:
        body["reason"] = reason
    _, d = call("POST", f"/applications/{app_id}/deployments", user, body,
                {"Idempotency-Key": key or str(uuid.uuid4())}, expect=(200, 202))
    dep = d["data"]["deployment"]
    return poll_get(f"/deployments/{dep['id']}", user, lambda x: x["status"] in env_done, timeout)


def set_env(admin, sid, environment):
    srv = server(admin, sid)
    call("PATCH", f"/servers/{sid}", admin, {"environment": environment}, {"If-Match": str(srv["version"])},
         expect=200, step_up=True)


# ================================================================ lab profiles

def p9_up():
    for c in ("ppanel-lab-center-private", "ppanel-lab-do-fake", GW):
        if not running(c):
            sh(f"{LAB}/p9-net.sh", "up", timeout=600)
            break
    st = sh(f"{LAB}/p9-net.sh", "status", check=False)
    if "NOT on" in st:
        for n in ("node-a", "node-b"):
            sh(f"{LAB}/p9-net.sh", "restore", n, check=False)


def p10_up():
    if health(NODE_S) != "healthy":
        sh(f"{LAB}/p10-ssh.sh", "up", timeout=1200)


def p11_up():
    if not all(health(c) == "healthy" for c in (F1, F2, "ppanel-lab-do-fake")):
        sh(f"{LAB}/p11-fw.sh", "up", timeout=1500)
    for c in (F1, F2):
        if "yes" not in sh("docker", "inspect", "-f", "{{if index .NetworkSettings.Networks \"ppanel-lab-net\"}}yes{{end}}",
                           c, check=False):
            sh(f"{LAB}/p11-fw.sh", "restore", c.replace("ppanel-lab-", ""), check=False)
    if not dx(F2, "ufw status 2>&1 || true", check=False).startswith("Status: active"):
        dx(F2, "ufw --force enable >/dev/null", check=False)


def observability_up():
    st, _, _ = http("GET", "http://127.0.0.1:59090/-/ready", timeout=3)
    st2, _, _ = http("GET", "http://127.0.0.1:53100/ready", timeout=3)
    if st != 200 or st2 != 200:
        sh(os.path.join(ROOT, "scripts/observability/up.sh"), timeout=600)


OBS_ENV = {
    "PPANEL_PROMETHEUS_URL": "http://127.0.0.1:59090",
    "PPANEL_LOKI_URL": "http://127.0.0.1:53100",
    "PPANEL_METRICS_SCRAPE_TOKEN_FILE": os.path.join(ROOT, ".lab/observability/scrape-token"),
    "PPANEL_WEBHOOK_HTTP_ALLOWLIST": "127.0.0.1:58080",
    "PPANEL_WEBHOOK_ALLOWLIST": "127.0.0.1:58080",
    "PPANEL_SMTP_URL": "smtp://127.0.0.1:51025",
    "PPANEL_SMTP_FROM": "ppanel-lab@ppanel.local",
    "PPANEL_TELEGRAM_API_BASE": "http://127.0.0.1:58080/telegram",
}
P9_ENV = {
    "PPANEL_PRIVATE_GATEWAY_URL": "https://lab-center-private:4444",
    "PPANEL_GATEWAY_LISTENERS": "public=0.0.0.0:4443,private=0.0.0.0:4444",
    "PPANEL_GATEWAY_HOSTNAMES": "localhost,host.docker.internal,lab-center-private",
    "PPANEL_DO_API_BASE": "http://127.0.0.1:58090",
}


def labnet_gateway():
    out = sh("docker", "network", "inspect", "-f", "{{range .IPAM.Config}}{{.Gateway}} {{end}}", "ppanel-lab-net")
    gw = out.split()[0] if out.split() else ""
    if not re.match(r"^\d+\.\d+\.\d+\.\d+$", gw):
        raise SystemExit(f"cannot determine the labnet gateway: {out!r}")
    return gw


def center_dest(container=NODE_A):
    ip = dx(container, "getent ahostsv4 host.docker.internal | awk 'NR==1{print $1}'")
    if not re.match(r"^\d+\.\d+\.\d+\.\d+$", ip or ""):
        raise SystemExit(f"cannot resolve host.docker.internal inside {container}: {ip!r}")
    return ip


# ================================================================ MCP / OAuth

def basic(cid, secret):
    return "Basic " + base64.b64encode(f"{urllib.parse.quote(cid, safe='')}:{urllib.parse.quote(secret, safe='')}"
                                       .encode()).decode()


def cc_token(client, scope, resource=MCP_URL):
    st, p, _ = http("POST", API + "/oauth/token", form={"grant_type": "client_credentials", "scope": scope,
                                                      "resource": resource},
                    headers={"Authorization": basic(client["id"], client["secret"])})
    if st != 200:
        return None, st, p
    SENSITIVE.append(p["access_token"])
    return p["access_token"], st, p


def mcp_raw(body, token=None, session=None, headers=None):
    h = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-11-25"}
    if token:
        h["Authorization"] = "Bearer " + token
    if session:
        h["Mcp-Session-Id"] = session
    h.update(headers or {})
    return http("POST", MCP_URL, body, h)


MCP_INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                       "clientInfo": {"name": "e2e-p14", "version": "1"}}}


def mcp_session(token):
    st, p, h = mcp_raw(MCP_INIT, token)
    if st != 200:
        return None, st
    sid = h.get("mcp-session-id")
    mcp_raw({"jsonrpc": "2.0", "method": "notifications/initialized"}, token, sid)
    return sid, st


def mcp_call(token, sid, name, args, rid=7):
    return mcp_raw({"jsonrpc": "2.0", "id": rid, "method": "tools/call",
                    "params": {"name": name, "arguments": args}}, token, sid)


def tool_result(payload):
    """structuredContent (or the JSON text content) of a tools/call JSON-RPC answer."""
    r = (payload or {}).get("result") or {}
    if isinstance(r.get("structuredContent"), dict):
        return r["structuredContent"]
    for c in r.get("content") or []:
        if c.get("type") == "text":
            try:
                return json.loads(c["text"])
            except (ValueError, KeyError):
                return {"text": c.get("text")}
    return r


def sdk(plan, client=None, token=None):
    """scripts/lab/p13-mcp-client.mjs (official SDK client). Secrets go through the environment only."""
    env = dict(os.environ)
    env.pop("PPANEL_E2E_TOKEN", None)
    if token:
        env["PPANEL_E2E_TOKEN"] = token
    else:
        env["PPANEL_E2E_CLIENT_ID"] = client["id"]
        env["PPANEL_E2E_CLIENT_SECRET"] = client["secret"]
    out = sh("node", os.path.join(LAB, "p13-mcp-client.mjs"), env=env, input_text=json.dumps({"url": MCP_URL, **plan}),
             check=False, timeout=600)
    try:
        return json.loads(out)
    except json.JSONDecodeError:
        raise SystemExit(f"SDK client output unreadable: {out[:500]}")


def sdk_call(client, name, args):
    rep = sdk({"scope": " ".join(client["scopes"]), "steps": [{"op": "call", "name": name, "args": args}]}, client)
    if not rep.get("ok"):
        raise SystemExit(f"SDK client could not connect: {json.dumps(rep)[:500]}")
    return rep["steps"][0]


def make_mcp_client(owner, name, scopes, envs, grants=("client_credentials",)):
    body = {"name": f"{name}-{TAG}", "kind": "custom", "grantTypes": list(grants), "scopes": scopes,
            "environments": envs}
    _, r = call("POST", "/mcp/clients", owner, body, expect=201, step_up=True)
    c = {"id": r["data"]["client"]["id"], "secret": r["data"].get("clientSecret"), "scopes": scopes}
    if c["secret"]:
        SENSITIVE.append(c["secret"])
    return c


def mcp_policy(owner, client, environment, mode="active"):
    call("POST", "/mcp/policies", owner, {"clientId": client["id"], "environment": environment, "mode": mode},
         expect=201, step_up=True)


# ================================================================ SSH (P10)

SSH_USER = "ops"
WS_CLIENT = os.path.join(LAB, "p10-ws-client.mjs")
FOREIGN_LINE = "# p14-e2e foreign line: must survive every ssh.keys.sync byte-for-byte"


def host_fps(container=NODE_S):
    out = dx(container, "for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf \"$f\"; done")
    return {line.split()[1] for line in out.splitlines() if line.strip()}


def ssh_reset_target(container=NODE_S):
    dx(container, f"install -d -o {SSH_USER} -g {SSH_USER} -m 0700 /home/{SSH_USER}/.ssh && "
                  f"printf '%s\\n' '{FOREIGN_LINE}' > /home/{SSH_USER}/.ssh/authorized_keys && "
                  f"chown {SSH_USER}:{SSH_USER} /home/{SSH_USER}/.ssh/authorized_keys && "
                  f"chmod 0600 /home/{SSH_USER}/.ssh/authorized_keys")


def ssh_credential(admin, op, sid, name):
    _, c = call("POST", "/ssh/credentials", op, {"name": name, "mode": "generate"}, expect=201, step_up=True)
    cid = c["data"]["id"]
    call("POST", f"/ssh/credentials/{cid}/deploy", op, {"serverId": sid, "sshUser": SSH_USER}, expect=202)

    def installed():
        _, r = call("GET", "/ssh/credentials", admin, expect=200)
        cr = next((x for x in data_list(r) if x["id"] == cid), {}) or {}
        dep = next((d for d in cr.get("deployments") or [] if d.get("serverId") == sid), None)
        if dep and dep["status"] == "failed":
            raise SystemExit(f"ssh key deployment failed: {dep.get('lastError')}")
        return dep if dep and dep["status"] == "installed" else None
    return c["data"], poll(installed, 120, 3, f"ssh credential {name} installed")


def ssh_scan_and_trust(op, sid, want, path="public", timeout=120):
    def ready():
        _, r = call("POST", f"/servers/{sid}/ssh/host-keys/scan", op, {"path": path}, expect=(200, 201))
        ks = [k for k in data_list(r, "keys", "hostKeys") if k["fingerprintSha256"] in want]
        return ks if ks and all(k.get("agentMatch") is True for k in ks) else None
    ks = poll(ready, timeout, 5, "host key scan with agentMatch true")
    for k in ks:
        if k["status"] != "trusted":
            call("POST", f"/ssh/host-keys/{k['id']}/trust", op, {}, expect=200, step_up=True)
    return ks


def ssh_grant(user, sid, reason, path="public", expect=201):
    return call("POST", "/ssh/grants", user, {"serverId": sid, "sshUser": SSH_USER, "endpointPath": path,
                                              "durationMinutes": 15, "reason": reason}, expect=expect)


def ssh_session(user, gid, step_up=False, expect=201):
    return call("POST", "/ssh/sessions", user, {"grantId": gid, "cols": 80, "rows": 24}, expect=expect,
                step_up=step_up)


def ws_run(sess, steps, timeout_ms=60000, auth=True, origin=WEB_ORIGIN):
    SENSITIVE.append(sess.get("ticket", ""))
    pre = [{"text": {"type": "auth", "ticket": sess["ticket"], "sessionId": sess["sessionId"]}}] if auth else []
    u = urllib.parse.urlsplit(sess["wsUrl"])
    url = urllib.parse.urlunsplit((u.scheme, urllib.parse.urlsplit(API).netloc, u.path, u.query, ""))
    cfg = {"url": url, "origin": origin, "timeoutMs": timeout_ms, "steps": pre + steps}
    p = subprocess.run(["node", WS_CLIENT], input=json.dumps(cfg), capture_output=True, text=True,
                       timeout=timeout_ms / 1000 + 30)
    try:
        return json.loads(p.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        raise SystemExit(f"ws client failed: {p.stderr[:400]}")


def ws_msg(r, typ):
    return next((m for m in r.get("messages", []) if m.get("type") == typ), None)


def ws_summary(r):
    return {k: r.get(k) for k in ("upgradeStatus", "closeCode", "closeReason", "error", "stdoutBytes")} | {
        "messages": [m for m in r.get("messages", []) if m.get("type") not in ("pong",)][:5]}


# ================================================================ firewall (P11)

def nft_table(c):
    return dx(c, "nft list table inet ppanel 2>/dev/null || true", check=False)


def nft_rule_ids(c):
    return sorted(set(re.findall(r'comment "ppanel:rule:([a-z0-9-]+)', nft_table(c))))


def ufw_tagged_ids(c):
    return sorted(set(re.findall(r"# ppanel:([a-z0-9-]+):[0-9a-f]{8}",
                                 dx(c, "ufw status numbered 2>&1 || true", check=False))))


def fw_jobs(sid):
    return int(psql(f"select count(*) from jobs where server_id = '{sid}' and type like 'firewall.%'") or 0)


def reset_node_firewalls(agents):
    for a in agents:
        a.stop()
    for c in (F1, F2):
        dx(c, "pkill -f '[f]irewall-watchdog' || true", check=False)
        dx(c, "nft delete table inet ppanel 2>/dev/null; nft delete table inet p11external 2>/dev/null; "
              "rm -rf /var/lib/ppanel-agent/firewall; true", check=False)
    for _ in range(50):
        m = re.findall(r"^\[\s*(\d+)\].*# (?:ppanel:|p11-e2e-foreign)",
                       dx(F2, "ufw status numbered 2>&1 || true", check=False), re.M)
        if not m:
            break
        dx(F2, f"ufw --force delete {m[-1]} >/dev/null", check=False)
    http("POST", "http://127.0.0.1:58090/_lab/firewalls/reset")


def fw_ssh_rule(ports):
    return {"id": "ssh-center", "direction": "in", "action": "allow", "protocol": "tcp", "ports": ports,
            "sources": [{"kind": "center"}], "comment": "Center SSH gateway"}


FW_WEB = {"id": "web", "direction": "in", "action": "allow", "protocol": "tcp", "ports": "80,443"}
FW_DROP_IN = {"inbound": "drop", "outbound": "accept"}
FW_ACCEPT = {"inbound": "accept", "outbound": "accept"}


def fw_policy(op, name, rules, defaults, target_kind="host"):
    _, p = call("POST", "/firewall/policies", op, {"name": name, "description": "p14 e2e", "targetKind": target_kind},
                expect=201)
    pid = p["data"]["id"]
    return pid, fw_version(op, pid, rules, defaults)


def fw_version(op, pid, rules, defaults, note="p14 e2e"):
    _, v = call("POST", f"/firewall/policies/{pid}/versions", op, {"rules": rules, "defaults": defaults, "note": note},
                expect=201)
    return v["data"]


def fw_assign(op, pid, scope_type, scope_id, priority=100):
    _, a = call("POST", f"/firewall/policies/{pid}/assignments", op,
                {"scopeType": scope_type, "scopeId": scope_id, "priority": priority}, expect=201)
    return a["data"]["id"]


def fw_rollout(op, pid, vid, expect=(201, 422), rollback_after=45, **kw):
    body = {"policyId": pid, "versionId": vid, "rollbackAfterSec": rollback_after}
    body.update(kw)
    return call("POST", "/firewall/rollouts", op, body, expect=expect)


def fw_get(user, rid):
    return get(f"/firewall/rollouts/{rid}", user)


def fw_start(op, rid, acks=None, expect=200):
    return call("POST", f"/firewall/rollouts/{rid}/start", op, {"acknowledgedRisks": acks or []}, expect=expect,
                step_up=True)


def fw_wait(user, rid, statuses, timeout=300, every=2):
    return poll(lambda: (lambda r: r if r["status"] in statuses else None)(fw_get(user, rid)), timeout, every,
                f"rollout {rid} in {statuses}")


def fw_target(r, sid):
    return next((t for t in r.get("targets") or [] if t.get("serverId") == sid), None)


def fw_tsum(t):
    return {k: (t or {}).get(k) for k in ("stage", "position", "status", "applyId", "errorCode", "verification")}


def fw_lockout_codes(payload):
    codes = {err(payload)}
    for t in ((payload.get("error") or {}).get("details") or {}).get("targets") or []:
        for f in t.get("findings") or []:
            codes.add(f.get("code"))
    return {c for c in codes if c}


def fw_outcome(c, apply_id):
    raw = dx(c, f"cat /var/lib/ppanel-agent/firewall/{apply_id}/outcome.json 2>/dev/null || true", check=False)
    try:
        return json.loads(raw) if raw else None
    except ValueError:
        return None


def ssh_banner(port, timeout=4):
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        s.settimeout(timeout)
        return s.recv(32).startswith(b"SSH-2.0-")
    except OSError:
        return False


# ================================================================ agent protocol (job redelivery)

class FakeAgent:
    """Speaks the agent gateway protocol with a node's real mTLS identity (copied from its state dir)."""

    def __init__(self, container, state_dir="/var/lib/ppanel-agent"):
        d = os.path.join(ROOT, ".lab", "p14", "ident-" + container)
        os.makedirs(d, exist_ok=True)
        os.chmod(d, 0o700)
        for f in ("agent.crt", "agent.key", "ca.crt"):
            sh("docker", "cp", f"{container}:{state_dir}/{f}", os.path.join(d, f))
        os.chmod(os.path.join(d, "agent.key"), 0o600)
        self.ctx = ssl.create_default_context(cafile=os.path.join(d, "ca.crt"))
        self.ctx.load_cert_chain(os.path.join(d, "agent.crt"), os.path.join(d, "agent.key"))
        self.dir = d

    def req(self, method, path, body=None, timeout=40):
        st, p, _ = http(method, "https://localhost:4443" + path, body, {"X-Agent-Protocol": "1"}, timeout=timeout,
                        ctx=self.ctx)
        return st, p

    def lease(self, job_id, tries=8):
        for _ in range(tries):
            _, r = self.req("GET", "/agent/v1/tasks?waitSec=5")
            for g in (r.get("data") or {}).get("tasks") or []:
                if g["jobId"] == job_id:
                    SENSITIVE.append(g.get("leaseToken", ""))
                    return g
        return None

    def wipe(self):
        for f in ("agent.crt", "agent.key", "ca.crt"):
            try:
                os.remove(os.path.join(self.dir, f))
            except OSError:
                pass


def job_get(user, sid, jid):
    j = get(f"/servers/{sid}/jobs/{jid}", user)
    if not j.get("error") and isinstance(j.get("result"), dict) and isinstance(j["result"].get("error"), dict):
        j["error"] = j["result"]["error"]
    return j


# ================================================================ entry point

def run(suite, main):
    os.chdir(ROOT)
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    try:
        main(suite)
    except KeyboardInterrupt:
        suite.steps.append({"step": "interrupted", "result": "FAIL", "at": iso(), "error": "signal / Ctrl-C"})
    except SystemExit as e:
        if e.code not in (0, None):
            suite.steps.append({"step": "aborted", "result": "FAIL", "at": iso(), "error": str(e.code)[:900]})
            print(f"FAIL    aborted: {e.code}", flush=True)
    except Exception as e:  # noqa: BLE001
        suite.steps.append({"step": "aborted", "result": "FAIL", "at": iso(), "error": f"{type(e).__name__}: {e}",
                            "trace": traceback.format_exc()[-1500:]})
        print(f"FAIL    aborted: {type(e).__name__}: {e}", flush=True)
    finally:
        try:
            stop_mcp()
        finally:
            stop_center()
    suite.finish()
