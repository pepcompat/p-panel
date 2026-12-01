"""Lab owner authentication for the lab E2E / chaos scripts (SEC-P14-01). LAB ONLY.

Since SEC-P14-01, `POST /users`, `POST /users/:id/role-bindings` and `DELETE /role-bindings/:id` need `X-Step-Up`,
and step-up needs TOTP. The seeded owner `superadmin@ppanel.local` (platform_owner, password `password`) therefore
gets a TOTP factor ONCE, through the normal MFA routes (setup + confirm); its seed is kept in the gitignored
`.lab/lab-owner-totp` (0600) so every later lab run can log in (password + TOTP) and step up. TOTP codes are
single-use per 30 s window ACROSS processes: `next_code()` serialises them through `.lab/lab-owner-totp.last`
(flock), so back-to-back scripts never replay a code.

  owner_secret()            the owner's TOTP seed (enrols it on first use)
  next_code()               a fresh, never-used owner TOTP code
  owner_login()             -> access token (password + TOTP)
  owner_step_up(token)      -> {"X-Step-Up": <token>} (cached ~4 min per access token)

Recovery when the seed file was lost but the factor exists (lab dev DB only):
  python3 -I scripts/lab/_labauth.py --reset-owner-mfa   (deletes superadmin's mfa_factors rows in the dev Postgres)
Secrets are never printed.
"""
import base64
import fcntl
import hashlib
import hmac
import json
import os
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
API = os.environ.get("PPANEL_LAB_API", "http://localhost:4000/api/v1")
OWNER_EMAIL = "superadmin@ppanel.local"
OWNER_PASSWORD = "password"  # dev seeder password (team standard), lab only
SEED_FILE = os.path.join(ROOT, ".lab", "lab-owner-totp")
LAST_FILE = SEED_FILE + ".last"
PG = os.environ.get("PPANEL_E2E_PG_CONTAINER", "ppanel-dev-postgres-1")
_cache = {}


def _http(method, path, body=None, token=None, headers=None):
    h = {"Content-Type": "application/json", "Accept": "application/json", "X-Request-ID": str(uuid.uuid4())}
    if token:
        h["Authorization"] = "Bearer " + token
    h.update(headers or {})
    req = urllib.request.Request(API + path, data=json.dumps(body).encode() if body is not None else None,
                                 method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except ValueError:
            return e.code, {}


def _totp(secret, counter):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    d = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = d[-1] & 0x0F
    return f"{(struct.unpack('>I', d[o:o + 4])[0] & 0x7FFFFFFF) % 1000000:06d}"


def _read_secret():
    try:
        return open(SEED_FILE).read().strip() or None
    except OSError:
        return None


def owner_secret():
    s = _read_secret()
    if s:
        return s
    st, p = _http("POST", "/auth/login", {"email": OWNER_EMAIL, "password": OWNER_PASSWORD})
    if st != 200:
        raise SystemExit(f"lab owner login -> {st}: {(p.get('error') or {}).get('code')}")
    d = p["data"]
    if "accessToken" not in d:
        raise SystemExit("the lab owner already has a TOTP factor but .lab/lab-owner-totp is missing: run "
                         "`python3 -I scripts/lab/_labauth.py --reset-owner-mfa` (lab dev DB only), then re-run")
    tok = d["accessToken"]
    st, s1 = _http("POST", "/auth/mfa/totp/setup", token=tok)
    if st != 200:
        raise SystemExit(f"lab owner TOTP setup -> {st}: {(s1.get('error') or {}).get('code')}")
    secret = urllib.parse.parse_qs(urllib.parse.urlparse(s1["data"]["otpauthUrl"]).query)["secret"][0]
    os.makedirs(os.path.dirname(SEED_FILE), exist_ok=True)
    fd = os.open(SEED_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(secret + "\n")
    st, c = _http("POST", "/auth/mfa/totp/confirm", {"code": _claim_code(secret)}, token=tok)
    if st != 200:
        os.remove(SEED_FILE)
        raise SystemExit(f"lab owner TOTP confirm -> {st}: {(c.get('error') or {}).get('code')}")
    print("[lab] TOTP enrolled for the lab owner (seed in .lab/lab-owner-totp, 0600)", flush=True)
    return secret


def _claim_code(secret):
    """A code from a 30 s window no process has used yet (flock-serialised)."""
    os.makedirs(os.path.dirname(LAST_FILE), exist_ok=True)
    with open(LAST_FILE, "a+") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        f.seek(0)
        try:
            last = int(f.read().strip() or 0)
        except ValueError:
            last = 0
        while int(time.time()) // 30 <= last:
            time.sleep(0.5)
        counter = int(time.time()) // 30
        f.seek(0)
        f.truncate()
        f.write(str(counter))
        f.flush()
        return _totp(secret, counter)


def next_code():
    return _claim_code(owner_secret())


def owner_login():
    secret = owner_secret()
    st, p = _http("POST", "/auth/login", {"email": OWNER_EMAIL, "password": OWNER_PASSWORD})
    if st != 200:
        raise SystemExit(f"lab owner login -> {st}: {(p.get('error') or {}).get('code')}")
    d = p["data"]
    if "accessToken" not in d:
        st, p = _http("POST", "/auth/mfa/verify", {"mfaToken": d["mfaToken"], "code": _claim_code(secret)})
        if st != 200:
            raise SystemExit(f"lab owner MFA verify -> {st}: {(p.get('error') or {}).get('code')}")
        d = p["data"]
    return d["accessToken"]


def owner_step_up(token):
    c = _cache.get(token)
    if c and time.time() - c[1] < 240:
        return {"X-Step-Up": c[0]}
    st, p = _http("POST", "/auth/step-up", {"code": next_code()}, token=token)
    if st != 200:
        raise SystemExit(f"lab owner step-up -> {st}: {(p.get('error') or {}).get('code')}")
    _cache[token] = (p["data"]["stepUpToken"], time.time())
    return {"X-Step-Up": p["data"]["stepUpToken"]}


def reset_owner_mfa():
    sql = ("delete from mfa_factors where user_id = (select id from users where email = "
           f"'{OWNER_EMAIL}')")
    subprocess.run(["docker", "exec", PG, "psql", "-U", "ppanel", "-d", "ppanel", "-v", "ON_ERROR_STOP=1", "-c", sql],
                   check=True, capture_output=True)
    for f in (SEED_FILE, LAST_FILE):
        try:
            os.remove(f)
        except OSError:
            pass
    print("[lab] lab owner MFA factor removed (dev DB); the next lab run enrols a new one")


if __name__ == "__main__":
    if "--reset-owner-mfa" in sys.argv:
        reset_owner_mfa()
    else:
        sys.exit(__doc__)
