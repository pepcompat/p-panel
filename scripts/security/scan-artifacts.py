#!/usr/bin/env python3
"""P14-T3 artifact secret scan (stdlib only).

Scans the artifacts a certification run produces (evidence JSON, Center/MCP/agent logs, Playwright
traces and results, API response captures) for secret material and fails on any hit.

  scripts/security/scan-artifacts.py                       # default artifact set (see DEFAULT_TARGETS)
  scripts/security/scan-artifacts.py docs/evidence/2026-12-01 .lab/evidence/e2e-p13-api.log
  scripts/security/scan-artifacts.py --report out.json     # JSON report to a file (stdout otherwise)
  scripts/security/scan-artifacts.py --self-test           # prove every rule fires and the allowlist works

Rules: PEM private keys, OpenSSH key bodies, JWTs (header decodes to JSON with "alg"), pPanel opaque
secret prefixes (ppmcs_/ppmss_/ppmrt_/ppmac_ MCP, ppe_ enrollment), the session refresh cookie
(ppanel_rt=), secret-named JSON fields with a non-redacted value, TOTP otpauth secrets, restic / DB
connection strings and passwords, AWS / GitHub / DigitalOcean / Telegram token shapes, the security
suite's canaries (CANARY…, TEST_FAKE_…) and every lab credential value found in the gitignored lab
secret env files (.lab/backup/**/*.env, .lab/backup-p12/*.env; *PASSWORD*/*SECRET*/*TOKEN* keys).

Zip files (Playwright trace.zip) are scanned member by member; other binaries are skipped and listed.
The report never contains a secret value: only rule, file, line, a 4-char prefix, length and a
sha256 prefix of the match. Known fake fixtures are allowlisted explicitly in
scripts/security/scan-allowlist.json (path regex + rule + optional sha256 of the match + reason).

Exit codes: 0 clean, 1 at least one non-allowlisted hit, 2 usage / IO error.
"""
from __future__ import annotations

import argparse
import base64
import glob
import hashlib
import io
import json
import os
import re
import sys
import zipfile
from dataclasses import asdict, dataclass
from datetime import datetime, timezone

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
DEFAULT_TARGETS = [
    "docs/evidence/**",
    ".lab/**/*.log",
    ".lab/journeys/**",
    ".lab/certification/**",
    "apps/web/test-results/**",
]
DEFAULT_CANARY_ENV = [".lab/backup/**/*.env", ".lab/backup-p12/*.env"]
DEFAULT_ALLOWLIST = os.path.join(REPO, "scripts", "security", "scan-allowlist.json")
MAX_FILE = 64 * 1024 * 1024
TEXT_EXT_SKIP = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".webm", ".mp4", ".woff", ".woff2", ".ttf", ".ico"}

REDACTED = re.compile(
    r"^(\*+|\[?REDACTED\]?|<redacted>|<set>|redacted|\{set:true\}|x+|\.\.\.|…|null|none|true|false|"
    r"\$\{?[A-Z_]+\}?|<[^>]+>|\{\{[^}]+\}\})$",
    re.I,
)

SECRET_FIELDS = (
    "accessToken|access_token|refreshToken|refresh_token|clientSecret|client_secret|stepUpToken|"
    "privateKey|private_key|passphrase|botToken|signingSecret|webhookSecret|serviceSecret|"
    "restPassword|repoPassword|password|totpSecret|otpSecret|apiToken|api_token|subject_token"
)


@dataclass
class Rule:
    id: str
    pattern: re.Pattern
    group: int = 0
    check: object = None  # optional callable(match_text) -> bool (True = real hit)
    description: str = ""


def _jwt_ok(s: str) -> bool:
    head = s.split(".", 1)[0]
    try:
        raw = base64.urlsafe_b64decode(head + "=" * (-len(head) % 4))
        return '"alg"' in raw.decode("utf-8", "replace")
    except Exception:
        return False


def _not_redacted(s: str) -> bool:
    return not REDACTED.match(s.strip())


RULES: list[Rule] = [
    Rule("pem_private_key",
         re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----(?:\\n|\s)+[A-Za-z0-9+/=]{40,}"),
         description="PEM private key with a body"),
    Rule("openssh_key_body", re.compile(r"b3BlbnNzaC1rZXktdjE[A-Za-z0-9+/=]{20,}"),
         description="OpenSSH private key body (base64 'openssh-key-v1')"),
    Rule("jwt", re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{0,}"),
         check=_jwt_ok, description="JSON Web Token (signed or alg=none)"),
    Rule("mcp_client_secret", re.compile(r"ppmcs_[A-Za-z0-9_-]{16,}")),
    Rule("mcp_service_secret", re.compile(r"ppmss_[A-Za-z0-9_-]{16,}")),
    Rule("mcp_refresh_token", re.compile(r"ppmrt_[A-Za-z0-9_-]{16,}")),
    Rule("mcp_auth_code", re.compile(r"ppmac_[A-Za-z0-9_-]{16,}")),
    Rule("enrollment_token", re.compile(r"ppe_[A-Za-z0-9_-]{20,}")),
    Rule("session_refresh_cookie", re.compile(r"ppanel_rt=([A-Za-z0-9_%-]{20,})"), group=1),
    Rule("secret_field",
         re.compile(r'"(?:' + SECRET_FIELDS + r')"\s*:\s*"([^"\\]{8,})"'), group=1, check=_not_redacted,
         description="secret-named JSON field with a non-redacted value"),
    Rule("totp_secret", re.compile(r"otpauth://totp/[^\s\"']*?[?&]secret=([A-Z2-7]{16,})", re.I), group=1),
    Rule("restic_password",
         re.compile(r"RESTIC_(?:REST_)?PASSWORD\s*[=:]\s*['\"]?([^\s'\"]{8,})"), group=1, check=_not_redacted),
    Rule("credential_url",
         re.compile(r"\b(?:rest:)?(?:https?|postgres(?:ql)?|mysql|mariadb|redis|s3)://[^\s:/@\"']+:([^\s@/\"']{6,})@"),
         group=1, check=_not_redacted, description="URL with embedded password (restic rest:, DB DSN)"),
    Rule("sql_password", re.compile(r"\bPASSWORD\s+'([^']{8,})'", re.I), group=1, check=_not_redacted),
    Rule("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    Rule("aws_secret_key",
         re.compile(r"aws_secret_access_key\s*[=:]\s*['\"]?([A-Za-z0-9/+]{40})", re.I), group=1),
    Rule("github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b")),
    Rule("digitalocean_token", re.compile(r"\bdo[opr]_v1_[a-f0-9]{64}\b")),
    Rule("telegram_bot_token", re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b")),
    Rule("security_suite_canary", re.compile(r"\bCANARY[a-z0-9]{2,20}[0-9a-f]{18}\b"),
         description="tests/security canary value"),
    Rule("test_fake_secret", re.compile(r"\bTEST_FAKE_[A-Z0-9_]{3,}\b"),
         description="obvious fake fixture secret (allowlist where expected)"),
]


@dataclass
class Hit:
    rule: str
    file: str
    line: int
    preview: str
    length: int
    sha256: str
    allowlisted: str | None = None


def redact_preview(s: str) -> str:
    return (s[:4] + "…") if len(s) > 4 else "…"


def load_allowlist(path: str) -> list[dict]:
    if not path or not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    entries = data.get("entries", [])
    for e in entries:
        if not e.get("reason"):
            raise ValueError(f"allowlist entry without a reason: {e}")
        e["_path"] = re.compile(e.get("path", ".*"))
    return entries


def allowed(entries: list[dict], hit: Hit) -> str | None:
    for e in entries:
        if e.get("rule") not in (None, "*", hit.rule):
            continue
        if not e["_path"].search(hit.file):
            continue
        sha = e.get("sha256")
        if sha and not hit.sha256.startswith(sha[: len(hit.sha256)]) and sha != hit.sha256:
            continue
        return e["reason"]
    return None


def load_canaries(patterns: list[str]) -> list[str]:
    vals: set[str] = set()
    for pat in patterns:
        for p in glob.glob(os.path.join(REPO, pat), recursive=True):
            try:
                with open(p, encoding="utf-8", errors="replace") as f:
                    for ln in f:
                        m = re.match(r"\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*['\"]?([^'\"\n]*)", ln)
                        if m and re.search(r"PASSWORD|SECRET|TOKEN", m.group(1)) and len(m.group(2)) >= 8:
                            vals.add(m.group(2))
            except OSError:
                pass
    return sorted(vals)


def scan_text(name: str, text: str, canaries: list[str]) -> list[Hit]:
    hits: list[Hit] = []
    line_starts = [0] + [m.end() for m in re.finditer("\n", text)]

    def line_of(pos: int) -> int:
        lo, hi = 0, len(line_starts) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if line_starts[mid] <= pos:
                lo = mid
            else:
                hi = mid - 1
        return lo + 1

    def add(rule: str, pos: int, val: str):
        hits.append(Hit(rule, name, line_of(pos), redact_preview(val), len(val),
                        hashlib.sha256(val.encode()).hexdigest()[:16]))

    for r in RULES:
        for m in r.pattern.finditer(text):
            val = m.group(r.group)
            if r.check and not r.check(val):
                continue
            add(r.id, m.start(r.group), val)
    for c in canaries:
        start = 0
        while (i := text.find(c, start)) >= 0:
            add("lab_credential_value", i, c)
            start = i + len(c)
    return hits


def iter_files(targets: list[str]) -> list[str]:
    out: list[str] = []
    for t in targets:
        p = t if os.path.isabs(t) else os.path.join(REPO, t)
        if any(ch in t for ch in "*?["):
            out += [x for x in glob.glob(p, recursive=True) if os.path.isfile(x)]
        elif os.path.isdir(p):
            for root, _, files in os.walk(p):
                out += [os.path.join(root, f) for f in files]
        elif os.path.isfile(p):
            out.append(p)
    return sorted(set(out))


def scan_large(path: str, rel: str, canaries: list[str], skipped: list[str]) -> list[Hit]:
    """Big logs: scan in line-aligned chunks (line numbers are offset per chunk)."""
    hits: list[Hit] = []
    line_base = 0
    with open(path, "rb") as f:
        head = f.read(8192)
        if b"\x00" in head:
            skipped.append(f"{rel} (binary)")
            return []
        f.seek(0)
        while True:
            chunk = f.readlines(8 * 1024 * 1024)
            if not chunk:
                break
            text = b"".join(chunk).decode("utf-8", "replace")
            for h in scan_text(rel, text, canaries):
                h.line += line_base
                hits.append(h)
            line_base += len(chunk)
    return hits


def scan_file(path: str, canaries: list[str], skipped: list[str]) -> list[Hit]:
    rel = os.path.relpath(path, REPO)
    if os.path.splitext(path)[1].lower() in TEXT_EXT_SKIP:
        return []
    try:
        if os.path.getsize(path) > MAX_FILE:
            return scan_large(path, rel, canaries, skipped)
        with open(path, "rb") as f:
            data = f.read()
    except OSError as e:
        skipped.append(f"{rel} ({e})")
        return []
    if data[:4] == b"PK\x03\x04":
        hits: list[Hit] = []
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                for info in z.infolist():
                    if info.is_dir() or info.file_size > MAX_FILE:
                        continue
                    if os.path.splitext(info.filename)[1].lower() in TEXT_EXT_SKIP:
                        continue
                    blob = z.read(info)
                    if b"\x00" in blob[:8192]:
                        continue
                    hits += scan_text(f"{rel}!{info.filename}", blob.decode("utf-8", "replace"), canaries)
        except zipfile.BadZipFile:
            skipped.append(f"{rel} (bad zip)")
        return hits
    if b"\x00" in data[:8192]:
        skipped.append(f"{rel} (binary)")
        return []
    return scan_text(rel, data.decode("utf-8", "replace"), canaries)


def self_test() -> int:
    k = base64.b64encode(b"openssh-key-v1\x00" + b"A" * 60).decode()
    jwt_h = base64.urlsafe_b64encode(b'{"alg":"EdDSA","typ":"at+jwt"}').decode().rstrip("=")
    jwt_p = base64.urlsafe_b64encode(b'{"sub":"1234567890abc"}').decode().rstrip("=")
    samples = {
        "pem_private_key": "-----BEGIN PRIVATE KEY-----\n" + "M" * 64,
        "openssh_key_body": k,
        "jwt": f"{jwt_h}.{jwt_p}.{'s' * 43}",
        "mcp_client_secret": "ppmcs_" + "a" * 32,
        "mcp_service_secret": "ppmss_" + "b" * 32,
        "mcp_refresh_token": "ppmrt_" + "c" * 32,
        "mcp_auth_code": "ppmac_" + "d" * 32,
        "enrollment_token": "ppe_" + "e" * 40,
        "session_refresh_cookie": "Set-Cookie: ppanel_rt=" + "f" * 43 + "; HttpOnly",
        "secret_field": '{"clientSecret": "s3cr3t-value-1234"}',
        "totp_secret": "otpauth://totp/pPanel:x?secret=JBSWY3DPEHPK3PXPJBSW&issuer=pPanel",
        "restic_password": "RESTIC_PASSWORD=" + "9" * 24,
        "credential_url": "postgres://app:hunter2hunter2@db:5432/app",
        "sql_password": "ALTER ROLE x PASSWORD '" + "Q" * 43 + "'",
        "aws_access_key_id": "AKIA" + "Z" * 16,
        "aws_secret_key": "aws_secret_access_key = " + "w" * 40,
        "github_token": "ghp_" + "g" * 36,
        "digitalocean_token": "dop_v1_" + "a" * 64,
        "telegram_bot_token": "123456789:" + "T" * 35,
        "security_suite_canary": "CANARYpw" + "0" * 18,
        "test_fake_secret": "TEST_FAKE_DO_TOKEN",
    }
    bad = []
    for rule, s in samples.items():
        if rule not in {h.rule for h in scan_text("t", s, [])}:
            bad.append(f"rule {rule} did not fire")
    negatives = [
        '{"password": "[REDACTED]"}', '{"clientSecret": "***"}', '{"token": {"set": true}}',
        "-----BEGIN OPENSSH PRIVATE KEY-----", "eyJhbGciOi.notajwt", "postgres://app:***@db/app",
        "RESTIC_PASSWORD=${RESTIC_PASSWORD}", "ppmcs_",
    ]
    for s in negatives:
        h = scan_text("t", s, [])
        if h:
            bad.append(f"false positive {[x.rule for x in h]} on {s[:30]!r}")
    if not scan_text("t", "x lab-secret-value-123 y", ["lab-secret-value-123"]):
        bad.append("lab canary literal did not fire")
    h = scan_text("docs/evidence/x.json", "TEST_FAKE_DO_TOKEN", [])[0]
    entries = [{"path": r"^docs/evidence/", "rule": "test_fake_secret", "reason": "fixture",
                "_path": re.compile(r"^docs/evidence/")}]
    if allowed(entries, h) != "fixture":
        bad.append("allowlist did not match")
    if bad:
        print("\n".join(bad), file=sys.stderr)
        return 1
    print(f"self-test ok: {len(samples)} rules fire, {len(negatives)} redacted forms ignored")
    return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("targets", nargs="*", help="files / dirs / globs (relative to the repo root)")
    ap.add_argument("--allowlist", default=DEFAULT_ALLOWLIST)
    ap.add_argument("--canary-env", action="append", default=None,
                    help="glob of KEY=VALUE files whose *PASSWORD*/*SECRET*/*TOKEN* values are canaries")
    ap.add_argument("--report", help="write the JSON report here (default: stdout)")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    try:
        entries = load_allowlist(a.allowlist)
    except (ValueError, json.JSONDecodeError) as e:
        print(f"allowlist: {e}", file=sys.stderr)
        return 2
    targets = a.targets or DEFAULT_TARGETS
    canaries = load_canaries(a.canary_env if a.canary_env is not None else DEFAULT_CANARY_ENV)
    files = iter_files(targets)
    skipped: list[str] = []
    hits: list[Hit] = []
    for f in files:
        hits += scan_file(f, canaries, skipped)
    for h in hits:
        h.allowlisted = allowed(entries, h)
    findings = [h for h in hits if not h.allowlisted]
    report = {
        "tool": "scan-artifacts",
        "scannedAt": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "targets": targets,
        "filesScanned": len(files) - len(skipped),
        "skipped": skipped,
        "labCanaries": len(canaries),
        "rules": [r.id for r in RULES] + ["lab_credential_value"],
        "findings": [asdict(h) for h in findings],
        "allowlisted": [asdict(h) for h in hits if h.allowlisted],
        "result": "fail" if findings else "pass",
    }
    out = json.dumps(report, indent=2)
    if a.report:
        os.makedirs(os.path.dirname(os.path.abspath(a.report)), exist_ok=True)
        with open(a.report, "w", encoding="utf-8") as f:
            f.write(out + "\n")
        print(f"scan-artifacts: {report['result']} — {len(findings)} finding(s), "
              f"{len(report['allowlisted'])} allowlisted, {report['filesScanned']} file(s); report {a.report}")
    else:
        print(out)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
