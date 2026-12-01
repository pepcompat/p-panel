#!/usr/bin/env python3
"""Helper for scripts/lab/certify.sh (P14 certification run). LAB ONLY.

  _certify.py record <runs.jsonl> <suite> <kind> <exitCode> <startEpoch> <endEpoch> <evidence|-> <log> [note]
      parse one suite's evidence JSON (phase schema: steps[].ok true/false/null; chaos + P14 schema:
      steps[].result PASS/FAIL/BLOCKED/INFO) and append one record to runs.jsonl
  _certify.py summary <runs.jsonl> <summary.json> <startEpoch> [--with-journeys 0|1]
      write certification/summary.json (suite, steps, pass/fail/blocked, commit, duration, environment notes)
  _certify.py center-start <logfile>      start ONE Center (apps/api/dist/main.js) with the lab env, wait until ready
  _certify.py center-stop                 stop whatever listens on :4000/:4443/:4444/:4200 (ports owned by this run)
  _certify.py with-center <logfile> -- cmd...   start a Center, run cmd (p3/p4/p4b need a running Center), stop it
  _certify.py chaos-center                start the chaos snapshot Center (scripts/chaos/_lib.py) unless one is up
  _certify.py chaos-run -- cmd...         chaos-center, then run cmd
  _certify.py disk                        print the Docker VM disk usage (percent)

Never prints secrets: evidence files are read for counts and failing step names only.
"""
import json
import os
import re
import signal
import subprocess
import sys
import time
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
PORTS = ("4000", "4443", "4444", "4200")


def sh(*argv, check=False, timeout=120):
    p = subprocess.run(list(argv), capture_output=True, text=True, timeout=timeout)
    return p.stdout.strip()


def iso(t):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(float(t)))


def classify(step):
    r = str(step.get("result", "")).upper() if isinstance(step.get("result"), str) else ""
    if r in ("PASS", "FAIL", "BLOCKED", "INFO") and "ok" not in step:
        return {"PASS": "pass", "FAIL": "fail", "BLOCKED": "blocked"}.get(r, "info")
    if step.get("blocked") or step.get("ok") is None:
        return "blocked"
    return "pass" if step.get("ok") else "fail"


def record(runs, suite, kind, code, t0, t1, evidence, log, note=""):
    rec = {"suite": suite, "kind": kind, "exitCode": int(code), "startedAt": iso(t0), "finishedAt": iso(t1),
           "durationSec": round(float(t1) - float(t0)), "evidence": None, "log": os.path.relpath(log, ROOT),
           "steps": 0, "pass": 0, "fail": 0, "blocked": 0, "info": 0, "failedSteps": [], "blockedSteps": []}
    if note:
        rec["note"] = note
    files = [] if evidence in ("-", "") else [f for f in evidence.split(",") if f]
    found = [f for f in files if os.path.exists(f) and os.path.getmtime(f) >= float(t0) - 5]
    rec["evidence"] = [os.path.relpath(f, ROOT) for f in found] or None
    for f in found:
        try:
            doc = json.load(open(f))
        except (OSError, ValueError) as e:
            rec.setdefault("evidenceErrors", []).append(f"{os.path.basename(f)}: {e}")
            continue
        steps = doc.get("steps") or []
        if not steps and isinstance(doc.get("journeys"), list):
            # journeys schema (scripts/lab/journeys.sh): one entry per Playwright test, status PASS/FAIL/NOT RUN
            steps = [{"step": j.get("title") or j.get("id"),
                      "result": {"PASS": "PASS", "FAIL": "FAIL"}.get(j.get("status"), "BLOCKED"),
                      "error": j.get("error"), "blocked": j.get("reason")}
                     for j in doc["journeys"] if j.get("id") != "seed"]
        for s in steps:
            c = classify(s)
            rec[c] += 1
            rec["steps"] += 1
            name = str(s.get("step", "?"))[:160]
            if c == "fail":
                rec["failedSteps"].append({"step": name, "error": str(s.get("error") or "")[:300] or None})
            elif c == "blocked":
                rec["blockedSteps"].append({"step": name, "reason": str(s.get("blocked") or s.get("prerequisite")
                                                                         or "")[:300]})
    if not found and files:
        rec["evidenceErrors"] = [f"no fresh evidence file written ({', '.join(os.path.relpath(f, ROOT) for f in files)})"]
    if rec["fail"] or int(code) != 0:
        status = "FAIL"
    elif rec["steps"] == 0:
        status = "FAIL" if int(code) else "NO_EVIDENCE"
    elif rec["blocked"]:
        status = "PASS_WITH_BLOCKED"
    else:
        status = "PASS"
    if kind == "skipped":
        status = "BLOCKED"
    rec["status"] = status
    tail = ""
    if status != "PASS" and os.path.exists(log):
        lines = open(log, errors="replace").read().splitlines()
        tail = [ln[:300] for ln in lines if re.search(r"FAIL|ERROR|ABORT|Traceback|Error:", ln)][-6:]
        rec["logHighlights"] = tail
    with open(runs, "a") as f:
        f.write(json.dumps(rec) + "\n")
    print(f"[certify] {suite}: {status} ({rec['pass']} pass / {rec['fail']} fail / {rec['blocked']} blocked, "
          f"exit {code}, {rec['durationSec']} s)")


ENV_NOTES = [
    {"id": "P6-T05 center-recovery (apps/api/test/integration/center-recovery.spec.ts)",
     "status": "ENVIRONMENT_NOTE",
     "note": "Known local-only issue: on Docker Desktop for macOS restic fails with EIO reading /var/folders bind "
             "mounts, so this integration test cannot pass on this Mac. It is not part of the lab E2E run; CI "
             "(Linux) is the evidence for it."},
    {"id": "lab", "status": "ENVIRONMENT_NOTE",
     "note": "LAB ONLY: every node is a container on one Docker Desktop VM (not a VM / real host); see "
             "infra/lab/README.md for the limitations."},
]


def summary(runs, out, t0, with_journeys="0"):
    recs = [json.loads(line) for line in open(runs)] if os.path.exists(runs) else []
    commit = sh("git", "-C", ROOT, "rev-parse", "HEAD")
    dirty = sh("git", "-C", ROOT, "status", "--porcelain").splitlines()
    totals = {k: sum(r[k] for r in recs) for k in ("steps", "pass", "fail", "blocked")}
    by = {}
    for r in recs:
        by[r["status"]] = by.get(r["status"], 0) + 1
    version = open(os.path.join(ROOT, "VERSION")).read().strip() if os.path.exists(os.path.join(ROOT, "VERSION")) else None
    doc = {"certification": "P14 (docs/P14_CERTIFICATION_CONTRACT.md §2)", "lab": "LAB ONLY",
           "commit": commit, "dirty": dirty, "version": version, "startedAt": iso(t0), "finishedAt": iso(time.time()),
           "durationSec": round(time.time() - float(t0)),
           "verdict": "FAIL" if any(r["status"] == "FAIL" for r in recs) else
                      ("PASS_WITH_BLOCKED" if any(r["status"] != "PASS" for r in recs) else "PASS"),
           "suiteStatus": by, "totals": totals,
           "journeys": "included (--with-journeys)" if with_journeys == "1" else
                       "NOT RUN in this run: the lead runs scripts/lab/journeys.sh --lab at the end (certify.sh "
                       "--with-journeys)",
           "suites": [{k: r.get(k) for k in ("suite", "kind", "status", "steps", "pass", "fail", "blocked", "exitCode",
                                             "durationSec", "startedAt", "finishedAt", "evidence", "log", "note",
                                             "failedSteps", "blockedSteps", "evidenceErrors", "logHighlights",
                                             "vmDiskPct")
                       if r.get(k) not in (None, [], "")} for r in recs],
           "environmentNotes": ENV_NOTES}
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    with open(out, "w") as f:
        json.dump(doc, f, indent=2)
        f.write("\n")
    print(f"[certify] summary: verdict {doc['verdict']} {by} totals {totals} -> {os.path.relpath(out, ROOT)}")


def listening(port):
    return sh("lsof", "-ti", f"tcp:{port}", "-sTCP:LISTEN").split()


def center_stop():
    pids = {p for port in PORTS for p in listening(port)}
    for p in pids:
        try:
            os.kill(int(p), signal.SIGTERM)
        except OSError:
            pass
    end = time.time() + 30
    while time.time() < end and any(listening(p) for p in PORTS):
        time.sleep(0.5)
    for port in PORTS:
        for p in listening(port):
            try:
                os.kill(int(p), signal.SIGKILL)
            except OSError:
                pass
    if pids:
        print(f"[certify] stopped listeners on {','.join(PORTS)}: {sorted(pids)}")


def with_center(logfile, cmd):
    center_stop()
    center_start(logfile)
    try:
        rc = subprocess.call(cmd, cwd=ROOT)
    finally:
        center_stop()
    sys.exit(rc)


def chaos_center():
    sys.path.insert(0, os.path.join(ROOT, "scripts", "chaos"))
    os.chdir(ROOT)
    import _lib  # noqa: E402 - lab-only chaos helpers (snapshot Center)
    _lib.ensure_center()
    print("[certify] chaos Center up")


def center_start(logfile):
    env = dict(os.environ, API_HOST="0.0.0.0", PPANEL_PUBLIC_GATEWAY_URL="https://host.docker.internal:4443",
               PPANEL_PUBLIC_API_URL="http://host.docker.internal:4000", PPANEL_PUBLIC_WEB_URL="http://localhost:3100")
    os.makedirs(os.path.dirname(os.path.abspath(logfile)), exist_ok=True)
    log = open(logfile, "a")
    p = subprocess.Popen(["node", "--enable-source-maps", "apps/api/dist/main.js"], cwd=ROOT, env=env, stdout=log,
                         stderr=subprocess.STDOUT, start_new_session=True)
    end = time.time() + 90
    while time.time() < end:
        try:
            with urllib.request.urlopen("http://localhost:4000/api/v1/setup/status", timeout=3) as r:
                if r.status == 200 and listening("4443"):
                    print(f"[certify] Center started (pid {p.pid})")
                    return
        except Exception:  # noqa: BLE001 - not up yet
            pass
        if p.poll() is not None:
            break
        time.sleep(1)
    print("[certify] ERROR: Center did not start", file=sys.stderr)
    sys.exit(1)


def disk():
    out = sh("docker", "run", "--rm", "--network", "none", "alpine:3.20", "df", "-P", "/")
    m = re.search(r"(\d+)%", out.splitlines()[-1] if out else "")
    print(m.group(1) if m else "0")


if __name__ == "__main__":
    a = sys.argv[1:]
    if not a:
        sys.exit(__doc__)
    cmd = a[0]
    if cmd == "record":
        record(*a[1:])
    elif cmd == "summary":
        summary(a[1], a[2], a[3], a[5] if len(a) > 5 and a[4] == "--with-journeys" else "0")
    elif cmd == "center-start":
        center_start(a[1])
    elif cmd == "center-stop":
        center_stop()
    elif cmd == "with-center":
        with_center(a[1], a[a.index("--") + 1:])
    elif cmd == "chaos-center":
        chaos_center()
    elif cmd == "chaos-run":  # ensure the chaos snapshot Center, then run the chaos scenario
        chaos_center()
        sys.exit(subprocess.call(a[a.index("--") + 1:], cwd=ROOT))
    elif cmd == "disk":
        disk()
    else:
        sys.exit(__doc__)
