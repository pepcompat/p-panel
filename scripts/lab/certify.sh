#!/usr/bin/env bash
# P14 certification run (docs/P14_CERTIFICATION_CONTRACT.md §2). LAB ONLY — never point it at a real host.
#
#   scripts/lab/certify.sh [--with-journeys] [--only s1,s2] [--skip s1,s2] [--skip-build] [--out <dir>]
#
# Runs every phase lab E2E, the chaos subset and the three P14 suites SEQUENTIALLY on the current commit, bringing
# each lab profile up and down as it goes (Docker VM disk kept under ~85 %: `docker builder prune` = build cache only,
# never volumes). It never stops early: every suite runs and reports. Output (default
# docs/evidence/<UTC date>/certification/):
#   <suite>.json (the suite's own evidence; chaos: chaos/p7-*.json), summary.json (suite, steps, pass/fail/blocked,
#   commit, duration, environment notes). Console logs go to .lab/certification/logs/ (not committed).
#
# Suites, in order (profiles between brackets):
#   p3 p4 p4b p6                       [base lab; p3/p4/p4b get a Center started here, p6 starts its own]
#   p5 chaos                           [+ observability]   chaos = setup_fleet, no_replay, nginx_failsafe,
#                                                          center_outage --variant api --minutes 2, disk_full
#   p14-fleet p9                       [+ p9]
#   p14-faults p10 p11                 [+ p10, p11, lab-node-d (p14)]; then observability + p9 down
#   p14-privileged p12 p13             [+ p12]; then p10, p11, p12 down
#   p8-install p8-upgrade              [ubuntu profile, managed by the p8 scripts (--down)]
#   journeys                           ONLY with --with-journeys (scripts/lab/journeys.sh --lab): the lead adds the
#                                      journeys at the end of the certification; without the flag they are recorded as
#                                      "not run" in summary.json.
# Known local-only issue recorded in summary.json: restic EIO on macOS /var/folders bind mounts (P6-T05
# center-recovery integration test); CI (Linux) is the evidence for that test.
#
# Ports used: 4000 (API), 4443/4444 (gateway listeners), 4200 (MCP). Never binds :3100 unless --with-journeys.
# shellcheck source=scripts/lab/_common.sh
source "$(dirname "${BASH_SOURCE[0]}")/_common.sh"

LAB_DIR="${REPO_ROOT}/scripts/lab"
DATE="$(date -u +%Y-%m-%d)"
OUT="${REPO_ROOT}/docs/evidence/${DATE}/certification"
WITH_JOURNEYS=0
BUILD=1
ONLY=""
SKIP=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --with-journeys) WITH_JOURNEYS=1 ;;
    --skip-build) BUILD=0 ;;
    --only) ONLY=",$2,"; shift ;;
    --skip) SKIP=",$2,"; shift ;;
    --out) OUT="$2"; shift ;;
    -h | --help) sed -n '2,30p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

LOGS="${REPO_ROOT}/.lab/certification/logs"
RUNS="${REPO_ROOT}/.lab/certification/runs-$(date -u +%Y%m%dT%H%M%SZ).jsonl"
HELPER=(python3 -I "${LAB_DIR}/_certify.py")
mkdir -p "${OUT}" "${OUT}/chaos" "${LOGS}"
T0="$(date +%s)"
export PPANEL_CERT_EVIDENCE_DIR="${OUT}"          # P14 suites
export PPANEL_CHAOS_EVIDENCE_DIR="${OUT}/chaos"   # scripts/chaos/_lib.py

want() { # suite selected by --only / --skip? (a group name also matches: chaos -> chaos-*, p14 -> p14-*, p8 -> p8-*)
  local s="$1" g="${1%%-*}"
  # a bare group name ("chaos") is wanted when any of its suites is selected (--only chaos-no-replay)
  if [[ -n "${ONLY}" && "${ONLY}" != *",${s},"* && "${ONLY}" != *",${g},"* && "${ONLY}" != *",${s}-"* ]]; then
    return 1
  fi
  if [[ -n "${SKIP}" && ( "${SKIP}" == *",${s},"* || "${SKIP}" == *",${g},"* ) ]]; then return 1; fi
  return 0
}

disk_guard() { # keep the Docker VM disk under ~85 %: prune the BUILD CACHE only (never volumes / images in use)
  local pct
  pct="$("${HELPER[@]}" disk 2>/dev/null || echo 0)"
  if (( pct >= 80 )); then
    log "VM disk ${pct}% -> docker builder prune (build cache only)"
    docker builder prune -f >/dev/null 2>&1 || true
    pct="$("${HELPER[@]}" disk 2>/dev/null || echo 0)"
  fi
  log "VM disk ${pct}%"
  if (( pct >= 88 )); then log "WARNING: VM disk ${pct}% >= 88 % after pruning the build cache"; fi
}

hygiene() { # nothing of ours may be left listening between suites; agents of earlier suites stopped
  "${HELPER[@]}" center-stop || true
  for c in ppanel-lab-node-a ppanel-lab-node-b ppanel-lab-gateway ppanel-lab-node-s ppanel-lab-node-f1 ppanel-lab-node-f2; do
    docker exec "${c}" sh -c "pkill -f '[p]panel-agent-linux-arm64 run' || true" >/dev/null 2>&1 || true
  done
  # P5/P6 start the Center with `pnpm --filter @ppanel/api dev`: kill only the tsup watchers started since the suite began
  local p
  for p in $(pgrep -f 'tsup.*--watch' 2>/dev/null || true); do
    if [[ " ${TSUP_BEFORE:-} " != *" ${p} "* ]]; then kill "${p}" 2>/dev/null || true; fi
  done
}

# run_suite <suite> <kind> <timeoutSec> <evidence[,evidence…]|-> <note> -- cmd...
run_suite() {
  local suite="$1" kind="$2" tmo="$3" ev="$4" note="$5"
  shift 6
  want "${suite}" || { log "skip ${suite} (--only/--skip)"; return 0; }
  local logf="${LOGS}/${suite}.log" t0 t1 rc
  log "=== ${suite}: $*"
  TSUP_BEFORE="$(pgrep -f 'tsup.*--watch' 2>/dev/null | tr '\n' ' ' || true)"
  (( KEEP_FLEET )) || hygiene
  disk_guard
  t0="$(date +%s)"
  set +e
  ( cd "${REPO_ROOT}" && perl -e 'alarm shift; exec @ARGV or die "exec: $!"' "${tmo}" "$@" ) >"${logf}" 2>&1
  rc=$?
  set -e
  t1="$(date +%s)"
  (( rc == 142 )) && note="${note:+${note}; }TIMEOUT after ${tmo}s"
  "${HELPER[@]}" record "${RUNS}" "${suite}" "${kind}" "${rc}" "${t0}" "${t1}" "${ev}" "${logf}" "${note}" || true
  (( KEEP_FLEET )) || hygiene
}
KEEP_FLEET=0  # chaos scenarios share the fleet (agents + snapshot Center) built by setup_fleet: no hygiene between them

profile() { # profile <up|down> <name>
  set +e
  case "$1:$2" in
    up:base)
      if ! docker inspect -f '{{.State.Running}}' ppanel-lab-node-a 2>/dev/null | grep -q true ||
         ! docker inspect -f '{{.State.Running}}' ppanel-lab-node-b 2>/dev/null | grep -q true; then
        "${LAB_DIR}/up.sh"
      fi
      [[ -s "${REPO_ROOT}/.lab/images.env" ]] || "${LAB_DIR}/images.sh"
      [[ -s "${REPO_ROOT}/.lab/git.env" ]] || "${LAB_DIR}/git-fixtures.sh"
      [[ -s "${REPO_ROOT}/.lab/backup.env" ]] || "${LAB_DIR}/backup-images.sh"
      for n in node-a node-b; do "${REPO_ROOT}/scripts/backup/maintenance.sh" --lab init "${n}" >/dev/null 2>&1; done
      ;;
    up:observability) "${REPO_ROOT}/scripts/observability/up.sh" ;;
    down:observability) "${REPO_ROOT}/scripts/observability/down.sh" ;;
    up:p9) "${LAB_DIR}/p9-net.sh" up ;;
    down:p9) "${LAB_DIR}/p9-net.sh" down ;;
    up:p10) "${LAB_DIR}/p10-ssh.sh" up ;;
    down:p10) "${LAB_DIR}/p10-ssh.sh" down ;;
    up:p11) "${LAB_DIR}/p11-fw.sh" up ;;
    down:p11) "${LAB_DIR}/p11-fw.sh" down ;;
    up:p12) "${LAB_DIR}/p12-plugins.sh" up ;;
    down:p12) "${LAB_DIR}/p12-plugins.sh" down ;;
    down:p14) lab_compose --profile p14 rm -sf lab-node-d ;;
    down:chaos) lab_compose --profile chaos rm -sf lab-node-c ;;
  esac >>"${LOGS}/profiles.log" 2>&1
  local rc=$?
  set -e
  log "profile $2 $1 (rc ${rc})"
  disk_guard
}

# ------------------------------------------------------------------------------------------------ preparation
log "certification run: commit $(git -C "${REPO_ROOT}" rev-parse --short HEAD), out ${OUT#"${REPO_ROOT}"/}"
if (( BUILD )); then
  log "building apps/api + apps/mcp, prisma migrate deploy (dev DB)"
  set +e
  (cd "${REPO_ROOT}" && pnpm --filter @ppanel/api build && pnpm --filter @ppanel/api exec prisma migrate deploy &&
    pnpm --filter @ppanel/mcp build) >"${LOGS}/build.log" 2>&1
  rc=$?
  set -e
  (( rc == 0 )) || log "WARNING: build/migrate failed (rc ${rc}); see ${LOGS#"${REPO_ROOT}"/}/build.log — suites run anyway"
fi
profile up base
PY=(python3 -I)

# ------------------------------------------------------------------------------------------------ base lab
run_suite p3 phase 1800 "${OUT}/p3-e2e.json" "" -- "${HELPER[@]}" with-center "${LOGS}/center-p3.log" -- "${PY[@]}" scripts/lab/e2e_p3.py --out "${OUT}/p3-e2e.json"
run_suite p4 phase 1800 "${OUT}/p4-e2e.json" "" -- "${HELPER[@]}" with-center "${LOGS}/center-p4.log" -- "${PY[@]}" scripts/lab/e2e_p4.py --out "${OUT}/p4-e2e.json"
run_suite p4b phase 2400 "${OUT}/p4b-e2e.json" "" -- "${HELPER[@]}" with-center "${LOGS}/center-p4b.log" -- "${PY[@]}" scripts/lab/e2e_p4b.py --out "${OUT}/p4b-e2e.json"
run_suite p6 phase 2400 "${OUT}/p6-e2e.json" "" -- "${PY[@]}" scripts/lab/e2e_p6.py --out "${OUT}/p6-e2e.json"

# ------------------------------------------------------------------------------------------------ + observability
profile up observability
run_suite p5 phase 1800 "${OUT}/p5-e2e.json" "" -- "${PY[@]}" scripts/lab/e2e_p5.py --out "${OUT}/p5-e2e.json"
if want chaos; then
  rm -rf "${REPO_ROOT}/.lab/chaos/api"  # the chaos Center is a snapshot of apps/api/dist: take a fresh one
  hygiene
  KEEP_FLEET=1  # from here on the chaos fleet (agents + snapshot Center started by setup_fleet) must stay up
  run_suite chaos-setup-fleet chaos 1200 "${OUT}/chaos/p7-setup-fleet.json" "" -- "${PY[@]}" scripts/chaos/setup_fleet.py
  run_suite chaos-no-replay chaos 1800 "${OUT}/chaos/p7-t02-no-replay.json" "" -- "${HELPER[@]}" chaos-run -- "${PY[@]}" scripts/chaos/no_replay.py
  run_suite chaos-nginx-failsafe chaos 1800 "${OUT}/chaos/p7-t04-nginx-failsafe.json" "" -- "${HELPER[@]}" chaos-run -- "${PY[@]}" scripts/chaos/nginx_failsafe.py
  run_suite chaos-center-outage chaos 1800 "${OUT}/chaos/p7-t01-outage-api.json" "2-minute outage (P7 ran 10 min)" -- "${HELPER[@]}" chaos-run -- "${PY[@]}" scripts/chaos/center_outage.py --variant api --minutes 2
  run_suite chaos-disk-full chaos 1800 "${OUT}/chaos/p7-disaster-disk-full.json" "" -- "${HELPER[@]}" chaos-run -- "${PY[@]}" scripts/chaos/disk_full.py
  KEEP_FLEET=0
  hygiene
  profile down chaos
fi

# ------------------------------------------------------------------------------------------------ + p9
profile up p9
run_suite p14-fleet p14 2400 "${OUT}/p14-fleet.json" "" -- "${PY[@]}" scripts/lab/e2e_p14_fleet.py --out "${OUT}/p14-fleet.json"
run_suite p9 phase 1800 "${OUT}/p9-e2e.json" "" -- "${PY[@]}" scripts/lab/e2e_p9.py --out "${OUT}/p9-e2e.json"

# ------------------------------------------------------------------------------------------------ + p10, p11
profile up p10
profile up p11
run_suite p14-faults p14 3600 "${OUT}/p14-faults.json" "" -- "${PY[@]}" scripts/lab/e2e_p14_faults.py --out "${OUT}/p14-faults.json"
profile down p14
profile down observability
profile down p9
run_suite p10 phase 1800 "${OUT}/p10-e2e.json" "" -- "${PY[@]}" scripts/lab/e2e_p10.py --out "${OUT}/p10-e2e.json"
run_suite p11 phase 2400 "${OUT}/p11-e2e.json" "" -- "${PY[@]}" scripts/lab/e2e_p11.py --out "${OUT}/p11-e2e.json"

# ------------------------------------------------------------------------------------------------ + p12
run_suite p14-privileged p14 3600 "${OUT}/p14-privileged.json" "" -- "${PY[@]}" scripts/lab/e2e_p14_privileged.py --out "${OUT}/p14-privileged.json"
profile down p10
profile down p11
profile down p9  # lab-do-fake (started again by p11-fw.sh up)
run_suite p12 phase 3600 "${OUT}/p12-e2e.json" "" -- "${PY[@]}" scripts/lab/e2e_p12.py --out "${OUT}/p12-e2e.json"
profile down p12
run_suite p13 phase 2400 "${OUT}/p13-e2e.json" "" -- "${PY[@]}" scripts/lab/e2e_p13.py --out "${OUT}/p13-e2e.json"

# ------------------------------------------------------------------------------------------------ P8 (ubuntu profile)
P8_WT="$(mktemp -d "${TMPDIR:-/tmp}/ppanel-p8-worktree.XXXXXX")"
run_suite p8-install phase 5400 "${OUT}/p8-t01-install.json" "" -- "${PY[@]}" scripts/lab/e2e_p8_install.py --out "${OUT}/p8-t01-install.json" --down
run_suite p8-upgrade phase 5400 "${OUT}/p8-t02-upgrade.json" "" -- "${PY[@]}" scripts/lab/e2e_p8_upgrade.py --worktree "${P8_WT}" --out "${OUT}/p8-t02-upgrade.json" --down
rm -rf "${P8_WT}"

# ------------------------------------------------------------------------------------------------ journeys (hook)
# The lead runs the journeys at the end of the certification: `scripts/lab/certify.sh --with-journeys --only journeys`
# (or the full run with --with-journeys). Binds :3100 — only with the flag.
if (( WITH_JOURNEYS )); then
  run_suite journeys journeys 3600 "${OUT}/p8-t03-journeys.json" "" -- scripts/lab/journeys.sh --lab --evidence "${OUT}"
fi

# ------------------------------------------------------------------------------------------------ summary
"${HELPER[@]}" summary "${RUNS}" "${OUT}/summary.json" "${T0}" --with-journeys "${WITH_JOURNEYS}"
log "done in $(( $(date +%s) - T0 )) s; summary: ${OUT#"${REPO_ROOT}"/}/summary.json"
