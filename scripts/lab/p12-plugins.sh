#!/usr/bin/env bash
# P12 lab plugin targets (docs/P12_PLUGINS_CONTRACT.md §6). LAB ONLY — never point this at a real host.
#
#   p12-plugins.sh up                 build + start lab-node-p1 (Ubuntu 24.04, systemd) and lab-node-p2 (Debian 12)
#                                     with --no-deps (node-a/b/s/f1/f2 are never touched); installs the agent binary
#                                     and the hardened ppanel-agent.service (+ the P11 firewall drop-in) on p1, NOT
#                                     enrolled and not started
#   p12-plugins.sh enroll p1|p2 TOKEN [CENTER]
#                                     p1: enroll + `systemctl enable --now ppanel-agent` (the install-agent.sh way);
#                                     p2: enroll + start the agent directly (no systemd). CENTER defaults to
#                                     http://host.docker.internal:4000 (lab dev-insecure enrollment). Token via env.
#   p12-plugins.sh backup-up          T4 managed-DB backups on p1 (needs Docker Engine on p1, installed through the
#                                     docker-engine plugin flow first): generates .lab/backup-p12/node-p1.env +
#                                     htpasswd (gitignored, never committed), starts lab-backup-p12 + lab-registry
#                                     (--no-deps), builds/pushes the P6 helper image, copies its restic into p1,
#                                     lets p1's dockerd pull from lab-registry:5000 (insecure, LAB ONLY), enables
#                                     backup.* in p1's agent config (helperImage by digest), restic-inits the repo and
#                                     restarts ppanel-agent
#   p12-plugins.sh stop-agents        stop the agent on p1 (systemctl) and p2 (pkill)
#   p12-plugins.sh down [--volumes]   stop + remove both containers (--volumes: also their volumes)
#   p12-plugins.sh reset              down --volumes + up: fresh hosts (pristine dpkg state, no agent identity)
#   p12-plugins.sh status             containers, systemd state, agent unit, installed adapter packages, listeners
#
# The agent binary comes from PPANEL_AGENT_BIN_DIR (default .lab/agent-bin or apps/agent/bin; mounted read-only at
# /opt/ppanel-agent). Never touches other projects (amas-*, kat-*, ppanel-dev).
# shellcheck source=scripts/lab/_common.sh
source "$(dirname "${BASH_SOURCE[0]}")/_common.sh"

P12_SERVICES=(lab-node-p1 lab-node-p2)
P1=ppanel-lab-node-p1
P2=ppanel-lab-node-p2
AGENT_CFG=/etc/ppanel-agent/config.yaml
P12_BK="${PPANEL_LAB_P12_BACKUP_DIR:-${REPO_ROOT}/.lab/backup-p12}"
REST_SERVER_IMAGE="restic/rest-server:0.14.0@sha256:d2aff06f47eb38637dff580c3e6bce4af98f386c396a25d32eb6727ec96214a5"
PUSH_REG="127.0.0.1:55000"
PULL_REG="lab-registry:5000"
P2_PID=/tmp/ppanel-agent.pid # debian:12-slim has no procps (pgrep/pkill)

stop_p2() {
  docker exec "${P2}" sh -c "[ -f ${P2_PID} ] && kill \$(cat ${P2_PID}) 2>/dev/null; rm -f ${P2_PID}" 2>/dev/null || true
}

wait_systemd() {
  local s=""
  for _ in $(seq 1 60); do
    s="$(docker exec "${P1}" systemctl is-system-running 2>/dev/null || true)"
    case "${s}" in running | degraded) echo "${s}"; return 0 ;; esac
    sleep 1
  done
  echo "${s:-unknown}"
  return 1
}

node_arch() { # container -> amd64|arm64 (a function: bash 3.2 cannot parse `case` inside $(...))
  case "$(docker exec "$1" uname -m)" in
    aarch64 | arm64) echo arm64 ;;
    *) echo amd64 ;;
  esac
}

p1_arch() { node_arch "${P1}"; }

# Installs /usr/local/bin/ppanel-agent (checksum-verified like install-agent.sh), /etc/ppanel-agent/config.yaml,
# the EXACT unit embedded in infra/release/install-agent.sh (--print-unit) and the P11 firewall drop-in.
install_agent_p1() {
  local arch name
  arch="$(p1_arch)"
  name="ppanel-agent-linux-${arch}"
  docker exec "${P1}" test -f "/opt/ppanel-agent/${name}" || {
    log "ERROR: ${PPANEL_AGENT_BIN_DIR}/${name} missing (make -C apps/agent build; copy bin/* to .lab/agent-bin)"
    exit 1
  }
  if docker exec "${P1}" test -f /opt/ppanel-agent/SHA256SUMS; then
    docker exec -w /opt/ppanel-agent "${P1}" sh -c "grep ' ${name}\$' SHA256SUMS | sha256sum -c --quiet -" ||
      { log "ERROR: checksum mismatch for ${name}"; exit 1; }
  fi
  docker exec "${P1}" sh -c "
    set -e
    install -m 0755 /opt/ppanel-agent/${name} /usr/local/bin/ppanel-agent.new
    mv -f /usr/local/bin/ppanel-agent.new /usr/local/bin/ppanel-agent
    install -d -m 0700 /var/lib/ppanel-agent
    install -d -m 0750 /etc/ppanel-agent
    install -m 0640 /opt/ppanel-lab/config.yaml ${AGENT_CFG}
    bash /opt/ppanel-release/install-agent.sh --print-unit > /etc/systemd/system/ppanel-agent.service
    chmod 0644 /etc/systemd/system/ppanel-agent.service
    install -D -m 0644 /opt/ppanel-packaging/ppanel-agent-firewall.conf.example \
      /etc/systemd/system/ppanel-agent.service.d/firewall.conf
    systemctl daemon-reload
  "
  log "p1: $(docker exec "${P1}" /usr/local/bin/ppanel-agent version) installed; unit + firewall drop-in in place"
}

cmd="${1:-}"
case "${cmd}" in
  up)
    lab_compose config --quiet
    log "agent bin mount: ${PPANEL_AGENT_BIN_DIR} -> /opt/ppanel-agent (ro)"
    lab_compose --profile p12 up -d --build --no-deps "${P12_SERVICES[@]}"
    state="$(wait_systemd)" || { log "ERROR: systemd on ${P1} not up (${state})"; exit 1; }
    log "${P1}: systemd ${state}; $(docker exec "${P1}" sh -c '. /etc/os-release; echo "$PRETTY_NAME $(uname -m)"')"
    log "${P2}: $(docker exec "${P2}" sh -c '. /etc/os-release; echo "$PRETTY_NAME $(uname -m)"')"
    install_agent_p1
    log "p12 up (agents not enrolled: p12-plugins.sh enroll p1|p2 TOKEN)"
    ;;
  enroll)
    node="${2:-}"
    token="${3:-${PPANEL_ENROLL_TOKEN:-}}"
    center="${4:-http://host.docker.internal:4000}"
    [[ -n "${node}" && -n "${token}" ]] || { log "usage: $0 enroll p1|p2 TOKEN [CENTER]"; exit 2; }
    case "${node}" in
      p1)
        docker exec "${P1}" test -x /usr/local/bin/ppanel-agent || install_agent_p1
        docker exec "${P1}" sh -c 'systemctl stop ppanel-agent.service 2>/dev/null; find /var/lib/ppanel-agent -mindepth 1 -delete'
        # token via environment, never argv (like install-agent.sh)
        docker exec -e PPANEL_ENROLL_TOKEN="${token}" -e PPANEL_DEV_INSECURE_ENROLL=1 "${P1}" \
          /usr/local/bin/ppanel-agent enroll --config "${AGENT_CFG}" --state-dir /var/lib/ppanel-agent --center "${center}"
        docker exec "${P1}" sh -c 'systemctl enable ppanel-agent.service >/dev/null 2>&1; systemctl restart ppanel-agent.service'
        for _ in $(seq 1 20); do
          docker exec "${P1}" systemctl is-active --quiet ppanel-agent.service && break
          sleep 1
        done
        docker exec "${P1}" systemctl is-active --quiet ppanel-agent.service ||
          { docker exec "${P1}" journalctl -u ppanel-agent -n 40 --no-pager >&2; log "ERROR: ppanel-agent.service not active"; exit 1; }
        log "p1: ppanel-agent.service active"
        ;;
      p2)
        bin="/opt/ppanel-agent/ppanel-agent-linux-$(node_arch "${P2}")"
        stop_p2
        docker exec "${P2}" find /var/lib/ppanel-agent -mindepth 1 -delete
        docker exec -e PPANEL_ENROLL_TOKEN="${token}" -e PPANEL_DEV_INSECURE_ENROLL=1 "${P2}" \
          "${bin}" enroll --config "${AGENT_CFG}" --center "${center}"
        docker exec -d "${P2}" sh -c "echo \$\$ > ${P2_PID}; exec ${bin} run --config ${AGENT_CFG} >> /var/log/ppanel-agent.log 2>&1"
        sleep 1
        docker exec "${P2}" sh -c "kill -0 \$(cat ${P2_PID})" ||
          { docker exec "${P2}" tail -n 30 /var/log/ppanel-agent.log >&2; log "ERROR: agent on p2 not running"; exit 1; }
        log "p2: agent running directly (no systemd)"
        ;;
      *) log "unknown node ${node} (p1|p2)"; exit 2 ;;
    esac
    ;;
  backup-up)
    docker exec "${P1}" systemctl is-active --quiet docker.service ||
      { log "ERROR: Docker Engine is not active on ${P1}: install the docker-engine plugin first (plugin flow)"; exit 1; }
    umask 077
    mkdir -p "${P12_BK}"
    chmod 0700 "${P12_BK}"
    if [[ ! -s "${P12_BK}/node-p1.env" ]]; then
      printf 'PPANEL_LAB_P12_BK_USER=node-p1\nPPANEL_LAB_P12_BK_REST_PASSWORD=%s\nPPANEL_LAB_P12_BK_REPO_PASSWORD=%s\n' \
        "$(openssl rand -hex 24)" "$(openssl rand -hex 24)" >"${P12_BK}/node-p1.env"
      log "generated ${P12_BK}/node-p1.env"
    fi
    # shellcheck disable=SC1091
    source "${P12_BK}/node-p1.env"
    if [[ ! -s "${P12_BK}/htpasswd" || "${P12_BK}/node-p1.env" -nt "${P12_BK}/htpasswd" ]]; then
      # bcrypt line; the password goes in on stdin, never argv
      printf '%s' "${PPANEL_LAB_P12_BK_REST_PASSWORD}" |
        docker run --rm -i --network none --entrypoint htpasswd "${REST_SERVER_IMAGE}" -niB node-p1 | tr -d '\r' | head -1 \
        >"${P12_BK}/htpasswd.tmp"
      chmod 0644 "${P12_BK}/htpasswd.tmp" # bcrypt hash only; rest-server (no DAC caps) must read the bind mount
      mv -f "${P12_BK}/htpasswd.tmp" "${P12_BK}/htpasswd"
    fi
    umask 022
    lab_compose up -d --no-deps --wait --wait-timeout 120 lab-registry
    lab_compose --profile p12 up -d --no-deps --force-recreate --wait --wait-timeout 120 lab-backup-p12
    log "building + pushing the P6 helper image (infra/backup/helper)"
    docker build --quiet --platform linux/arm64 --provenance=false --sbom=false \
      -t "${PUSH_REG}/ppanel-backup/helper:lab" "${REPO_ROOT}/infra/backup/helper" >/dev/null
    docker push --quiet "${PUSH_REG}/ppanel-backup/helper:lab" >/dev/null
    hd="$(curl -fsSI -H 'Accept: application/vnd.oci.image.manifest.v1+json,application/vnd.docker.distribution.manifest.v2+json,application/vnd.oci.image.index.v1+json' \
      "http://${PUSH_REG}/v2/ppanel-backup/helper/manifests/lab" | tr -d '\r' | awk -F': ' 'tolower($1)=="docker-content-digest"{print $2}')"
    [[ "${hd}" =~ ^sha256:[a-f0-9]{64}$ ]] || { log "ERROR: no helper digest"; exit 1; }
    helper="${PULL_REG}/ppanel-backup/helper@${hd}"
    # host restic for p1 = the sha256-verified binary inside the helper image (same version as the helper)
    cid="$(docker create "${PUSH_REG}/ppanel-backup/helper:lab")"
    tmpd="$(mktemp -d)"
    docker cp "${cid}:/usr/local/bin/restic" "${tmpd}/restic" >/dev/null
    docker rm "${cid}" >/dev/null
    docker cp "${tmpd}/restic" "${P1}:/usr/local/bin/restic"
    rm -rf "${tmpd}"
    docker exec "${P1}" sh -c 'chown root:root /usr/local/bin/restic && chmod 0755 /usr/local/bin/restic'
    # LAB ONLY: p1's dockerd pulls the helper from the lab registry over plain http
    docker exec "${P1}" sh -c '
      if ! grep -q lab-registry:5000 /etc/docker/daemon.json 2>/dev/null; then
        printf "{\"insecure-registries\": [\"lab-registry:5000\"]}\n" > /etc/docker/daemon.json
        systemctl restart docker.service
      fi'
    docker exec "${P1}" docker pull --quiet "${helper}" >/dev/null
    # agent config = the mounted base config + the backup section (re-rendered, so repeated runs stay clean)
    docker exec "${P1}" sh -c "
      set -e
      { cat /opt/ppanel-lab/config.yaml
        printf '# added by p12-plugins.sh backup-up (P12-T4, LAB ONLY)\nbackup:\n  enabled: true\n  resticPath: /usr/local/bin/restic\n  helperImage: \"%s\"\n' '${helper}'
      } > ${AGENT_CFG}.new
      chmod 0640 ${AGENT_CFG}.new
      mv -f ${AGENT_CFG}.new ${AGENT_CFG}
      /usr/local/bin/ppanel-agent check-config --config ${AGENT_CFG} >/dev/null"
    # initialise the node's private repo with its own (append-only) identity; secrets via env, never argv
    export RESTIC_REPOSITORY="rest:http://lab-backup-p12:8000/node-p1/"
    export RESTIC_PASSWORD="${PPANEL_LAB_P12_BK_REPO_PASSWORD}"
    export RESTIC_REST_USERNAME="node-p1"
    export RESTIC_REST_PASSWORD="${PPANEL_LAB_P12_BK_REST_PASSWORD}"
    if docker exec -e RESTIC_REPOSITORY -e RESTIC_PASSWORD -e RESTIC_REST_USERNAME -e RESTIC_REST_PASSWORD "${P1}" \
      /usr/local/bin/restic --no-cache cat config >/dev/null 2>&1; then
      log "repo node-p1 already initialised"
    else
      docker exec -e RESTIC_REPOSITORY -e RESTIC_PASSWORD -e RESTIC_REST_USERNAME -e RESTIC_REST_PASSWORD "${P1}" \
        /usr/local/bin/restic --no-cache init >/dev/null
      log "repo node-p1 initialised"
    fi
    unset RESTIC_PASSWORD RESTIC_REST_PASSWORD
    if docker exec "${P1}" test -f /var/lib/ppanel-agent/identity.json; then
      docker exec "${P1}" systemctl restart ppanel-agent.service
    fi
    log "backup-up done: helper ${helper}; restic $(docker exec "${P1}" /usr/local/bin/restic version | cut -d' ' -f2); creds ${P12_BK}/node-p1.env"
    ;;
  stop-agents)
    docker exec "${P1}" systemctl stop ppanel-agent.service 2>/dev/null || true
    stop_p2
    log "agents stopped"
    ;;
  down)
    shift
    lab_compose --profile p12 rm -s -f "${P12_SERVICES[@]}" >/dev/null
    if [[ "${1:-}" == "--volumes" ]]; then
      lab_compose --profile p12 rm -s -f lab-backup-p12 >/dev/null
      for v in node-p1-docker node-p1-containerd node-p2-agent-state backup-p12-data; do
        docker volume rm -f "${LAB_PROJECT}_${v}" >/dev/null && log "removed volume ${LAB_PROJECT}_${v}"
      done
    fi
    log "lab-node-p1 / lab-node-p2 removed"
    ;;
  reset)
    "$0" down --volumes
    "$0" up
    ;;
  status)
    docker ps -a --filter "name=^${P1}$" --filter "name=^${P2}$" --format '{{.Names}}\t{{.Status}}\t{{.Image}}'
    if docker inspect "${P1}" >/dev/null 2>&1; then
      echo "== ${P1}"
      docker exec "${P1}" sh -c '
        echo "  systemd: $(systemctl is-system-running 2>/dev/null)"
        echo "  ppanel-agent.service: $(systemctl is-active ppanel-agent.service 2>/dev/null) ($(/usr/local/bin/ppanel-agent version 2>/dev/null | cut -c1-60))"
        echo "  adapter packages:"
        dpkg-query -W -f="\${Package} \${Version} \${db:Status-Abbrev}\n" fail2ban docker.io docker-compose-v2 nodejs php8.3-fpm postgresql-16 2>/dev/null | sed "s/^/    /"
        echo "  app runtimes: $(ls /opt/ppanel/runtimes/node 2>/dev/null | tr "\n" " ")"
        echo "  listeners:"; ss -Htlnp | sed "s/^/    /"
        echo "  transient plugin units:"; systemctl list-units --all --no-legend "ppanel-plugin-*" "ppanel-db-*" 2>/dev/null | sed "s/^/    /"
      '
    fi
    if docker inspect "${P2}" >/dev/null 2>&1; then
      echo "== ${P2}"
      docker exec "${P2}" sh -c ". /etc/os-release; echo \"  \$PRETTY_NAME\"; if [ -f ${P2_PID} ] && kill -0 \$(cat ${P2_PID}) 2>/dev/null; then echo \"  agent: running (pid \$(cat ${P2_PID}))\"; else echo '  agent: not running'; fi"
    fi
    ;;
  *)
    echo "usage: $0 up|enroll p1|p2 TOKEN [CENTER]|backup-up|stop-agents|down [--volumes]|reset|status" >&2
    exit 2
    ;;
esac
