#!/usr/bin/env bash
# P11 lab firewall targets (docs/P11_FIREWALL_CONTRACT.md §8). LAB ONLY — never point this at a real host.
#
#   p11-fw.sh up              build + start lab-node-f1 / lab-node-f2 (profile `p11`) and lab-do-fake (profile `p9`),
#                             all with --no-deps (node-a / node-b / node-s are never recreated)
#   p11-fw.sh down [--volumes] stop + remove lab-node-f1/f2 (lab-do-fake is left to p9-net.sh); --volumes also
#                             removes their agent state volumes
#   p11-fw.sh cut <node>      `docker network disconnect` node-f1|node-f2 from labnet = simulated loss of
#                             connectivity to the Center (the node's own firewall state is untouched)
#   p11-fw.sh restore <node>  reconnect it to labnet
#   p11-fw.sh status          containers, labnet attachment + gateway IP, nftables tables, `inet ppanel`, UFW status,
#                             pending firewall watchdogs
#
# lab-node-f1: nftables backend. lab-node-f2: UFW active (operator rule `allow 22/tcp`, enabled by the entrypoint).
# sshd: 127.0.0.1:52231 (f1) / 127.0.0.1:52232 (f2). The pPanel agent binary is mounted at /opt/ppanel-agent
# like on the other nodes (not auto-started). Never touches other projects (amas-*, kat-*, ppanel-dev).
# shellcheck source=scripts/lab/_common.sh
source "$(dirname "${BASH_SOURCE[0]}")/_common.sh"

P11_SERVICES=(lab-node-f1 lab-node-f2)
LABNET=ppanel-lab-net

node_container() {
  case "$1" in
    node-f1 | f1 | ppanel-lab-node-f1) echo ppanel-lab-node-f1 ;;
    node-f2 | f2 | ppanel-lab-node-f2) echo ppanel-lab-node-f2 ;;
    *) log "ERROR: unknown node '$1' (node-f1|node-f2)"; exit 2 ;;
  esac
}

node_port() { case "$1" in ppanel-lab-node-f1) echo 52231 ;; *) echo 52232 ;; esac; }

attached() { # container network
  docker inspect -f "{{if index .NetworkSettings.Networks \"$2\"}}yes{{end}}" "$1" 2>/dev/null | grep -q yes
}

wait_sshd() { # port
  for _ in $(seq 1 40); do
    if python3 -I - "$1" <<'PY' 2>/dev/null; then return 0; fi
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=2)
s.settimeout(2)
sys.exit(0 if s.recv(64).startswith(b"SSH-2.0-") else 1)
PY
    sleep 0.5
  done
  return 1
}

labnet_gateway() {
  docker network inspect -f '{{range .IPAM.Config}}{{.Gateway}} {{end}}' "${LABNET}" 2>/dev/null | awk '{print $1}'
}

cmd="${1:-}"
case "${cmd}" in
  up)
    lab_compose config --quiet
    log "agent bin mount: ${PPANEL_AGENT_BIN_DIR} -> /opt/ppanel-agent (ro)"
    # lab-do-fake (fake DigitalOcean API incl. /v2/firewalls) — reused from profile p9, never rebuilt
    lab_compose --profile p9 up -d --no-deps --no-build --wait --wait-timeout 120 lab-do-fake
    lab_compose --profile p11 up -d --build --no-deps --wait --wait-timeout 240 "${P11_SERVICES[@]}"
    for c in ppanel-lab-node-f1 ppanel-lab-node-f2; do
      p="$(node_port "${c}")"
      if wait_sshd "${p}"; then log "${c}: sshd on 127.0.0.1:${p}"; else log "ERROR: ${c}: sshd not reachable on 127.0.0.1:${p}"; exit 1; fi
    done
    log "ufw on lab-node-f2: $(docker exec ppanel-lab-node-f2 ufw status | head -1)"
    log "p11 up. labnet gateway (PPANEL_CENTER_SOURCE_CIDRS): $(labnet_gateway)/32"
    ;;
  down)
    shift
    lab_compose --profile p11 rm -s -f "${P11_SERVICES[@]}" >/dev/null
    if [[ "${1:-}" == "--volumes" ]]; then
      for v in node-f1-agent-state node-f2-agent-state; do
        docker volume rm -f "${LAB_PROJECT}_${v}" >/dev/null && log "removed volume ${LAB_PROJECT}_${v}"
      done
    fi
    log "lab-node-f1 / lab-node-f2 removed (lab-do-fake left running: scripts/lab/p9-net.sh down removes it)"
    ;;
  cut)
    [[ -n "${2:-}" ]] || { log "usage: $0 cut <node-f1|node-f2>"; exit 2; }
    c="$(node_container "$2")"
    if attached "${c}" "${LABNET}"; then
      docker network disconnect "${LABNET}" "${c}"
      log "${c} disconnected from ${LABNET} (simulated connectivity loss)"
    else
      log "${c} not on ${LABNET}"
    fi
    ;;
  restore)
    [[ -n "${2:-}" ]] || { log "usage: $0 restore <node-f1|node-f2>"; exit 2; }
    c="$(node_container "$2")"
    if attached "${c}" "${LABNET}"; then
      log "${c} already on ${LABNET}"
    else
      docker network connect --alias "lab-${c#ppanel-lab-}" "${LABNET}" "${c}"
      log "${c} reconnected to ${LABNET}"
    fi
    ;;
  status)
    docker ps -a --filter "name=^ppanel-lab-node-f[12]$" --filter "name=^ppanel-lab-do-fake$" \
      --format '{{.Names}}\t{{.Status}}\t{{.Ports}}'
    echo "labnet gateway: $(labnet_gateway || echo '-')"
    for c in ppanel-lab-node-f1 ppanel-lab-node-f2; do
      docker inspect "${c}" >/dev/null 2>&1 || continue
      echo "== ${c}"
      if attached "${c}" "${LABNET}"; then
        echo "  labnet: attached ($(docker inspect -f "{{(index .NetworkSettings.Networks \"${LABNET}\").IPAddress}}" "${c}"))"
      else
        echo "  labnet: NOT attached (cut)"
      fi
      docker exec "${c}" sh -c 'nft --version; echo "tables:"; nft list tables | sed "s/^/  /"' 2>&1 | sed 's/^/  /'
      if docker exec "${c}" nft list table inet ppanel >/dev/null 2>&1; then
        echo "  table inet ppanel:"
        docker exec "${c}" nft list table inet ppanel | sed 's/^/    /'
      else
        echo "  table inet ppanel: absent"
      fi
      docker exec "${c}" sh -c 'ufw status verbose 2>&1 | sed "s/^/    /"' | sed '1s/^    /  ufw: /'
      docker exec "${c}" sh -c 'ls -1 /var/lib/ppanel-agent/firewall 2>/dev/null | sed "s/^/    apply /"; ps -eo pid,args | grep "[f]irewall-watchdog" | sed "s/^/    watchdog /"' || true
    done
    ;;
  *)
    echo "usage: $0 up|down [--volumes]|cut <node-f1|node-f2>|restore <node-f1|node-f2>|status" >&2
    exit 2
    ;;
esac
