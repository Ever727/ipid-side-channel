#!/usr/bin/env bash
# Run only INSIDE the disposable Linux VM. Creates an isolated bridge with no uplink.
set -euo pipefail
if [[ "${EUID}" -ne 0 ]]; then
  echo 'Run with sudo inside the Linux VM.' >&2
  exit 1
fi
case "${1:-}" in
  up)
    if ip link show ipc-br >/dev/null 2>&1; then
      echo 'ipc-br already exists; inspect it before changing anything.' >&2
      exit 1
    fi
    for role in s c m; do
      if ip netns list | awk -v ns="ipc-${role}" '$1 == ns { found=1 } END { exit !found }'; then
        echo "ipc-${role} already exists; refusing to replace it." >&2
        exit 1
      fi
    done
    ip link add ipc-br type bridge
    ip link set ipc-br up
    counter=1
    for role in s c m; do
      ip netns add "ipc-${role}"
      ip link add "ipc-${role}-v" type veth peer name "ipc-${role}-n"
      ip link set "ipc-${role}-v" master ipc-br
      ip link set "ipc-${role}-v" up
      ip link set "ipc-${role}-n" netns "ipc-${role}"
      ip -n "ipc-${role}" link set "ipc-${role}-n" name eth0
      ip -n "ipc-${role}" link set lo up
      ip -n "ipc-${role}" link set eth0 up
      ip -n "ipc-${role}" addr add "10.77.0.${counter}/16" dev eth0
      counter=$((counter + 1))
    done
    echo 'S=10.77.0.1 C=10.77.0.2 M=10.77.0.3; no default route or uplink.'
    ;;
  down)
    for role in s c m; do
      if ip netns pids "ipc-${role}" 2>/dev/null | read -r pid; then
        echo "Processes remain in ipc-${role}; stop the lab programs first." >&2
        exit 1
      fi
    done
    for role in s c m; do
      ip netns del "ipc-${role}" 2>/dev/null || true
      ip link del "ipc-${role}-v" 2>/dev/null || true
    done
    ip link del ipc-br 2>/dev/null || true
    ;;
  *) echo 'Usage: sudo bash scripts/lab_topology.sh up|down' >&2; exit 2 ;;
esac
