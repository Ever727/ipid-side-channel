#!/usr/bin/env bash
# One-command driver for the isolated connection-existence lab.
#
#   sudo bash run_lab.sh                      # 40 trials, q=4
#   TRIALS=60 Q=4 sudo -E bash run_lab.sh     # custom size
#   PCAP=/tmp/run.pcap sudo -E bash run_lab.sh
#
# Everything stays inside the netns topology created by lab_topology.sh.
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$SCRIPT_DIR/../../.." && pwd)
HANDOFF="$ROOT/outputs/IPID_C工作包/handoff"

TRIALS=${TRIALS:-40}
Q=${Q:-4}
LIMIT=${LIMIT:-8192}
COND=${COND:-quiet}
RUN_ID=${RUN_ID:-"linux-$(uname -r)-$(date +%Y%m%d-%H%M)"}
OUT=${OUT:-"$HANDOFF/trials_linux.csv"}
CAL=${CAL:-/tmp/ipid_calibration_${RUN_ID}.json}
PCAP=${PCAP:-"$HANDOFF/pcap/${RUN_ID}.pcap"}

SERVER_ADDR=10.77.0.1
CLIENT_ADDR=10.77.0.2
SERVER_PORT=41000
CLIENT_PORT=41001

SERVER_PID=""
CLIENT_PID=""
CAP_PID=""

log() { printf '[run_lab] %s\n' "$*" >&2; }

cleanup() {
  local code=$? attempt
  if [[ -n "$CLIENT_PID" ]]; then
    kill -TERM "$CLIENT_PID" 2>/dev/null || true
  fi
  if [[ -n "$SERVER_PID" ]]; then
    kill -TERM "$SERVER_PID" 2>/dev/null || true
    # the server blocks in select() for up to 0.5s; wait it out before removing the netns
    for attempt in 1 2 3 4 5 6 7 8 9 10 11 12; do
      kill -0 "$SERVER_PID" 2>/dev/null || break
      sleep 0.1
    done
    kill -KILL "$SERVER_PID" 2>/dev/null || true
  fi
  if [[ -n "$CAP_PID" ]]; then
    kill -INT "$CAP_PID" 2>/dev/null || true
    sleep 0.3
    pkill -INT -x tcpdump 2>/dev/null || true
    sleep 0.3
    pkill -TERM -x tcpdump 2>/dev/null || true
  fi
  sleep 0.3
  bash "$SCRIPT_DIR/lab_topology.sh" down >/dev/null 2>&1 || log 'topology left in place; run lab_topology.sh down manually'
  log "cleanup done (exit $code)"
  exit "$code"
}
trap cleanup EXIT

if [[ ${EUID} -ne 0 ]]; then
  echo 'Run with sudo: the lab needs netns, a bridge and raw sockets.' >&2
  exit 1
fi
for required in lab_topology.sh fast_calibrate.py connection_probe.py lab_tcp_peer.py analyze.py; do
  [[ -f "$SCRIPT_DIR/$required" ]] || { echo "missing $SCRIPT_DIR/$required" >&2; exit 1; }
done

# --- 1. topology -------------------------------------------------------------
if ip link show ipc-br >/dev/null 2>&1; then
  log 'ipc-br already exists; reusing it (run lab_topology.sh down first to rebuild)'
else
  log 'creating isolated topology'
  bash "$SCRIPT_DIR/lab_topology.sh" up
fi

# --- 2. silent server --------------------------------------------------------
log 'starting silent TCP server in ipc-s'
ip netns exec ipc-s python3 "$SCRIPT_DIR/lab_tcp_peer.py" server \
  --bind "$SERVER_ADDR" --port "$SERVER_PORT" --hold $(( TRIALS * 20 + 3600 )) &
SERVER_PID=$!
sleep 0.8
if ! kill -0 "$SERVER_PID" 2>/dev/null; then
  echo 'server failed to start; check port 41000 and the ipc-s namespace' >&2
  exit 1
fi

# --- 3. optional capture -----------------------------------------------------
if [[ -n "$PCAP" ]]; then
  mkdir -p "$(dirname "$PCAP")"
  TCPDUMP_BIN=$(command -v tcpdump || true)
  if [[ -n "$TCPDUMP_BIN" ]]; then
    "$TCPDUMP_BIN" -i ipc-br -n -w "$PCAP" 'net 10.77.0.0/16' >/dev/null 2>&1 &
    CAP_PID=$!
    sleep 0.5
    if kill -0 "$CAP_PID" 2>/dev/null; then
      log "capturing on ipc-br -> $PCAP"
    else
      log 'capture did not start; continuing without pcap'
      CAP_PID=""
    fi
  else
    log 'tcpdump not found; continuing without pcap'
  fi
fi

# --- 4. calibration ----------------------------------------------------------
log "calibrating (observer candidates: $LIMIT); this is the slow part"
if ! ( cd "$SCRIPT_DIR" && ip netns exec ipc-m python3 fast_calibrate.py --limit "$LIMIT" --q "$Q" --out "$CAL" ); then
  echo 'Calibration failed. This is NOT evidence that a connection is absent.' >&2
  echo 'Check the kernel range in check_lab_env.sh, RST IPID values, and background noise.' >&2
  exit 1
fi
OBSERVER=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["config"]["observer"])' "$CAL")
log "calibrated observer address: $OBSERVER"

python3 "$SCRIPT_DIR/record_environment.py" \
  --run-id "$RUN_ID" --server "$SERVER_ADDR" --client "$CLIENT_ADDR" \
  --observer "$OBSERVER" --pcap-file "$PCAP" \
  --notes "TRIALS=$TRIALS Q=$Q calibration=$CAL" || log 'environment row not recorded (non-fatal)'

# --- 5. trials ---------------------------------------------------------------
make_truths() {
  local n=$1
  local half=$(( n / 2 ))
  local k
  { for (( k = 0; k < half; k++ )); do echo present; done
    for (( k = half; k < n; k++ )); do echo absent; done; } |
  if command -v shuf >/dev/null 2>&1; then shuf; else sort -R; fi
}
mapfile -t TRUTHS < <(make_truths "$TRIALS")
mkdir -p "$(dirname "$OUT")"
failed=0
index=0
for truth in "${TRUTHS[@]}"; do
  index=$(( index + 1 ))
  if [[ "$truth" == present ]]; then
    ip netns exec ipc-c python3 "$SCRIPT_DIR/lab_tcp_peer.py" client \
      --bind "$CLIENT_ADDR" --port "$CLIENT_PORT" \
      --peer "$SERVER_ADDR" --peer-port "$SERVER_PORT" --hold 8 >/dev/null &
    CLIENT_PID=$!
    sleep 0.4
  fi
  if ip netns exec ipc-m python3 "$SCRIPT_DIR/connection_probe.py" trial \
      --iface eth0 --lab-cidr 10.77.0.0/16 \
      --server "$SERVER_ADDR" --client "$CLIENT_ADDR" --observer "$OBSERVER" \
      --q "$Q" --calibration "$CAL" --truth "$truth" --condition "$COND" \
      --run-id "$RUN_ID" --out "$OUT" >/dev/null; then
    log "trial $index/$TRIALS ($truth) ok"
  else
    failed=$(( failed + 1 ))
    log "trial $index/$TRIALS ($truth) FAILED"
  fi
  if [[ -n "$CLIENT_PID" ]]; then
    kill -TERM "$CLIENT_PID" 2>/dev/null || true
    wait "$CLIENT_PID" 2>/dev/null || true
    CLIENT_PID=""
  fi
  sleep 0.3
done

# --- 6. summary --------------------------------------------------------------
if [[ -s "$OUT" ]]; then
  python3 "$SCRIPT_DIR/analyze.py" trials "$OUT" --out "${OUT%.csv}_summary.json"
  log "trials: $OUT"
  log "summary: ${OUT%.csv}_summary.json"
else
  log 'no trial rows were written'
fi
log "failures: $failed/$TRIALS"
