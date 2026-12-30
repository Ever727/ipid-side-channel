#!/bin/bash
set -euo pipefail
ROOT=/home/lab/ipid_handoff_20261208
SCRIPTS="$ROOT/outputs/IPID_C工作包/scripts"
IDLE=/home/lab/idle_scan
TRIALS=${TRIALS:-4}
WAIT=${WAIT:-0.25}
RUN_ID=${RUN_ID:-idle-scan-4.15.0-20-smoke}
OUT=${OUT:-/tmp/idle_scan_trials.csv}
PCAP=${PCAP:-}
ZOMBIE_MAC=$(sudo ip netns exec ipc-c cat /sys/class/net/eth0/address | tr -d '\r\n')
TARGET_MAC=$(sudo ip netns exec ipc-s cat /sys/class/net/eth0/address | tr -d '\r\n')
ATTACKER_MAC=$(sudo ip netns exec ipc-m cat /sys/class/net/eth0/address | tr -d '\r\n')
echo "zombie=$ZOMBIE_MAC target=$TARGET_MAC attacker=$ATTACKER_MAC"

if ! ip link show ipc-br >/dev/null 2>&1; then
  sudo bash "$SCRIPTS/lab_topology.sh" up
fi

sudo ip netns exec ipc-s ip neigh replace 10.77.0.2 lladdr "$ZOMBIE_MAC" dev eth0 nud permanent
sudo ip netns exec ipc-m ip neigh replace 10.77.0.2 lladdr "$ZOMBIE_MAC" dev eth0 nud permanent
sudo ip netns exec ipc-m ip neigh replace 10.77.0.1 lladdr "$TARGET_MAC" dev eth0 nud permanent
sudo ip netns exec ipc-c ip neigh replace 10.77.0.1 lladdr "$TARGET_MAC" dev eth0 nud permanent
sudo ip netns exec ipc-c ip neigh replace 10.77.0.3 lladdr "$ATTACKER_MAC" dev eth0 nud permanent

sudo ip netns exec ipc-c iptables -C OUTPUT -p tcp --tcp-flags RST RST -j DROP 2>/dev/null || \
  sudo ip netns exec ipc-c iptables -A OUTPUT -p tcp --tcp-flags RST RST -j DROP
echo "=== iptables ==="
sudo ip netns exec ipc-c iptables -L OUTPUT -n -v

sudo pkill -f '^python3 .*lab_tcp_peer.py server' 2>/dev/null || true
sudo pkill -f '^python3 .*idle_zombie.py' 2>/dev/null || true
sudo pkill -f '^python3 .*idle_scan.py' 2>/dev/null || true
sudo pkill -INT -x tcpdump 2>/dev/null || true
sleep 0.5

sudo setsid ip netns exec ipc-s python3 "$SCRIPTS/lab_tcp_peer.py" server \
  --bind 10.77.0.1 --port 41000 --hold 600 >/tmp/idle_server.log 2>&1 < /dev/null &
sleep 0.8
cat /tmp/idle_server.log

sudo rm -f /tmp/idle_zombie.log /tmp/idle_scan.pcap
sudo setsid ip netns exec ipc-c python3 "$IDLE/idle_zombie.py" \
  --ip 10.77.0.2 --start 50000 --log /tmp/idle_zombie.log >/tmp/idle_zombie_stdout.log 2>&1 < /dev/null &
sleep 0.8
cat /tmp/idle_zombie_stdout.log

CAP=""
if [ -n "$PCAP" ]; then
  sudo tcpdump -i ipc-br -n -B 8192 -s 0 -w "$PCAP" 'net 10.77.0.0/16' >/tmp/idle_tcpdump.log 2>&1 &
  CAP=$!
  sleep 0.5
fi

sudo ip netns exec ipc-m python3 "$IDLE/idle_scan.py" \
  --iface eth0 --attacker 10.77.0.3 --zombie 10.77.0.2 --target 10.77.0.1 \
  --zombie-mac "$ZOMBIE_MAC" --target-mac "$TARGET_MAC" \
  --open-port 41000 --closed-port 41999 --trials "$TRIALS" --wait "$WAIT" \
  --run-id "$RUN_ID" --out "$OUT" | tee /tmp/idle_scan.log

if [ -n "$CAP" ]; then
  sudo pkill -INT -x tcpdump 2>/dev/null || true
  sleep 0.5
  sudo pkill -TERM -x tcpdump 2>/dev/null || true
  wait "$CAP" 2>/dev/null || true
fi
sudo pkill -f '^python3 .*idle_zombie.py' 2>/dev/null || true
sudo pkill -f '^python3 .*lab_tcp_peer.py server' 2>/dev/null || true

echo "=== zombie log tail ==="
tail -10 /tmp/idle_zombie.log
echo "=== trials ==="
wc -l "$OUT"
cat "$OUT"
