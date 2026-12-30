#!/usr/bin/env bash
# Pre-flight check for the isolated IPID lab. Exits non-zero on hard blockers.
set -uo pipefail

fail=0
warn=0
ok()   { printf '  OK    %s\n' "$1"; }
bad()  { printf '  FAIL  %s\n' "$1"; fail=$((fail+1)); }
note() { printf '  WARN  %s\n' "$1"; warn=$((warn+1)); }

echo '== 1. privileges =='
if [[ ${EUID} -eq 0 ]]; then ok 'running as root'; else bad 'must run as root (netns, raw sockets, bridge)'; fi

echo '== 2. kernel =='
release=$(uname -r)
echo "  info  $release"
major=$(echo "$release" | cut -d. -f1)
minor=$(echo "$release" | cut -d. -f2)
if [[ "$major" -eq 4 && "$minor" -le 17 ]]; then
  ok "4.0-4.17 range: connectionless RST still consumes a hash bucket"
elif [[ "$major" -gt 4 || ( "$major" -eq 4 && "$minor" -ge 18 ) ]]; then
  note ">= 4.18: unconnected RST is sent with IPID 0, so the detection route likely cannot work here"
  note 'this is a version heuristic only; find_collision.py preflight is the authority'
else
  note "pre-4.0 kernel: hash-bucket behaviour differs, verify manually"
fi
if [[ -r /proc/sys/net/ipv4/tcp_challenge_ack_limit ]]; then
  echo "  info  tcp_challenge_ack_limit=$(cat /proc/sys/net/ipv4/tcp_challenge_ack_limit)"
fi

echo '== 3. tooling =='
for tool in ip tcpdump python3; do
  if command -v "$tool" >/dev/null 2>&1; then ok "$tool -> $(command -v "$tool")"; else bad "$tool missing"; fi
done
if ldconfig -p 2>/dev/null | grep -q libpcap ||
   python3 -c 'import ctypes.util,sys; sys.exit(0 if ctypes.util.find_library("pcap") else 1)' 2>/dev/null; then
  ok 'libpcap present'
else
  bad 'libpcap missing (apt install libpcap0.8)'
fi
if ip netns list >/dev/null 2>&1; then ok 'network namespaces supported'; else bad 'ip netns unavailable'; fi

echo '== 4. python and scapy =='
if python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 6) else 1)' 2>/dev/null; then
  ok "python3 $(python3 -c 'import platform; print(platform.python_version())')"
else
  bad 'python3 >= 3.6 required'
fi
if python3 -c 'import scapy' 2>/dev/null; then
  ok "scapy $(python3 -c 'import scapy; print(scapy.__version__)' 2>/dev/null)"
else
  bad 'scapy missing (python3.6 needs: pip3 install "scapy==2.4.5")'
fi

echo
if [[ $fail -gt 0 ]]; then
  echo "BLOCKED: $fail hard failure(s), $warn warning(s). Fix the FAIL lines before running the lab."
  exit 1
fi
echo "Ready: $warn warning(s). Next: sudo bash lab_topology.sh up"
