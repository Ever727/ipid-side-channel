#!/usr/bin/env python3
"""Classic Idle Scan against the controlled global-counter zombie.

Runs inside ipc-m (10.77.0.3). For each trial:
  1. probe the zombie and record the RST IPID x;
  2. send a spoofed SYN from the zombie to the target port;
  3. probe the zombie again and record x+1 (closed) or x+2 (open).
The target's open port answers the spoofed SYN with SYN+ACK, which makes the
zombie send one extra RST and advance its global counter by one.
"""
import argparse
import csv
import json
import math
import queue
import random
import statistics
import time

from scapy.all import AsyncSniffer, Ether, IP, TCP, conf, get_if_hwaddr


def wilson(success, total):
    if not total:
        return None
    z = 1.959963984540054
    p = success / total
    d = 1 + z * z / total
    center = (p + z * z / (2 * total)) / d
    width = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / d
    return [max(0, center - width), min(1, center + width)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--iface', default='eth0')
    parser.add_argument('--attacker', default='10.77.0.3')
    parser.add_argument('--zombie', default='10.77.0.2')
    parser.add_argument('--target', default='10.77.0.1')
    parser.add_argument('--zombie-mac', required=True)
    parser.add_argument('--target-mac', required=True)
    parser.add_argument('--open-port', type=int, default=41000)
    parser.add_argument('--closed-port', type=int, default=41999)
    parser.add_argument('--trials', type=int, default=40)
    parser.add_argument('--probe-sport', type=int, default=41003)
    parser.add_argument('--spoof-sport', type=int, default=41004)
    parser.add_argument('--wait', type=float, default=0.25)
    parser.add_argument('--run-id', default='idle-scan-4.15.0-20')
    parser.add_argument('--out', default='/tmp/idle_scan_trials.csv')
    args = parser.parse_args()

    mac = get_if_hwaddr(args.iface)
    replies = queue.Queue()

    def receive(packet):
        if packet.haslayer(IP) and packet.haslayer(TCP) and (int(packet[TCP].flags) & 0x04):
            replies.put(int(packet[IP].id))

    bpf = ('ip and src host %s and dst host %s and tcp and src port %d and dst port %d'
           % (args.zombie, args.attacker, args.closed_port, args.probe_sport))
    sniffer = AsyncSniffer(iface=args.iface, store=False, filter=bpf, prn=receive)
    sniffer.start()
    time.sleep(0.3)
    sock = conf.L2socket(iface=args.iface)

    def probe():
        while True:
            try:
                replies.get_nowait()
            except queue.Empty:
                break
        frame = (
            Ether(src=mac, dst=args.zombie_mac) /
            IP(src=args.attacker, dst=args.zombie) /
            TCP(sport=args.probe_sport, dport=args.closed_port, flags='SA', seq=12345, ack=1)
        )
        sock.send(frame)
        try:
            return replies.get(timeout=1.0)
        except queue.Empty:
            return None

    def spoof(port):
        frame = (
            Ether(src=mac, dst=args.target_mac) /
            IP(src=args.zombie, dst=args.target) /
            TCP(sport=args.spoof_sport, dport=port, flags='S', seq=12345)
        )
        sock.send(frame)

    truths = ['open'] * (args.trials // 2) + ['closed'] * (args.trials - args.trials // 2)
    random.shuffle(truths)
    rows = []
    for index, truth in enumerate(truths, 1):
        started = time.monotonic()
        port = args.open_port if truth == 'open' else args.closed_port
        before = probe()
        if before is None:
            before = probe()
        spoof(port)
        time.sleep(args.wait)
        after = probe()
        if after is None:
            after = probe()
        if before is None or after is None:
            delta = None
        else:
            delta = (after - before) % 65536
        prediction = 'open' if delta == 2 else 'closed' if delta == 1 else 'unknown'
        row = {
            'run_id': args.run_id,
            'trial': index,
            'truth': truth,
            'target_port': port,
            'before': '' if before is None else before,
            'after': '' if after is None else after,
            'delta': '' if delta is None else delta,
            'prediction': prediction,
            'status': 'resolved' if prediction != 'unknown' else 'unresolved',
            'elapsed_ms': round((time.monotonic() - started) * 1000, 3),
            'probes_sent': 3,
        }
        rows.append(row)
        print(json.dumps(row), flush=True)

    sniffer.stop()
    sock.close()
    with open(args.out, 'w', newline='') as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    tp = sum(r['truth'] == 'open' and r['prediction'] == 'open' for r in rows)
    tn = sum(r['truth'] == 'closed' and r['prediction'] == 'closed' for r in rows)
    fp = sum(r['truth'] == 'closed' and r['prediction'] == 'open' for r in rows)
    fn = sum(r['truth'] == 'open' and r['prediction'] == 'closed' for r in rows)
    unknown = sum(r['prediction'] == 'unknown' for r in rows)
    times = sorted(float(r['elapsed_ms']) for r in rows)
    median = statistics.median(times) if times else None
    p95 = times[max(0, math.ceil(.95 * len(times)) - 1)] if times else None
    print(json.dumps({
        'n': len(rows), 'TP': tp, 'TN': tn, 'FP': fp, 'FN': fn, 'unknown': unknown,
        'accuracy': (tp + tn) / len(rows) if rows else None,
        'correct_wilson95': wilson(tp + tn, len(rows)),
        'latency_median_ms': median, 'latency_p95_ms': p95,
        'total_probes': 3 * len(rows), 'out': args.out,
    }), flush=True)


if __name__ == '__main__':
    main()
