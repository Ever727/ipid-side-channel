#!/usr/bin/env python3
"""Bounded known-tuple IPID test for an isolated RFC1918 lab. Python 3.6+, Scapy."""
import argparse
import csv
import ipaddress
import json
import pathlib
import queue
import threading
import time
import uuid


def classify(deltas, q, zero=False):
    if zero:
        return 'unknown'
    threshold = len(deltas) // 2 + 1
    if sum(d == 1 for d in deltas) >= threshold:
        return 'present'
    if sum(d == q + 1 for d in deltas) >= threshold:
        return 'absent'
    return 'unknown'


class Observer:
    def __init__(self, iface, server, client, observer, server_port=41000, client_port=41001, observer_port=41002):
        try:
            from scapy.all import AsyncSniffer, Ether, IP, TCP, conf, get_if_hwaddr, getmacbyip
        except ImportError:
            raise SystemExit('Install Scapy in the Linux lab. Historical Python 3.6 can use scapy==2.4.5.')
        self.IP, self.TCP = IP, TCP
        self.received = queue.Queue()
        self.sent = 0
        self.ready = threading.Event()
        conf.iface = iface
        mac = getmacbyip(server)
        if not mac:
            raise RuntimeError('Server MAC unavailable; verify the isolated lab topology')
        ether = Ether(src=get_if_hwaddr(iface), dst=mac)
        self.query_frame = bytes(ether/IP(src=observer, dst=server)/TCP(sport=observer_port, dport=server_port, flags='SA', seq=12345, ack=1))
        self.test_frame = bytes(ether/IP(src=client, dst=server)/TCP(sport=client_port, dport=server_port, flags='SA', seq=12345, ack=1))
        self.sock = conf.L2socket(iface=iface)
        self.sniffer = AsyncSniffer(iface=iface, store=False,
            filter='ip and src host %s and dst host %s and tcp and src port %d and dst port %d' % (server, observer, server_port, observer_port),
            prn=self.receive, started_callback=self.ready.set)
        self.sniffer.start()
        if not self.ready.wait(3):
            self.close()
            raise RuntimeError('Capture could not start; check Scapy/libpcap privileges')

    def receive(self, packet):
        if packet.haslayer(self.IP) and packet.haslayer(self.TCP) and int(packet[self.TCP].flags) & 4:
            self.received.put(int(packet[self.IP].id))

    def query(self):
        while True:
            try:
                self.received.get_nowait()
            except queue.Empty:
                break
        self.sock.send(self.query_frame)
        self.sent += 1
        try:
            return self.received.get(timeout=.7)
        except queue.Empty:
            return None

    def measure(self, q):
        before = self.query()
        if before is None:
            return {'before': None, 'after': None, 'delta': None}
        for _ in range(q):
            self.sock.send(self.test_frame)
            self.sent += 1
        after = self.query()
        return {'before': before, 'after': after,
                'delta': (after-before) % 65536 if after is not None else None}

    def close(self):
        if getattr(self, 'sniffer', None) is not None and self.sniffer.running:
            self.sniffer.stop()
        if getattr(self, 'sock', None) is not None:
            self.sock.close()


def calibrate(o, q, rounds=10):
    baseline, burst = [], []
    for _ in range(rounds):
        baseline.append(o.measure(0))
        burst.append(o.measure(q))
        time.sleep(.1)
    base_ok = sum(x['delta'] == 1 for x in baseline)
    burst_ok = sum(x['delta'] == q+1 for x in burst)
    all_ids = [x[k] for x in baseline+burst for k in ['before', 'after'] if x[k] is not None]
    valid = base_ok >= .8*rounds and burst_ok >= .8*rounds and any(all_ids)
    return {'valid': valid, 'baseline_hits': base_ok, 'burst_hits': burst_ok, 'rounds': rounds,
            'baseline': baseline, 'burst': burst, 'created_epoch': time.time()}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('phase', choices=['preflight', 'trial'])
    p.add_argument('--iface', required=True)
    p.add_argument('--lab-cidr', required=True)
    p.add_argument('--server', required=True)
    p.add_argument('--client', required=True)
    p.add_argument('--observer', required=True)
    p.add_argument('--q', type=int, default=4, choices=[2, 4, 8])
    p.add_argument('--calibration', required=True)
    p.add_argument('--truth', choices=['present', 'absent'])
    p.add_argument('--condition', default='quiet')
    p.add_argument('--run-id', default='session-01')
    p.add_argument('--out', default='trials.csv')
    a = p.parse_args()
    try:
        network = ipaddress.IPv4Network(a.lab_cidr)
        if network.prefixlen < 16 or not any(network.subnet_of(ipaddress.IPv4Network(r)) if hasattr(network, 'subnet_of') else
                network.network_address in ipaddress.IPv4Network(r) and network.broadcast_address in ipaddress.IPv4Network(r)
                for r in ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']):
            raise ValueError('Use a /16 or smaller RFC1918 lab network')
        addresses = [ipaddress.IPv4Address(x) for x in [a.server, a.client, a.observer]]
        if len(set(addresses)) != 3 or not all(x in network and x not in [network.network_address, network.broadcast_address] for x in addresses):
            raise ValueError('Use three distinct host addresses inside the lab CIDR')
    except ValueError as e:
        p.error(str(e))
    key = {'lab_cidr': a.lab_cidr, 'server': a.server, 'client': a.client, 'observer': a.observer, 'q': a.q}
    calibration_path = pathlib.Path(a.calibration)
    if a.phase == 'trial':
        if not a.truth:
            p.error('--truth labels the independent ground truth and is required')
        if not calibration_path.exists():
            p.error('Run preflight with the client tuple absent first')
        c = json.loads(calibration_path.read_text())
        if not c.get('valid') or c.get('config') != key or not 0 <= time.time()-c['created_epoch'] <= 3600:
            p.error('Calibration failed, changed or expired. Recalibrate after any reboot or address change.')
    o = Observer(a.iface, a.server, a.client, a.observer)
    try:
        if a.phase == 'preflight':
            c = calibrate(o, a.q)
            c['config'] = key
            calibration_path.parent.mkdir(parents=True, exist_ok=True)
            calibration_path.write_text(json.dumps(c, indent=2))
            print(json.dumps({'valid': c['valid'], 'baseline_hits': c['baseline_hits'], 'burst_hits': c['burst_hits']}))
            if not c['valid']:
                raise SystemExit('Preflight failed: cannot infer connection absence from this IPID channel.')
        else:
            start = time.monotonic()
            measurements = []
            for _ in range(5):
                measurements.append(o.measure(a.q))
                time.sleep(.12)
            deltas = [x['delta'] for x in measurements]
            all_ids = [x[k] for x in measurements for k in ['before', 'after'] if x[k] is not None]
            prediction = classify(deltas, a.q, zero=not any(all_ids))
            # Ground truth is attached after the prediction; it is not an input to classify().
            row = {'run_id': a.run_id, 'condition': a.condition, 'truth': a.truth, 'prediction': prediction,
                   'elapsed_ms': round((time.monotonic()-start)*1000, 3), 'probes_sent': o.sent,
                   'status': 'resolved' if prediction != 'unknown' else 'unresolved',
                   'notes': json.dumps({'trial_id': str(uuid.uuid4()), 'deltas': deltas}, separators=(',', ':'))}
            path = pathlib.Path(a.out); path.parent.mkdir(parents=True, exist_ok=True)
            exists = path.exists() and path.stat().st_size > 0
            with path.open('a', newline='') as f:
                writer = csv.DictWriter(f, fieldnames=list(row))
                if not exists:
                    writer.writeheader()
                writer.writerow(row)
            print(json.dumps(row))
    finally:
        o.close()


if __name__ == '__main__':
    main()
