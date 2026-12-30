#!/usr/bin/env python3
"""Search aliases only inside the fixed, isolated ipc-m Linux namespace."""
import argparse
import ipaddress
import json
import pathlib
import subprocess
from connection_probe import Observer, calibrate


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--limit', type=int, default=256)
    p.add_argument('--out', default='calibration.json')
    a = p.parse_args()
    if not 1 <= a.limit <= 8192:
        p.error('limit must be 1..8192')
    current = subprocess.check_output(['ip', 'netns', 'identify'], universal_newlines=True).strip()
    if current != 'ipc-m':
        p.error('Run through sudo ip netns exec ipc-m, using the isolated lab_topology.sh')
    # No default route may exist in this dedicated observer namespace.
    if subprocess.check_output(['ip', 'route', 'show', 'default'], universal_newlines=True).strip():
        p.error('Observer namespace unexpectedly has a default route')
    start = int(ipaddress.IPv4Address('10.77.16.1'))
    for index in range(a.limit):
        candidate = str(ipaddress.IPv4Address(start+index))
        subprocess.check_call(['ip', 'addr', 'add', candidate+'/16', 'dev', 'eth0'])
        o = None
        keep = False
        try:
            o = Observer('eth0', '10.77.0.1', '10.77.0.2', candidate)
            # One baseline and two bursts screen candidates; full preflight follows.
            base = o.measure(0)
            bursts = [o.measure(4), o.measure(4)]
            if base['delta'] == 1 and all(x['delta'] == 5 for x in bursts):
                evidence = calibrate(o, 4)
                if evidence['valid']:
                    evidence['config'] = {'lab_cidr': '10.77.0.0/16', 'server': '10.77.0.1',
                                          'client': '10.77.0.2', 'observer': candidate, 'q': 4}
                    path = pathlib.Path(a.out); path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(json.dumps(evidence, indent=2))
                    keep = True
                    print(json.dumps({'observer': candidate, 'calibration': str(path), 'checked': index+1}))
                    return
            if index % 32 == 0:
                print('checked=%d; candidate=%s' % (index+1, candidate), flush=True)
        finally:
            if o is not None:
                o.close()
            if not keep:
                subprocess.call(['ip', 'addr', 'del', candidate+'/16', 'dev', 'eth0'])
    raise SystemExit('No calibrated collision found in the bounded pool. This is NOT evidence that a connection is absent. Check RST IPID, patch status, noise and pool size.')


if __name__ == '__main__':
    main()
