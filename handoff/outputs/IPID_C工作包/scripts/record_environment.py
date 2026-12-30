#!/usr/bin/env python3
"""Append one Linux run row to the shared environment.csv (templates/ schema)."""
import argparse
import csv
import datetime
import pathlib
import platform
import subprocess

FIELDS = ['run_id', 'date', 'os', 'os_build', 'kernel', 'architecture', 'vm_platform',
          'network_mode', 'server_ip', 'client_ip', 'observer_ip', 'rfc6864',
          'patch_evidence', 'pcap_file', 'notes']


def os_release():
    name, version = 'Linux', ''
    path = pathlib.Path('/etc/os-release')
    if path.exists():
        for line in path.read_text().splitlines():
            if line.startswith('PRETTY_NAME='):
                name = line.split('=', 1)[1].strip().strip('"')
            elif line.startswith('VERSION_ID='):
                version = line.split('=', 1)[1].strip().strip('"')
    return name, version


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-id', required=True)
    parser.add_argument('--server', default='10.77.0.1')
    parser.add_argument('--client', default='10.77.0.2')
    parser.add_argument('--observer', default='')
    parser.add_argument('--vm-platform', default='virtual machine')
    parser.add_argument('--network-mode', default='netns bridge 10.77.0.0/16, no uplink')
    parser.add_argument('--patch-evidence', default='find_collision.py preflight calibration valid')
    parser.add_argument('--pcap-file', default='')
    parser.add_argument('--notes', default='')
    parser.add_argument('--out', default='outputs/IPID_C工作包/handoff/environment.csv')
    args = parser.parse_args()

    name, version = os_release()
    row = {
        'run_id': args.run_id,
        'date': datetime.datetime.now().strftime('%Y-%m-%d'),
        'os': name,
        'os_build': version,
        'kernel': platform.release(),
        'architecture': platform.machine(),
        'vm_platform': args.vm_platform,
        'network_mode': args.network_mode,
        'server_ip': args.server,
        'client_ip': args.client,
        'observer_ip': args.observer,
        'rfc6864': 'n/a (Linux)',
        'patch_evidence': args.patch_evidence,
        'pcap_file': args.pcap_file,
        'notes': args.notes,
    }
    out = pathlib.Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    exists = out.exists() and out.stat().st_size > 0
    with out.open('a', newline='') as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        if not exists:
            writer.writeheader()
        writer.writerow(row)
    print('appended %s -> %s' % (row['run_id'], out))


if __name__ == '__main__':
    main()
