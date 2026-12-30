#!/usr/bin/env python3
"""Export only selected lab IPv4 packets from a pcap/pcapng through TShark."""
import argparse
import csv
import ipaddress
import io
import pathlib
import shutil
import subprocess

FIELDS = ['frame.number', 'frame.time_epoch', 'ip.src', 'ip.dst', 'ip.proto', 'ip.id',
          'ip.flags.df', 'ip.flags.mf', 'ip.frag_offset', 'tcp.srcport', 'tcp.dstport',
          'tcp.flags', 'udp.srcport', 'udp.dstport']
NAMES = ['frame', 'timestamp', 'src', 'dst', 'proto', 'ipid', 'df', 'mf', 'frag_offset',
         'tcp_sport', 'tcp_dport', 'tcp_flags', 'udp_sport', 'udp_dport']


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('pcap')
    p.add_argument('--src', required=True, type=ipaddress.IPv4Address)
    p.add_argument('--dst', required=True, type=ipaddress.IPv4Address)
    p.add_argument('--port', type=int, default=41010)
    p.add_argument('--out', required=True)
    p.add_argument('--tshark', default=shutil.which('tshark') or '/Applications/Wireshark.app/Contents/MacOS/tshark')
    a = p.parse_args()
    if not 1 <= a.port <= 65535:
        p.error('Invalid port')
    display = 'ip.src == %s and ip.dst == %s and (tcp.port == %d or udp.port == %d)' % (a.src, a.dst, a.port, a.port)
    cmd = [a.tshark, '-r', a.pcap, '-Y', display, '-T', 'fields', '-E', 'separator=,', '-E', 'quote=d', '-E', 'occurrence=f']
    for field in FIELDS:
        cmd.extend(['-e', field])
    result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
    if result.returncode:
        raise SystemExit(result.stderr)
    path = pathlib.Path(a.out)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('w', newline='', encoding='utf-8') as f:
        w = csv.writer(f)
        w.writerow(NAMES)
        for row in csv.reader(io.StringIO(result.stdout)):
            if len(row) != len(NAMES):
                raise SystemExit('Unexpected TShark output columns')
            w.writerow(row)
    print(path)


if __name__ == '__main__':
    main()
