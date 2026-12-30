#!/usr/bin/env python3
"""Ordinary socket traffic for a private IPv4 lab. Python 3.6+."""
import argparse
import ipaddress
import json
import platform
import socket
import time


def private_ip(value):
    address = ipaddress.IPv4Address(value)
    ranges = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8']
    if not any(address in ipaddress.IPv4Network(r) for r in ranges):
        raise argparse.ArgumentTypeError('Use a private lab IPv4 address.')
    return str(address)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('mode', choices=['udp-recv', 'udp-send', 'tcp-serve', 'tcp-hold'])
    p.add_argument('--bind', type=private_ip, required=True)
    p.add_argument('--target', type=private_ip)
    p.add_argument('--port', type=int, default=41000)
    p.add_argument('--source-port', type=int, default=41001)
    p.add_argument('--seconds', type=float, default=300)
    p.add_argument('--count', type=int, default=1000)
    p.add_argument('--pps', type=float, default=50)
    p.add_argument('--df', type=int, choices=[0, 1], default=0)
    a = p.parse_args()
    if not 1 <= a.port <= 65535 or not 1 <= a.source_port <= 65535:
        p.error('Invalid port')
    if not 0 < a.seconds <= 1800 or not 1 <= a.count <= 10000 or not 0 < a.pps <= 500:
        p.error('Limits: seconds <= 1800, count <= 10000, pps <= 500')
    if a.mode in ['udp-send', 'tcp-hold'] and not a.target:
        p.error('--target is required')
    udp = a.mode.startswith('udp')
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if a.mode == 'udp-send':
            s.bind((a.bind, a.source_port))
            if platform.system() == 'Darwin':
                # IP_DONTFRAG=28 in the Apple netinet/in.h SDK.
                s.setsockopt(socket.IPPROTO_IP, getattr(socket, 'IP_DONTFRAG', 28), a.df)
            elif platform.system() == 'Linux':
                s.setsockopt(socket.IPPROTO_IP, 10, 2 if a.df else 0)
            else:
                p.error('Explicit DF control is implemented for macOS and Linux only')
            start = time.monotonic()
            for i in range(a.count):
                s.sendto(('IPID-C-%06d' % i).encode('ascii'), (a.target, a.port))
                time.sleep(max(0, start + (i + 1) / a.pps - time.monotonic()))
            print(json.dumps({'sent': a.count, 'df_requested': a.df, 'pps': a.pps}))
        elif a.mode == 'tcp-hold':
            s.bind((a.bind, a.source_port))
            s.settimeout(5)
            s.connect((a.target, a.port))
            print(json.dumps({'state': 'connected', 'local': s.getsockname(), 'remote': s.getpeername()}), flush=True)
            time.sleep(a.seconds)
        else:
            s.bind((a.bind, a.port))
            s.settimeout(1)
            end = time.monotonic() + a.seconds
            if a.mode == 'tcp-serve':
                s.listen(8)
                clients = []
                try:
                    while time.monotonic() < end:
                        try:
                            c, address = s.accept()
                            clients.append(c)
                            print(json.dumps({'accepted': address}), flush=True)
                        except socket.timeout:
                            pass
                finally:
                    for c in clients:
                        c.close()
            else:
                received = 0
                while time.monotonic() < end:
                    try:
                        s.recvfrom(2048)
                        received += 1
                    except socket.timeout:
                        pass
                print(json.dumps({'received': received}))


if __name__ == '__main__':
    main()
