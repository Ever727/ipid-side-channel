#!/usr/bin/env python3
"""Silent TCP peer for the isolated IPID lab.

The server listens on the lab server address and the client connects from a
*fixed* source port, because connection_probe.py builds its probe frames with
sport=41001 baked in. Any application data, keepalive or periodic log packet
would also increment the IPID hash bucket and destroy the calibration.

Run inside the lab namespaces:
    sudo ip netns exec ipc-s python3 lab_tcp_peer.py server --bind 10.77.0.1 --port 41000
    sudo ip netns exec ipc-c python3 lab_tcp_peer.py client --bind 10.77.0.2 --port 41001 \
        --peer 10.77.0.1 --peer-port 41000 --hold 5
"""
import argparse
import json
import select
import signal
import socket
import struct
import time

_stop = False


def _handle(signum, frame):
    global _stop
    _stop = True


def serve(addr, port, hold_seconds):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((addr, port))
    listener.listen(16)
    print(json.dumps({'role': 'server', 'state': 'listening', 'addr': addr, 'port': port}), flush=True)
    deadline = time.monotonic() + hold_seconds
    held = []
    try:
        while not _stop and time.monotonic() < deadline:
            remaining = max(0.0, deadline - time.monotonic())
            ready, _, _ = select.select([listener], [], [], min(0.5, remaining))
            if not ready:
                continue
            try:
                conn, peer = listener.accept()
            except OSError:
                continue
            held.append(conn)
            print(json.dumps({'role': 'server', 'state': 'accepted', 'peer': peer[0], 'held': len(held)}), flush=True)
            # Deliberately never send or reply: the connection must stay quiet.
    finally:
        for conn in held:
            try:
                conn.close()
            except OSError:
                pass
        listener.close()
        print(json.dumps({'role': 'server', 'state': 'closed'}), flush=True)


def connect(bind_addr, bind_port, peer_addr, peer_port, hold_seconds):
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    # The probe always uses this fixed source port. A normal FIN close leaves the
    # old tuple in FIN_WAIT_2 and the next connect() retransmits for ~1s, long
    # after run_lab.sh has started probing. RST on close frees the tuple at once.
    client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
    client.bind((bind_addr, bind_port))
    client.settimeout(3)
    try:
        client.connect((peer_addr, peer_port))
    except OSError as error:
        print(json.dumps({'role': 'client', 'state': 'failed', 'error': str(error)}), flush=True)
        client.close()
        raise SystemExit(1)
    print(json.dumps({'role': 'client', 'state': 'established',
                      'local': '%s:%d' % (bind_addr, bind_port),
                      'peer': '%s:%d' % (peer_addr, peer_port)}), flush=True)
    deadline = time.monotonic() + hold_seconds
    try:
        while not _stop and time.monotonic() < deadline:
            time.sleep(0.1)
    finally:
        client.close()
        print(json.dumps({'role': 'client', 'state': 'closed'}), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('role', choices=['server', 'client'])
    parser.add_argument('--bind', required=True)
    parser.add_argument('--port', type=int, required=True)
    parser.add_argument('--peer', default='10.77.0.1')
    parser.add_argument('--peer-port', type=int, default=41000)
    parser.add_argument('--hold', type=float, default=60.0)
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, _handle)
    signal.signal(signal.SIGINT, _handle)
    if args.role == 'server':
        serve(args.bind, args.port, args.hold)
    else:
        connect(args.bind, args.port, args.peer, args.peer_port, args.hold)


if __name__ == '__main__':
    main()
