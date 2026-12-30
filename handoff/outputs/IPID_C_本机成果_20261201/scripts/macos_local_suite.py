#!/usr/bin/env python3
"""macOS IPv4 observations on lo0 only. Targets and port ranges are fixed.

This is a local mechanism/negative-control experiment, not an off-path exploit.
It accepts no external IP address, interface, or arbitrary packet input.
"""
import argparse
import ctypes
import json
import pathlib
import random
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

TCP_SERVER = 43200
TCP_OBSERVER = 43201
UDP_BASE = 43300


def checksum(data):
    data += b'\0' * (len(data) % 2)
    total = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


class LocalInjector:
    def __init__(self):
        self.lib = ctypes.CDLL('/usr/lib/libpcap.A.dylib')
        self.lib.pcap_open_live.restype = ctypes.c_void_p
        self.lib.pcap_open_live.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_char_p]
        self.lib.pcap_inject.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
        self.lib.pcap_inject.restype = ctypes.c_int
        self.lib.pcap_geterr.argtypes = [ctypes.c_void_p]
        self.lib.pcap_geterr.restype = ctypes.c_char_p
        self.lib.pcap_close.argtypes = [ctypes.c_void_p]
        error = ctypes.create_string_buffer(256)
        self.handle = self.lib.pcap_open_live(b'lo0', 65535, 0, 10, error)
        if not self.handle:
            raise RuntimeError(error.value.decode())

    def send(self, source_port, ack):
        if not (source_port == TCP_OBSERVER or 43210 <= source_port <= 43289):
            raise ValueError('Fixed local test ports only')
        addr = socket.inet_aton('127.0.0.1')
        tcp = struct.pack('!HHIIBBHHH', source_port, TCP_SERVER, 0x12345678, ack, 80, 0x12, 8192, 0, 0)
        pseudo = addr + addr + struct.pack('!BBH', 0, 6, 20)
        tcp = tcp[:16] + struct.pack('!H', checksum(pseudo + tcp)) + tcp[18:]
        ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 40, 0xC001, 0x4000, 64, 6, 0, addr, addr)
        ip = ip[:10] + struct.pack('!H', checksum(ip)) + ip[12:]
        packet = struct.pack('I', socket.AF_INET) + ip + tcp
        if self.lib.pcap_inject(self.handle, packet, len(packet)) != len(packet):
            raise RuntimeError(self.lib.pcap_geterr(self.handle).decode())

    def close(self):
        self.lib.pcap_close(self.handle)


class Capture:
    def __init__(self, output):
        self.output = output
        self.log = (output / 'capture.log').open('w')
        expression = 'ip and net 127.0.0.0/8 and ((tcp portrange 43200-43299) or (udp portrange 43300-43399) or ((ip[6:2] & 0x1fff) != 0))'
        self.process = subprocess.Popen(['/usr/sbin/tcpdump', '-i', 'lo0', '--immediate-mode', '-n', '-U', '-s', '0', '-w', str(output / 'capture.pcap'), expression], stdout=subprocess.DEVNULL, stderr=self.log)
        for _ in range(50):
            time.sleep(.1)
            if self.process.poll() is not None:
                self.log.flush()
                raise RuntimeError((output / 'capture.log').read_text())
            if 'listening on' in (output / 'capture.log').read_text():
                return
        self.close()
        raise RuntimeError('Capture did not become ready')

    def close(self):
        if self.process.poll() is None:
            self.process.send_signal(signal.SIGINT)
            self.process.wait(timeout=5)
        self.log.close()


def udp_batch(output, name, count, df, destination='127.0.0.1', dport=43300, payload_size=64):
    receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    receiver.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 131072)
    receiver.settimeout(.1)
    receiver.bind((destination, dport))
    stop = threading.Event()
    received = []

    def receive():
        while not stop.is_set():
            try:
                payload, _ = receiver.recvfrom(65535)
                received.append(len(payload))
            except socket.timeout:
                pass

    thread = threading.Thread(target=receive)
    thread.start()
    record = {'experiment': name, 'count_requested': count, 'df_requested': df, 'destination': destination,
              'source_port': 43399, 'destination_port': dport, 'payload_bytes': payload_size, 'start': time.time(), 'sent': 0, 'errors': []}
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            sender.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 131072)
            sender.bind(('127.0.0.1', 43399))
            sender.setsockopt(socket.IPPROTO_IP, 28, df)
            for i in range(count):
                payload = ('IPID_C_%06d_' % i).encode().ljust(payload_size, b'x')
                try:
                    sender.sendto(payload, (destination, dport))
                    record['sent'] += 1
                except OSError as error:
                    record['errors'].append({'errno': error.errno, 'message': str(error)})
                time.sleep(.002 if payload_size < 1000 else .1)
        time.sleep(.15)
    finally:
        stop.set()
        thread.join(timeout=2)
        receiver.close()
    record.update(end=time.time(), received=len(received), received_lengths=sorted(set(received)))
    print(json.dumps(record), flush=True)
    return record


def mechanism(output):
    results = []
    for name, count, df, addr, port, size in [
        ('udp_df0', 4096, 0, '127.0.0.1', 43300, 64),
        ('udp_df1', 1000, 1, '127.0.0.1', 43301, 64),
        ('udp_other_destination', 1000, 0, '127.0.0.2', 43302, 64),
        ('udp_large_df0', 5, 0, '127.0.0.1', 43303, 32000),
        ('udp_large_df1', 5, 1, '127.0.0.1', 43304, 32000)]:
        try:
            results.append(udp_batch(output, name, count, df, addr, port, size))
        except OSError as error:
            results.append({'experiment': name, 'status': 'unavailable', 'error': str(error)})
    return results


def fragmentation(output):
    return [udp_batch(output, 'udp_large_df0', 5, 0, dport=43303, payload_size=32000),
            udp_batch(output, 'udp_large_df1', 5, 1, dport=43304, payload_size=32000)]


def reassembly(output):
    """Controlled fragments have chosen IDs and never enter allocator statistics."""
    injector = LocalInjector()
    receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    receiver.bind(('127.0.0.1', 43320))
    receiver.settimeout(.3)
    records = []
    addr = socket.inet_aton('127.0.0.1')
    try:
        for trial, condition in enumerate(['in_order'] * 5 + ['reverse_order'] * 5 + ['mismatched_id'] * 5, 1):
            payload = ('REASSEMBLY_%02d_' % trial).encode().ljust(2000, b'x')
            datagram = struct.pack('!HHHH', 43360, 43320, 2008, 0) + payload
            ident = 0xD100 + trial * 2
            packets = []
            for index, data in enumerate([datagram[:1200], datagram[1200:]]):
                fragment_id = ident + (1 if index and condition == 'mismatched_id' else 0)
                flags_offset = 0x2000 if index == 0 else 150
                ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(data), fragment_id, flags_offset, 64, 17, 0, addr, addr)
                ip = ip[:10] + struct.pack('!H', checksum(ip)) + ip[12:]
                packets.append(struct.pack('I', socket.AF_INET) + ip + data)
            if condition == 'reverse_order':
                packets.reverse()
            record = {'trial': trial, 'condition': condition, 'chosen_id': ident, 'start': time.time()}
            for packet in packets:
                if injector.lib.pcap_inject(injector.handle, packet, len(packet)) != len(packet):
                    raise RuntimeError('Local fragment injection failed')
                time.sleep(.02)
            try:
                received, _ = receiver.recvfrom(65535)
                record.update(received=True, received_bytes=len(received), payload_matches=(received == payload))
            except socket.timeout:
                record.update(received=False, received_bytes=0, payload_matches=False)
            record['end'] = time.time()
            records.append(record)
            time.sleep(.05)
    finally:
        receiver.close()
        injector.close()
    return records


def crossflow(output):
    receivers = []
    senders = []
    for port in [43310, 43311]:
        receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        receiver.bind(('127.0.0.1', port))
        receiver.settimeout(1)
        receivers.append(receiver)
        sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sender.bind(('127.0.0.1', port + 40))
        sender.setsockopt(socket.IPPROTO_IP, 28, 0)
        senders.append(sender)
    schedule = [0] * 30 + [16] * 30
    random.Random(20261202).shuffle(schedule)
    records = []
    try:
        for trial, burst in enumerate(schedule, 1):
            record = {'trial': trial, 'burst': burst, 'start': time.time()}
            senders[0].sendto(('before-%03d' % trial).encode(), ('127.0.0.1', 43310))
            receivers[0].recvfrom(2048)
            for _ in range(burst):
                senders[1].sendto(('target-%03d' % trial).encode(), ('127.0.0.1', 43311))
                receivers[1].recvfrom(2048)
                time.sleep(.002)
            senders[0].sendto(('after-%03d' % trial).encode(), ('127.0.0.1', 43310))
            receivers[0].recvfrom(2048)
            record['end'] = time.time()
            records.append(record)
            time.sleep(.02)
    finally:
        for item in senders + receivers:
            item.close()
    return records


def connection_states(output):
    labels = ['present'] * 20 + ['absent'] * 20
    random.Random(20261201).shuffle(labels)
    results = []
    injector = LocalInjector()
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(('127.0.0.1', TCP_SERVER))
    listener.listen(2)
    listener.settimeout(2)
    observer = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    observer.bind(('127.0.0.1', TCP_OBSERVER))
    try:
        for index, truth in enumerate(labels):
            client_port = 43210 + index
            peer = None
            client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            client.settimeout(2)
            client.bind(('127.0.0.1', client_port))
            record = {'trial': index + 1, 'truth': truth, 'client_port': client_port, 'server_port': TCP_SERVER, 'observer_port': TCP_OBSERVER, 'q': 4, 'rounds': []}
            try:
                if truth == 'present':
                    client.connect(('127.0.0.1', TCP_SERVER))
                    peer, _ = listener.accept()
                    peer.settimeout(2)
                    client.sendall(b'B')
                    if peer.recv(1) != b'B':
                        raise RuntimeError('Ground truth verification failed')
                time.sleep(.08)
                for r in range(3):
                    nonce = 200000 + index * 20 + r * 2
                    measurement = {'start': time.time(), 'before_nonce': nonce, 'after_nonce': nonce + 1}
                    injector.send(TCP_OBSERVER, nonce)
                    time.sleep(.025)
                    measurement['target_start'] = time.time()
                    for _ in range(4):
                        injector.send(client_port, 1000000 + index * 10 + r)
                        time.sleep(.015)
                    time.sleep(.025)
                    measurement['target_end'] = time.time()
                    injector.send(TCP_OBSERVER, nonce + 1)
                    time.sleep(.025)
                    measurement['end'] = time.time()
                    record['rounds'].append(measurement)
                    time.sleep(.06)
                if peer is not None:
                    client.sendall(b'A')
                    record['connection_survived'] = peer.recv(1) == b'A'
                record['status'] = 'valid'
            except (OSError, RuntimeError) as error:
                record.update(status='invalid', error=str(error))
            finally:
                client.close()
                if peer is not None:
                    peer.close()
            results.append(record)
            print(json.dumps({'trial': index + 1, 'truth': truth, 'status': record['status']}), flush=True)
            time.sleep(.08)
    finally:
        observer.close()
        listener.close()
        injector.close()
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('suite', choices=['mechanism', 'tcp', 'fragmentation', 'crossflow', 'reassembly'])
    parser.add_argument('--out', required=True)
    args = parser.parse_args()
    if sys.platform != 'darwin':
        parser.error('This fixed lo0 suite requires macOS')
    output = pathlib.Path(args.out)
    output.mkdir(parents=True, exist_ok=False)
    environment = {'scope': 'loopback_only', 'started': time.time(), 'suite': args.suite,
                   'sw_vers': subprocess.check_output(['/usr/bin/sw_vers'], text=True).strip(),
                   'kernel': subprocess.check_output(['/usr/bin/uname', '-rv'], text=True).strip(),
                   'rfc6864': subprocess.check_output(['/usr/sbin/sysctl', 'net.inet.ip.rfc6864'], text=True).strip(),
                   'interface': subprocess.check_output(['/sbin/ifconfig', 'lo0'], text=True).strip()}
    (output / 'environment.json').write_text(json.dumps(environment, indent=2))
    capture = Capture(output)
    try:
        records = {'mechanism': mechanism, 'tcp': connection_states,
                   'fragmentation': fragmentation, 'crossflow': crossflow,
                   'reassembly': reassembly}[args.suite](output)
        (output / 'events.json').write_text(json.dumps(records, indent=2))
        time.sleep(1.2)
    finally:
        capture.close()
    print(output)


if __name__ == '__main__':
    main()
