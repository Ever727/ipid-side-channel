#!/usr/bin/env python3
"""Controlled teaching zombie with a single global IPID counter.

Runs inside ipc-c (10.77.0.2). Every SYN+ACK that reaches the zombie is
answered with a RST whose IPv4 ID comes from one global counter. Kernel-
generated RSTs are dropped by the driver's iptables OUTPUT rule, so the
attacker only observes the controlled counter.

This is the teaching-zombie model allowed by the literature review (section 9);
it is not a real OS with a global IPID counter.
"""
import argparse
import json
import threading
import time

from scapy.all import AsyncSniffer, Ether, IP, TCP, conf, get_if_hwaddr


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--iface', default='eth0')
    parser.add_argument('--ip', default='10.77.0.2')
    parser.add_argument('--start', type=int, default=50000)
    parser.add_argument('--log', default='/tmp/idle_zombie.log')
    args = parser.parse_args()

    mac = get_if_hwaddr(args.iface)
    counter = args.start & 0xffff
    lock = threading.Lock()
    sock = conf.L2socket(iface=args.iface)
    log = open(args.log, 'a', buffering=1)

    def handle(packet):
        nonlocal counter
        if not (packet.haslayer(IP) and packet.haslayer(TCP)):
            return
        tcp = packet[TCP]
        if int(tcp.flags) & 0x12 != 0x12:
            return
        with lock:
            ipid = counter
            counter = (counter + 1) & 0xffff
        response = (
            Ether(src=mac, dst=packet[Ether].src) /
            IP(src=args.ip, dst=packet[IP].src, id=ipid) /
            TCP(sport=tcp.dport, dport=tcp.sport, flags='RA',
                seq=tcp.ack, ack=(tcp.seq + 1) & 0xffffffff)
        )
        sock.send(response)
        log.write(json.dumps({
            'ipid': ipid,
            'in_src': packet[IP].src,
            'in_sport': int(tcp.sport),
            'in_dst': packet[IP].dst,
            'in_dport': int(tcp.dport),
            'in_flags': str(tcp.flags),
        }) + '\n')

    sniffer = AsyncSniffer(iface=args.iface, store=False, filter='tcp', prn=handle)
    sniffer.start()
    print(json.dumps({'zombie': args.ip, 'mac': mac, 'start': args.start}), flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        sniffer.stop()
        sock.close()
        log.close()


if __name__ == '__main__':
    main()
