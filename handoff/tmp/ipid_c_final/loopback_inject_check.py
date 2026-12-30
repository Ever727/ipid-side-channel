"""A single fixed-port loopback test; no external address is accepted."""
import ctypes
import socket
import struct
import time


def checksum(data):
    if len(data) % 2:
        data += b'\0'
    total = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def frame(sport=43102, dport=43100):
    address = socket.inet_aton('127.0.0.1')
    tcp = struct.pack('!HHIIBBHHH', sport, dport, 0x12345678, 1, 5 << 4, 0x12, 8192, 0, 0)
    pseudo = address + address + struct.pack('!BBH', 0, 6, len(tcp))
    c = checksum(pseudo + tcp)
    tcp = tcp[:16] + struct.pack('!H', c) + tcp[18:]
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 40, 0xC001, 0x4000, 64, 6, 0, address, address)
    ip = ip[:10] + struct.pack('!H', checksum(ip)) + ip[12:]
    return struct.pack('I', socket.AF_INET) + ip + tcp


def main():
    lib = ctypes.CDLL('/usr/lib/libpcap.A.dylib')
    lib.pcap_open_live.restype = ctypes.c_void_p
    lib.pcap_open_live.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_char_p]
    lib.pcap_inject.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
    lib.pcap_inject.restype = ctypes.c_int
    lib.pcap_geterr.argtypes = [ctypes.c_void_p]
    lib.pcap_geterr.restype = ctypes.c_char_p
    lib.pcap_close.argtypes = [ctypes.c_void_p]
    err = ctypes.create_string_buffer(256)
    handle = lib.pcap_open_live(b'lo0', 65535, 0, 10, err)
    if not handle:
        raise RuntimeError(err.value.decode())
    try:
        packet = frame()
        result = lib.pcap_inject(handle, packet, len(packet))
        print({'written': result, 'error': lib.pcap_geterr(handle).decode()})
        if result < 0:
            raise RuntimeError('Loopback injection unavailable')
        time.sleep(.3)
    finally:
        lib.pcap_close(handle)


if __name__ == '__main__':
    main()
