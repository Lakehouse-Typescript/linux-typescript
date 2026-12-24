"""A network that the script plays itself, behind a tun device: 10.7.0.1 on our side, everybody else on the other."""
import fcntl
import os
import socket as S
import struct

from calls import inet

tun = os.open('/dev/net/tun', os.O_RDWR)
fcntl.ioctl(tun, 0x400454ca, struct.pack('16sH22x', b'tun0', 0x1001))
os.set_blocking(tun, False)
with S.socket(S.AF_INET, S.SOCK_DGRAM) as s:
    for request, value in (0x8916, inet(0, '10.7.0.1')), (0x891c, inet(0, '255.255.255.0')), (0x8914, struct.pack('H14x', 0x41)):
        fcntl.ioctl(s, request, b'tun0'.ljust(16, b'\0') + value)


def checksum(b):
    b += b'\0' * (len(b) % 2)
    t = sum(struct.unpack('!%dH' % (len(b) // 2), b))
    while t > 0xffff:
        t = (t & 0xffff) + (t >> 16)
    return struct.pack('!H', ~t & 0xffff)


def packets(protocol=6):
    out = []
    while True:
        try:
            b = os.read(tun, 4000)
        except BlockingIOError:
            return out
        if b[0] == 0x45 and b[9] == protocol:
            out.append(b)


def answer(to, protocol, body):
    """A packet from the address that `to` was sent to."""
    head = struct.pack('!BBHHHBBH', 0x45, 0, 20 + len(body), 1, 0, 64, protocol, 0) + to[16:20] + to[12:16]
    os.write(tun, head[:10] + checksum(head) + head[12:] + body)


def icmp(about, type, code, info=0, quote=28):
    m = struct.pack('!BBHI', type, code, 0, info) + about[:quote]
    answer(about, 1, m[:2] + checksum(m) + m[4:])


def tcp(to, seq, ack, flags, data=b''):
    sport, dport = struct.unpack_from('!HH', to, 20)
    t = struct.pack('!HHIIBBHHH', dport, sport, seq, ack, 0x50, flags, 60000, 0, 0) + data
    answer(to, 6, t[:16] + checksum(to[16:20] + to[12:16] + struct.pack('!HH', 6, len(t)) + t) + t[18:])
