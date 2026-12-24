"""ICMP errors for TCP and UDP. The script itself is the network, behind a tun device."""
import fcntl
import os
import socket as S
import struct

from calls import Sock, inet, title

tun = os.open('/dev/net/tun', os.O_RDWR)
fcntl.ioctl(tun, 0x400454ca, struct.pack('16sH22x', b'tun0', 0x1001))
os.set_blocking(tun, False)
with S.socket(S.AF_INET, S.SOCK_DGRAM) as s:
    for request, value in (0x8916, inet(0, '10.7.0.1')), (0x891c, inet(0, '255.255.255.0')), (0x8914, struct.pack('H14x', 0x41)):
        fcntl.ioctl(s, request, b'tun0'.ljust(16, b'\0') + value)
UNREACHABLE, QUENCH, EXCEEDED, PROBLEM = 3, 4, 11, 12
RECVERR, ERRQUEUE = 11, 0x2000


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


def number(b):
    return struct.unpack_from('!I', b, 24)[0]


class Errors(Sock):
    def queue(self):
        """The queue of errors, ip(7)."""
        try:
            data, controls, flags, where = self.s.recvmsg(99, 500, ERRQUEUE)
        except OSError as e:
            return self.tell('queue', e.errno)
        self.tell('queue', '%d bytes about %s:%d flags %x' % (len(data), *where, flags))
        for level, kind, b in controls:
            print('   ', level, kind, b.hex())


ALL = [(UNREACHABLE, code) for code in range(17)] + [(EXCEEDED, 0), (EXCEEDED, 1), (EXCEEDED, 2), (PROBLEM, 0), (PROBLEM, 1), (PROBLEM, 9), (QUENCH, 0), (5, 1)]
for type, code in ALL:
    title('while connecting', type, code)
    c = Errors('c')
    c.connect(inet(5, '10.7.0.9'))
    p, = packets()
    icmp(p, type, code)
    c.look()
    if code % 2:
        c.queue()
    c.error(), c.error(), c.queue(), c.send(), c.recv(), c.names()
    c.connect(inet(6, '10.7.0.9'))
    c.connect(inet(6, '10.7.0.9'))
    print(' ', len(packets()), 'packets')
    c.close()

title('an error about something else')
c = Errors('c')
c.connect(inet(5, '10.7.0.9'))
p, = packets()
icmp(p[:24] + struct.pack('!I', 7) + p[28:], UNREACHABLE, 1)
c.look()
icmp(p, UNREACHABLE, 1, quote=40)
icmp(p, UNREACHABLE, 3)
c.queue(), c.queue(), c.error()
c.close()

for detailed in 0, 1:
    title('with a connection, IP_RECVERR', detailed)
    c = Errors('c').option(S.IPPROTO_IP, RECVERR, detailed)
    packets()
    c.connect(inet(5, '10.7.0.%d' % (10 + detailed)))
    p, = packets()
    seq = number(p) + 1
    tcp(p, 100, seq, 0x12)
    c.look()
    packets()
    for type, code in (UNREACHABLE, 1), (UNREACHABLE, 3), (UNREACHABLE, 13), (EXCEEDED, 0), (PROBLEM, 0), (QUENCH, 0):
        c.send(b'hello')
        p = packets()[-1]
        icmp(p, type, code)
        c.look(), c.queue(), c.error(), c.error()
        tcp(p, 101, number(p) + 5, 0x10)
    title('smaller packets, please')
    c.option(S.IPPROTO_TCP, S.TCP_NODELAY, 1)
    c.send(b'x' * 1200)
    p = packets()[-1]
    icmp(p, UNREACHABLE, 4, 600)
    c.error(), c.look()
    print(' ', [len(x) for x in packets()], c.s.getsockopt(S.IPPROTO_IP, 14))
    c.reset()
    with S.socket(S.AF_INET, S.SOCK_DGRAM) as s:
        s.connect(('10.7.0.%d' % (10 + detailed), 9))
        print('  route', s.getsockopt(S.IPPROTO_IP, 14))

for detailed in 0, 1:
    for connected in 0, 1:
        for type, code in ALL:
            title('UDP, IP_RECVERR', detailed, 'connected', connected, type, code)
            u = Errors('u', type=S.SOCK_DGRAM).option(S.IPPROTO_IP, RECVERR, detailed)
            to = None if connected else inet(5, '10.7.0.8')
            if connected:
                u.connect(inet(5, '10.7.0.8'))
            u.send(b'abc', to=to)
            icmp(packets(17)[0], type, code, 900, quote=60)
            u.look(), u.recv(), u.queue(), u.error()
            u.send(b'again', to=to)
            packets(17)
            u.close()
