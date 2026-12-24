"""Packets of all kinds, good and bad: what comes back, what sockets receive, and what is counted."""
import os
import socket as S
import struct
import time

from calls import title
from raw_packets import DONT, ICMP, MORE, OTHER, OURS, PEER, UDP, describe, icmp, ip, setting, timeless, udp
from tun_network import tun

for name, v in ('icmp_ratelimit', 0), ('icmp_msgs_per_sec', 100000), ('icmp_msgs_burst', 100000), ('ipfrag_time', 1), ('conf/tun0/igmpv3_unsolicited_report_interval', 1):
    setting(name, v)


def counters():
    out = {}
    for name in 'snmp', 'netstat':
        with open('/proc/net/' + name) as f:
            lines = f.read().split('\n')
        for names, values in zip(lines[::2], lines[1::2]):
            kind = names.split()[0]
            for k, v in zip(names.split()[1:], values.split()[1:]):
                out[kind + k] = int(v)
    return out


u = S.socket(S.AF_INET, S.SOCK_DGRAM)
u.bind(('0.0.0.0', 4000))
raw = S.socket(S.AF_INET, S.SOCK_RAW, OTHER)
pings = S.socket(S.AF_INET, S.SOCK_RAW, ICMP)
for s in u, raw, pings:
    s.setblocking(False)
for option in 8, 12, 13, 6, 7:
    # IP_PKTINFO, IP_RECVTTL, IP_RECVTOS, IP_RECVOPTS, IP_RETOPTS
    u.setsockopt(0, option, 1)
last = counters()


def look(tired=False):
    """What happened since the last time."""
    global last
    answers = []
    while True:
        try:
            answers.append(describe(os.read(tun, 70000)))
        except BlockingIOError:
            break
    # Timers that fire at about the same time have no order.
    for a in sorted(answers) if tired else answers:
        print('    >', a)
    for name, s in ('udp', u), ('raw', raw), ('icmp', pings):
        while True:
            try:
                b, controls, flags, (a, port) = s.recvmsg(70000, 500)
            except BlockingIOError:
                break
            if s is not u and b[0] != 0x45:
                # The checksum of the header may be from before our stop was noted in the options.
                b = b[:10] + b'\0\0' + b[12:]
            # The length and the offset of a packet in a raw socket are those of the wire.
            text = repr(b[:20]) if s is u else '%s %s' % (b[:24].hex(), b[24:44].hex())
            print('   ', name, 'got', len(b), 'bytes', text, 'from', a, port, ' '.join('%d:%s' % (kind, timeless(v).hex()) for _, kind, v in controls))
    now = counters()
    print('    counted', ' '.join('%s %+d' % (k, now[k] - last.get(k, 0)) for k in now if now[k] != last.get(k, 0)))
    last = now


def case(name, *packets):
    print('  ' + name)
    for p in packets:
        try:
            os.write(tun, p)
        except OSError as e:
            print('    refused', e.errno)
    look()


title('headers')
case('good', ip(UDP, udp()))
case('nothing', b'')
case('10 bytes', ip(UDP, udp())[:10])
case('19 bytes', ip(UDP, udp())[:19])
case('version 5', ip(UDP, udp(), version=5))
case('header of 16 bytes', ip(UDP, udp(), size=4))
case('header longer than the packet', ip(UDP, udp(), size=15))
case('total length of 19', ip(UDP, udp(), total=19))
case('total length too long', ip(UDP, udp(), total=100))
case('padding', ip(UDP, udp()) + b'padding')
case('total length shorter than UDP', ip(UDP, udp(), total=30))
case('bad checksum', ip(UDP, udp(), bad=True))
case('ttl 0', ip(UDP, udp(), ttl=0))
case('ttl 1', ip(UDP, udp(), ttl=1))
case('tos b9', ip(UDP, udp(), tos=0xb9))
case('reserved flag', ip(UDP, udp(), frag=0x8000))
case('no body', ip(UDP))
case('unknown protocol', ip(200, b'12345678' * 80))
case('raw protocol', ip(OTHER, b'12345678'))
case('unknown protocol, broadcast', ip(200, b'12345678', dst='10.7.0.255'))

title('addresses')
for src in '10.7.0.1', '0.0.0.0', '255.255.255.255', '10.7.0.255', '224.0.0.1', '127.0.0.1', '240.0.0.1', '10.7.0.0', '192.168.77.1', '10.7.0.77':
    case('from ' + src, ip(UDP, udp(src=src), src=src))
for dst in '10.7.0.9', '10.7.0.77', '192.168.77.1', '0.0.0.0', '255.255.255.255', '10.7.0.255', '10.7.0.0', '127.0.0.1', '224.0.0.1', '224.0.0.5', '239.1.2.3', '240.0.0.1':
    case('to ' + dst, ip(UDP, udp(dst=dst), dst=dst))
for dst in '255.255.255.255', '10.7.0.255', '224.0.0.1':
    case('to %s, closed port' % dst, ip(UDP, udp(dst=dst, port=9), dst=dst))
group = S.inet_aton('239.1.2.3') + S.inet_aton(OURS)
u.setsockopt(0, S.IP_ADD_MEMBERSHIP, group), time.sleep(.05), look()
case('to a group we joined', ip(UDP, udp(dst='239.1.2.3'), dst='239.1.2.3'))
case('echo to a group we joined', ip(ICMP, icmp(8), dst='239.1.2.3'))
setting('icmp_echo_ignore_broadcasts', 0)
case('echo to a group we joined, allowed', ip(ICMP, icmp(8), dst='239.1.2.3'))
setting('icmp_echo_ignore_broadcasts', 1)
u.setsockopt(0, S.IP_DROP_MEMBERSHIP, group), time.sleep(.05), look()
case('from 0.0.0.0 to everybody', ip(UDP, udp(src='0.0.0.0', dst='255.255.255.255'), src='0.0.0.0', dst='255.255.255.255'))

title('options')
stamp = bytes([68, 12, 5, 0]) + bytes(8)
for name, o in {
    'nothing': b'\1\1\1', 'end': b'\0\0\0\0', 'unknown': bytes([99, 4, 1, 2]), 'unknown, copied': bytes([0x9e, 4, 1, 2]), 'length 0': bytes([99, 0, 1, 1]), 'length 1': bytes([99, 1, 1, 1]), 'too long': bytes([99, 9, 1, 1]),
    'record route': bytes([7, 11, 4]) + bytes(8), 'record route, full': bytes([7, 7, 8]) + bytes(4), 'record route, pointer 3': bytes([7, 7, 3]) + bytes(4), 'record route, room for half': bytes([7, 7, 6]) + bytes(4), 'record route, length 2': bytes([7, 2, 1, 1]), 'record route twice': bytes([7, 7, 4, 0, 0, 0, 0]) * 2,
    'time stamp': stamp, 'time stamp and address': bytes([68, 12, 5, 1]) + bytes(8), 'time stamp of us': bytes([68, 12, 5, 3]) + S.inet_aton(OURS) + bytes(4), 'time stamp of others': bytes([68, 12, 5, 3]) + S.inet_aton(PEER) + bytes(4), 'time stamp, full': bytes([68, 8, 9, 0]) + bytes(4), 'time stamp, overflow': bytes([68, 8, 9, 0xf0]) + bytes(4), 'time stamp, pointer 4': bytes([68, 8, 4, 0]) + bytes(4), 'time stamp, flag 2': bytes([68, 8, 5, 2]) + bytes(4), 'time stamp, length 3': bytes([68, 3, 5, 0]),
    'router alert': bytes([148, 4, 0, 0]), 'router alert, length 3': bytes([148, 3, 0, 0]), 'security': bytes([130, 11]) + bytes(9), 'CIPSO': bytes([134, 6, 0, 0, 0, 1]), 'stream': bytes([136, 4, 0, 1]),
    'loose route, used up': bytes([131, 7, 8]) + S.inet_aton(PEER), 'loose route': bytes([131, 7, 4]) + S.inet_aton('10.7.0.77'), 'strict route': bytes([137, 7, 4]) + S.inet_aton('10.7.0.77'), 'loose route, length 6': bytes([131, 6, 4, 1, 1, 1]), 'both routes': bytes([131, 7, 8]) + S.inet_aton(PEER) + bytes([137, 7, 8]) + S.inet_aton(PEER),
}.items():
    case(name, ip(UDP, udp(), options=o))
    # A raw socket shows the checksum of the header, which depends on the time.
    if 'stamp' not in name:
        case(name + ', echo', ip(ICMP, icmp(8), options=o))
setting('conf/all/accept_source_route', 1), setting('conf/tun0/accept_source_route', 1)
case('loose route allowed, used up', ip(UDP, udp(), options=bytes([131, 7, 8]) + S.inet_aton(PEER)))
case('echo, loose route allowed, used up', ip(ICMP, icmp(8), options=bytes([131, 11, 12]) + S.inet_aton('10.7.0.3') + S.inet_aton('10.7.0.4')))
case('loose route allowed', ip(UDP, udp(), options=bytes([131, 7, 4]) + S.inet_aton('10.7.0.77')))

title('UDP')
case('empty', ip(UDP, udp(b'')))
case('7 bytes', ip(UDP, udp(b'')[:7]))
case('length 7', ip(UDP, udp(length=7)))
case('length 0', ip(UDP, udp(length=0)))
case('length too long', ip(UDP, udp(length=100)))
case('length shorter than the packet', ip(UDP, udp(b'data' + b'rest', length=12)))
case('length shorter, no checksum', ip(UDP, udp(b'data' + b'rest', length=12, none=True)))
case('bad checksum', ip(UDP, udp(bad=True)))
case('no checksum', ip(UDP, udp(none=True)))
case('closed port', ip(UDP, udp(port=9)))
case('closed port, bad checksum', ip(UDP, udp(port=9, bad=True)))
case('closed port, long', ip(UDP, udp(b'x' * 1200, port=9)))
case('port 0', ip(UDP, udp(port=0)))

title('ICMP')
for type in range(20):
    case('type %d' % type, ip(ICMP, icmp(type)))
case('type 250', ip(ICMP, icmp(250)))
case('echo, code 5', ip(ICMP, icmp(8, 5)))
case('echo, bad checksum', ip(ICMP, icmp(8, bad=True)))
case('echo, long', ip(ICMP, icmp(8, 0, b'\0\1\0\2' + b'x' * 1400)))
case('echo, tos and ttl', ip(ICMP, icmp(8), tos=0xb9, ttl=3))
case('echo, nothing else', ip(ICMP, icmp(8, 0, b'')))
case('echo, 5 bytes', ip(ICMP, icmp(8, 0, b'1')))
case('echo, 7 bytes in all', ip(ICMP, icmp(8, 0, b'123')))
case('echo, DF', ip(ICMP, icmp(8), frag=DONT))
for dst in '10.7.0.255', '224.0.0.1', '127.0.0.1':
    case('echo to ' + dst, ip(ICMP, icmp(8), dst=dst))
setting('icmp_echo_ignore_broadcasts', 0)
for dst in '10.7.0.255', '224.0.0.1':
    case('echo to %s, allowed' % dst, ip(ICMP, icmp(8), dst=dst))
case('an answer to nothing', ip(ICMP, icmp(0)))
about = ip(UDP, udp(src=OURS, dst=PEER), src=OURS, dst=PEER)
case('unreachable about nothing of ours', ip(ICMP, icmp(3, 3, bytes(4) + about)))
case('unreachable, short', ip(ICMP, icmp(3, 3, bytes(4) + about[:27])))
case('unreachable, very short', ip(ICMP, icmp(3, 3, bytes(4) + about[:19])))
case('unreachable from somebody else', ip(ICMP, icmp(3, 3, bytes(4) + ip(UDP, udp(), src=PEER, dst=OURS))))
case('exceeded', ip(ICMP, icmp(11, 0, bytes(4) + about)))
case('redirect', ip(ICMP, icmp(5, 1, S.inet_aton('10.7.0.3') + about)))
case('time request without a time', ip(ICMP, icmp(13, 0, b'\0\1\0\2')))
case('time request to everybody', ip(ICMP, icmp(13), dst='10.7.0.255'))
setting('icmp_echo_ignore_broadcasts', 1)
case('time request to everybody, ignored', ip(ICMP, icmp(13), dst='10.7.0.255'))
setting('icmp_echo_ignore_all', 1)
case('echo, ignored', ip(ICMP, icmp(8)))
setting('icmp_echo_ignore_all', 0)

title('ICMP about packets of ours')
mine = S.socket(S.AF_INET, S.SOCK_DGRAM)
mine.setblocking(False)
mine.bind((OURS, 5000))
listener = S.socket(S.AF_INET, S.SOCK_STREAM)
listener.bind((OURS, 5000))
listener.listen()


def tcp(src=5000, dst=4000):
    return struct.pack('!HHIIBBHHH', src, dst, 1, 0, 0x50, 2, 1000, 0, 0)


def errno_of(s):
    print('    socket has', s.getsockopt(S.SOL_SOCKET, S.SO_ERROR))


for connected in False, True:
    if connected:
        mine.connect((PEER, 4000))
    for type, code in (3, 0), (3, 1), (3, 2), (3, 3), (3, 4), (3, 5), (3, 13), (3, 15), (3, 16), (4, 0), (5, 1), (5, 4), (11, 0), (11, 1), (11, 2), (12, 0), (12, 1):
        case('type %d code %d%s' % (type, code, ', connected' if connected else ''), ip(ICMP, icmp(type, code, b'\5\0\2\100' + about)))
        errno_of(mine)
for name, proto, body in ('TCP listener', 6, tcp()), ('TCP nobody', 6, tcp(5001)), ('UDP other peer', UDP, udp(port=4001)), ('ICMP', ICMP, icmp(8)), ('raw protocol', OTHER, b'12345678'), ('unknown protocol', 200, b'12345678'), ('IGMP', 2, b'12345678'):
    case('unreachable, ' + name, ip(ICMP, icmp(3, 3, bytes(4) + ip(proto, body, src=OURS, dst=PEER))))
    errno_of(mine), errno_of(raw), errno_of(pings), errno_of(listener)
for size in 27, 28, 32:
    case('unreachable, %d bytes' % size, ip(ICMP, icmp(3, 3, bytes(4) + about[:size])))
    errno_of(mine)
case('unreachable, second fragment', ip(ICMP, icmp(3, 3, bytes(4) + ip(UDP, udp(src=OURS, dst=PEER), src=OURS, dst=PEER, frag=2))))
errno_of(mine)
case('unreachable, header of 16 bytes', ip(ICMP, icmp(3, 3, bytes(4) + ip(UDP, udp(src=OURS, dst=PEER), src=OURS, dst=PEER, size=4))))
errno_of(mine)
case('unreachable, sent to everybody', ip(ICMP, icmp(3, 3, bytes(4) + about), dst='10.7.0.255'))
errno_of(mine)
mine.close(), listener.close()

title('fragments')
whole = udp(b'0123456789abcdefghijklmnopqrstuv')


def piece(start, end, more=True, id=100, data=whole, **k):
    return ip(k.pop('proto', UDP), data[start:end], id=id, frag=start // 8 | (MORE if more else 0), **k)


case('in order', piece(0, 16), piece(16, 32), piece(32, 40, False))
case('backwards', piece(32, 40, False), piece(16, 32), piece(0, 16))
case('twice', piece(0, 16), piece(0, 16), piece(16, 40, False))
case('overlap', piece(0, 24), piece(16, 40, False))
case('overlap from the left', piece(16, 40, False), piece(0, 24))
case('last one twice', piece(16, 40, False), piece(16, 40, False), piece(0, 16))
case('the end moves back', piece(16, 40, False), piece(16, 32, False), piece(0, 16))
case('something behind the end', piece(16, 32, False), piece(32, 40), piece(0, 16))
case('odd length', piece(0, 15), piece(16, 40, False))
case('empty', piece(0, 0), piece(0, 16), piece(16, 40, False))
case('with DF', ip(UDP, whole[:16], id=101, frag=MORE | DONT), ip(UDP, whole[16:], id=101, frag=2 | DONT))
for i in range(16):
    case('tos %d and %d' % (i >> 2, i & 3), piece(0, 16, id=200 + i, tos=i >> 2), piece(16, 40, False, id=200 + i, tos=0xb8 | i & 3))
case('options in the first', piece(0, 16, id=104, options=bytes([99, 4, 1, 2])), piece(16, 40, False, id=104))
case('other source', piece(0, 16, id=105), piece(16, 40, False, id=105, src='10.7.0.10'))
case('other protocol', piece(0, 16, id=106), piece(16, 40, False, id=106, proto=OTHER))
case('odd length alone', piece(0, 15, id=112))
case('empty alone', piece(0, 0, id=113))
case('beyond 65535', ip(UDP, bytes(800), id=107, frag=0x1fff))
echo = icmp(8, 0, b'\0\1\0\2' + bytes(range(256)) * 8)
case('echo of 2000 bytes', piece(0, 1400, id=108, data=echo, proto=ICMP), piece(1400, len(echo), False, id=108, data=echo, proto=ICMP))
case('the first one alone', piece(0, 16, id=110))
case('the last one alone', piece(16, 40, False, id=111))
time.sleep(1.3)
print('  what is given up after a second')
look(True)

title('routing for others')
setting('ip_forward', 1)
case('through the same device', ip(UDP, udp(dst='10.7.0.77'), dst='10.7.0.77'))
for n in 'all', 'tun0':
    setting('conf/%s/send_redirects' % n, 0)
case('back to where it came from', ip(UDP, udp(dst=PEER), dst=PEER))
for _ in range(6):
    case('no route', ip(UDP, udp(src='10.7.0.30', dst='192.168.1.1'), src='10.7.0.30', dst='192.168.1.1'))
case('ttl 1', ip(UDP, udp(dst='10.7.0.77'), dst='10.7.0.77', ttl=1))
case('ttl 2', ip(UDP, udp(dst='10.7.0.77'), dst='10.7.0.77', ttl=2))
for dst in '224.0.0.5', '255.255.255.255', '10.7.0.255', '127.0.0.5', '0.0.0.0', '240.0.0.1':
    case('to ' + dst, ip(UDP, udp(dst=dst), dst=dst))
case('from a stranger', ip(UDP, udp(src='192.168.1.1', dst='10.7.0.77'), src='192.168.1.1', dst='10.7.0.77'))
case('record route', ip(UDP, udp(dst='10.7.0.77'), dst='10.7.0.77', options=bytes([7, 11, 4]) + bytes(8)))
case('unknown option', ip(UDP, udp(dst='10.7.0.77'), dst='10.7.0.77', options=bytes([99, 4, 1, 2])))
case('loose route', ip(UDP, udp(), options=bytes([131, 7, 4]) + S.inet_aton('10.7.0.77')))
case('loose route to us, then on', ip(UDP, udp(dst=OURS), options=bytes([131, 11, 4]) + S.inet_aton('10.7.0.77') + S.inet_aton('10.7.0.78')))
case('strict route', ip(UDP, udp(), options=bytes([137, 7, 4]) + S.inet_aton('10.7.0.77')))
case('unreachable error for somebody else', ip(ICMP, icmp(3, 3, bytes(4) + about), dst='10.7.0.77', ttl=1))
case('echo for somebody else, ttl 1', ip(ICMP, icmp(8), dst='10.7.0.77', ttl=1))
case('second fragment, ttl 1', piece(16, 40, False, id=120, dst='10.7.0.77', ttl=1))
