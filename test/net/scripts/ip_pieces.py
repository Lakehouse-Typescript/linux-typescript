"""Packets for IPv4 that arrive in pieces, good and bad, and what is counted."""
import os
import socket as S
import struct
import time

from tun_network import checksum, packets, tun

with open('/proc/sys/net/ipv4/ipfrag_time', 'w') as f:
    f.write('3')
u = S.socket(S.AF_INET, S.SOCK_DGRAM)
u.bind(('0.0.0.0', 7))
u.setblocking(False)
datagram = struct.pack('!HHHH', 5000, 7, 48, 0) + bytes(range(40))
number = 100


def piece(at, more, data, mark=0):
    head = struct.pack('!BBHHHBBH', 0x45, mark, 20 + len(data), number, at // 8 | more << 13, 64, 17, 0) + S.inet_aton('10.7.0.9') + S.inet_aton('10.7.0.1')
    return head[:10] + checksum(head) + head[12:] + data


def counters():
    out = {}
    for name in 'snmp', 'netstat':
        with open('/proc/net/' + name) as f:
            lines = f.read().split('\n')
        for names, values in zip(lines[::2], lines[1::2]):
            kind = names.split(':')[0]
            out.update({kind + k: int(v) for k, v in zip(names.split()[1:], values.split()[1:])})
    return out


def look():
    global last
    for line in sorted('    icmp %d/%d, %d bytes' % (p[20], p[21], len(p)) for p in packets(1)):
        print(line)
    try:
        print('    udp', len(u.recv(999)))
    except BlockingIOError:
        pass
    now = counters()
    print('   ', *['%s+%d' % (k, v - last.get(k, 0)) for k, v in sorted(now.items()) if v != last.get(k, 0) and 'Octets' not in k and 'ECT' not in k])
    last = now


def tell(name, *sent):
    global number
    print('# ' + name)
    for b in sent:
        os.write(tun, b)
    look()
    number += 1


time.sleep(.2)
last = counters()
rest = datagram[24:]


def after(*pieces):
    """What follows a good first piece."""
    return [piece(0, 1, datagram[:24])] + [piece(*p) for p in pieces]


tell('two pieces', *after((24, 0, rest)))
tell('the last first', piece(24, 0, rest), piece(0, 1, datagram[:24]))
tell('nothing in the last', *after((24, 0, b'')))
tell('nothing in one, and then the last', *after((24, 0, b''), (24, 0, rest)))
tell('only nothing', piece(24, 0, b''))
tell('nothing before the first', piece(24, 1, b''), *after((24, 0, rest)))
tell('odd size', piece(0, 1, datagram[:20]))
tell('odd size, and then the rest', piece(0, 1, datagram[:20]), piece(16, 0, datagram[16:]))
tell('less than 8 bytes', piece(0, 1, datagram[:7]))
tell('less than 8 bytes after the first', *after((24, 1, b'1234567')))
tell('beyond the longest packet', *after((65528, 0, b'x' * 16)))
tell('beyond it, and more', piece(65528, 1, b'x' * 16))
tell('a piece twice', *after((0, 1, datagram[:24]), (24, 0, rest)))
tell('a piece within another', *after((8, 1, datagram[8:16]), (24, 0, rest)))
tell('pieces overlap', *after((16, 0, datagram[16:])))
tell('two ends', piece(24, 0, rest), piece(24, 0, rest[:16]))
tell('a piece after the end', piece(24, 0, rest), piece(48, 1, b'x' * 8))
for a, b in (0, 3), (0, 1), (1, 2), (2, 3), (3, 3):
    tell('marks %d and %d' % (a, b), piece(0, 1, datagram[:24], a), piece(24, 0, rest, b))
print('# what never got complete')
time.sleep(3.2)
look()
