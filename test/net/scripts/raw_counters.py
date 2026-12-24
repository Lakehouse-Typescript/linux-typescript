"""What /proc/net/snmp counts for messages that programs write, and what raw sockets refuse."""
import errno
import socket as S


def counters():
    with open('/proc/self/net/snmp') as f:
        lines = [line.split() for line in f]
    return {h[0] + name: int(v) for h, w in zip(lines[::2], lines[1::2]) for name, v in zip(h[1:], w[1:])}


def counted(title, call):
    before = counters()
    result = call()
    after = counters()
    print(title, result, *['%s+%d' % (k, v - before.get(k, 0)) for k, v in after.items() if v != before.get(k, 0)])


def send(protocol, data, to='127.0.0.1', type=S.SOCK_RAW, **options):
    def call():
        with S.socket(S.AF_INET, type, protocol) as s:
            for name, value in options.items():
                s.setsockopt(S.SOL_IP, getattr(S, name), value)
            try:
                return s.sendto(data, (to, 0))
            except OSError as e:
                return errno.errorcode[e.errno]
    return call


for size in 0, 1:
    for protocol in 1, 2, 200:
        counted('protocol %d, %d bytes' % (protocol, size), send(protocol, b'\x08'[:size]))
counted('no route', send(1, b'\x08', '10.1.1.1'))
counted('no permission', send(1, b'\x08', '127.255.255.255'))
print('# messages')
for text in '0800', '0800f7ff', '0000ffff', '63009cff', '0800f7ff0000', '0800f7ff000000', '0300fcff00000000', '63009cff00000000', '63009cfe00000000', \
        '0d00f2ff00000000', '0800b6be41410000', '0000bebe41410000', '0d00f2ff' + '00' * 16:
    counted(text, send(1, bytes.fromhex(text)))
print('# with their header')
HEADER = '4500001c00000000%s%s00007f0000017f000001'
counted('icmp', send(255, bytes.fromhex(HEADER % ('40', '01') + '0800b6be41410000')))
counted('udp', send(255, bytes.fromhex(HEADER % ('40', '11') + '0007000900080000')))
counted('no hops left', send(255, bytes.fromhex(HEADER % ('00', '11') + '0007000900080000')))
counted('too short', send(255, b'\x45'))
print('# hops')
with S.socket(S.AF_INET, S.SOCK_DGRAM) as a, S.socket(S.AF_INET, S.SOCK_DGRAM) as b:
    b.bind(('', 5777))
    b.settimeout(0.05)
    b.setsockopt(S.SOL_IP, S.IP_ADD_MEMBERSHIP, S.inet_aton('224.1.2.3') + S.inet_aton('127.0.0.1'))
    a.setsockopt(S.SOL_IP, S.IP_MULTICAST_IF, S.inet_aton('127.0.0.1'))
    for hops in 1, 0:
        a.setsockopt(S.SOL_IP, S.IP_MULTICAST_TTL, hops)
        a.sendto(b'x', ('224.1.2.3', 5777))
        print('multicast with', hops, b.recv(9))
    b.setsockopt(S.SOL_IP, 21, 100)
    a.sendto(b'x', ('127.0.0.1', 5777))
    print('fewer than wanted', b.recv(9))
