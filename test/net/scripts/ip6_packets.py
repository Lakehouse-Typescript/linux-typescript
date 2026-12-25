"""IPv6 packets of all kinds, good and bad: what comes back, what sockets receive, and what is counted."""
import errno
import fcntl
import os
import socket as S
import struct
import time

from tun_network import checksum

TCP, UDP, ICMP6, ROUTING, FRAGMENT, NOTHING, OPTIONS, OTHER = 6, 17, 58, 43, 44, 59, 60, 200
ERROR, TOO_BIG, LATE, WRONG, ECHO = 1, 2, 3, 4, 128
OURS, PEER, FAR = '2001:db8:1::1', '2001:db8:1::2', '2001:db8:2::2'
LOCAL = 'fe80::10'


def setting(name, v):
    with open('/proc/sys/net/' + name, 'w') as f:
        f.write(str(v))


def to6(a):
    return S.inet_pton(S.AF_INET6, a)


def to_text(b):
    return S.inet_ntop(S.AF_INET6, b)


u = S.socket(S.AF_INET6, S.SOCK_DGRAM)


def tun(name, address):
    f = os.open('/dev/net/tun', os.O_RDWR)
    fcntl.ioctl(f, 0x400454ca, struct.pack('16sH22x', name.encode(), 0x1001))
    os.set_blocking(f, False)
    for k, v in ('accept_ra', 0), ('mldv2_unsolicited_report_interval', 1):
        setting('ipv6/conf/%s/%s' % (name, k), v)
    fcntl.ioctl(u, 0x8914, struct.pack('16sH14x', name.encode(), 0x1041))
    fcntl.ioctl(u, 0x8916, to6(address) + struct.pack('II', 64, S.if_nametoindex(name)))
    return f


setting('ipv6/conf/all/forwarding', 1)
near, far = tun('t0', OURS), tun('t1', '2001:db8:2::1')
for name, v in ('ipv6/icmp/ratelimit', 0), ('ipv6/ip6frag_time', 4), ('ipv4/icmp_msgs_per_sec', 100000), ('ipv4/icmp_msgs_burst', 100000):
    setting(name, v)
netlink = S.socket(S.AF_NETLINK, S.SOCK_RAW, 0)
for kind, to in (6, '2001:db8:b::'), (7, '2001:db8:c::'), (8, '2001:db8:d::'):
    # Routes that lead nowhere: blackhole, unreachable, prohibit.
    netlink.send(struct.pack('IHHII8BI', 48, 24, 0x605, 1, 0, 10, 48, 0, 0, 254, 4, 0, kind, 0) + struct.pack('HH', 20, 1) + to6(to))
    assert struct.unpack_from('i', netlink.recv(999), 16)[0] == 0

for option in 26, 49, 51, 66, 56, 58, 53:
    # IPV6_V6ONLY, then what came with a datagram: address, hop limit, class, routing header, options.
    u.setsockopt(S.IPPROTO_IPV6, option, 1)
u.bind(('::', 7))
u.setsockopt(S.IPPROTO_IPV6, 20, to6('ff02::1234') + struct.pack('i', S.if_nametoindex('t0')))
listener = S.socket(S.AF_INET6, S.SOCK_STREAM)
listener.bind(('::', 80))
listener.listen(9)
raw = S.socket(S.AF_INET6, S.SOCK_RAW, OTHER)
for s in u, raw, listener:
    s.setblocking(False)


# -- Making packets.

def ip6(next, body, src=PEER, dst=OURS, hops=64, flow=0):
    return struct.pack('!IHBB', 6 << 28 | flow, len(body), next, hops) + to6(src) + to6(dst) + body


def summed(next, at, body, src, dst):
    sum = checksum(to6(src) + to6(dst) + struct.pack('!II', len(body), next) + body)
    return body[:at] + sum + body[at + 2:]


def udp(data=b'data', src=PEER, dst=OURS, port=7, length=None, sum=None):
    b = summed(UDP, 6, struct.pack('!HHHH', 5000, port, 8 + len(data), 0) + data, src, dst)
    return b[:4] + (b[4:6] if length is None else struct.pack('!H', length)) + (b[6:8] if sum is None else sum) + data


def tcp(flags, src=PEER, dst=OURS, port=99, seq=1000):
    return summed(TCP, 16, struct.pack('!HHIIBBHHH', 5000, port, seq, 0, 0x50, flags, 1000, 0, 0), src, dst)


def icmp6(type, code=0, body=b'\0' * 4, src=PEER, dst=OURS):
    return summed(ICMP6, 2, struct.pack('!BBH', type, code, 0) + body, src, dst)


def header(next, options=b''):
    """A header of options, filled up to a multiple of eight bytes."""
    n = -(len(options) + 2) % 8
    options += b'' if n == 0 else b'\0' if n == 1 else bytes([1, n - 2]) + b'\0' * (n - 2)
    return bytes([next, (len(options) + 2) // 8 - 1]) + options


def option(type, data=b''):
    return bytes([type, len(data)]) + data


def routing(next, type, left, stops=(PEER,)):
    return bytes([next, 2 * len(stops), type, left, 0, 0, 0, 0]) + b''.join(map(to6, stops))


number = 100


def piece(next, at, more, data, **rest):
    return ip6(FRAGMENT, struct.pack('!BBHI', next, 0, at | more, number) + data, **rest)


# -- Looking at what happens.

NAMES = {1: 'unreachable', 2: 'too big', 3: 'time exceeded', 4: 'parameter problem', 128: 'echo', 129: 'echo reply'}


def describe(b, ours):
    flow, length, next, hops = struct.unpack_from('!IHBB', b)
    # The link-local address of a tun device is a random one, and so are the labels that the kernel chooses.
    words = ['%s to %s' % ('fe80::..' if ours and b[8] == 0xfe else to_text(b[8:24]), to_text(b[24:40])), 'hops %d' % hops, 'length %d' % length]
    if flow >> 20 & 255:
        words.append('class %x' % (flow >> 20 & 255))
    if flow & 0xfffff:
        words.append('labelled' if ours else 'label %x' % (flow & 0xfffff))
    body = b[40:]
    while next in (0, ROUTING, FRAGMENT, OPTIONS):
        n = 8 if next == FRAGMENT else (body[1] + 1) * 8
        words.append('header %d %s' % (next, body[2:4 if next == FRAGMENT else n].hex()))
        next, body = body[0], body[n:]
    if next == ICMP6:
        words.append('%s/%d' % (NAMES.get(body[0], body[0]), body[1]))
        if checksum(b[8:40] + struct.pack('!II', len(body), next) + body) != b'\0\0':
            words.append('WRONG SUM')
        words.append(str(struct.unpack_from('!I', body, 4)[0]) + ' about %d bytes' % (len(body) - 8) if body[0] < 128 else body[4:20].hex())
    elif next == TCP:
        words.append('tcp flags %x' % body[13])
    else:
        words.append('protocol %d %s' % (next, body[:24].hex()))
    return ', '.join(words)


def counters():
    out = {}
    with open('/proc/net/snmp6') as f:
        for line in f:
            k, v = line.split()
            out[k] = int(v)
    for name in 'snmp', 'netstat':
        with open('/proc/net/' + name) as f:
            lines = f.read().split('\n')
        for names, values in zip(lines[::2], lines[1::2]):
            kind = names.split(':')[0]
            if kind in ('Tcp', 'TcpExt'):
                out.update({kind + k: int(v) for k, v in zip(names.split()[1:], values.split()[1:])})
    return out


def received(s, name):
    while True:
        try:
            data, control, flags, sender = s.recvmsg(70000, 3000)
        except BlockingIOError:
            return
        except OSError as e:
            print('   ', name, errno.errorcode[e.errno])
            continue
        # The address that it was sent to is followed by the number of a device.
        words = ['%d: %s' % (type, to_text(b[:16]) if type == 50 else b.hex()) for level, type, b in control if b.strip(b'\0') or type == 52]
        print('   ', name, len(data), data[:12], 'from', sender[0].split('%')[0], ', '.join(words))


def packets(f):
    out = []
    while True:
        try:
            b = os.read(f, 70000)
        except BlockingIOError:
            return out
        # Reports about groups come when they like.
        if b[0] >> 4 == 6 and b[40:48] != b'\x3a\0\5\2\0\0\1\0':
            out.append(b)


def look():
    """What happened since the last time."""
    global last
    for name, f in ('back', near), ('onwards', far):
        for b in packets(f):
            print('   ', name, describe(b, name == 'back'))
    received(u, 'udp')
    received(raw, 'raw')
    now = counters()
    new = {k: v - last.get(k, 0) for k, v in now.items() if 'Octets' not in k and 'NoECT' not in k}
    reports = new.pop('Icmp6OutMLDv2Reports')
    for k in 'Icmp6OutType143', 'Icmp6OutMsgs', 'Ip6OutRequests', 'Ip6OutTransmits', 'Ip6OutMcastPkts':
        if reports:
            new[k] -= reports
    print('   ', *['%s+%d' % (k, new[k]) for k in sorted(new) if new[k]])
    last = now


def tell(name, *sent):
    print('# ' + name)
    for b in sent:
        try:
            os.write(near, b)
        except OSError as e:
            print('    refused', errno.errorcode[e.errno])
    look()


def new():
    global number
    number += 1


time.sleep(2.5)
packets(near), packets(far)
last = counters()

# -- The header itself.
plain = ip6(UDP, udp())
tell('plain', plain)
for v in 4, 5, 0, 7:
    tell('version %d' % v, bytes([v << 4]) + plain[1:])
tell('class and label', ip6(UDP, udp(), flow=0xb812345))
tell('longer than it is', plain[:4] + struct.pack('!H', 13) + plain[6:])
tell('followed by padding', plain + b'\0' * 20)
tell('length 0', plain[:4] + b'\0\0' + plain[6:])
for n in 1, 8, 39, 40:
    tell('only %d bytes' % n, plain[:n])
for hops in 0, 1, 255:
    tell('hops %d' % hops, ip6(UDP, udp(), hops=hops))
for a in ('::', '::1', 'ff02::1', 'ff0e::1', OURS, '::ffff:10.0.0.1', '::10.0.0.1', 'fe80::77', 'fec0::1', 'fc00::1', '2002:a00:1::1', '2001:db8:2::9',
          '2001:db8:77::1'):
    tell('from ' + a, ip6(UDP, udp(src=a), src=a))
for a in ('::', '::1', 'ff00::1', 'ff01::1', 'ff02::1', 'ff02::2', 'ff02::5', 'ff02::1:ff00:1', 'ff02::1:ff00:99', 'ff02::1234', 'ff05::2', 'ff0e::1',
          'ff12::1', '::ffff:10.0.0.1', '2001:db8:1::', '2001:db8:1::9', 'fe80::', '2001:db8:2::1'):
    tell('to ' + a, ip6(UDP, udp(dst=a), dst=a))

# -- What it carries.
tell('udp to nobody', ip6(UDP, udp(port=99)))
tell('udp to nobody in a group', ip6(UDP, udp(port=99, dst='ff02::1'), dst='ff02::1'))
tell('udp without a checksum', ip6(UDP, udp(sum=b'\0\0')))
tell('udp with a wrong one', ip6(UDP, udp(sum=b'ab')))
tell('udp with a wrong one to nobody', ip6(UDP, udp(port=99, sum=b'ab')))
for n in 0, 7, 8, 10, 13, 100:
    tell('udp length %d of 12' % n, ip6(UDP, udp(length=n)))
tell('udp header cut', ip6(UDP, udp()[:6]))
tell('udp without data', ip6(UDP, udp(b'')))
for flags in 0, 1, 2, 4, 16, 18, 20:
    tell('tcp to nobody, flags %x' % flags, ip6(TCP, tcp(flags)))
tell('tcp with a class', ip6(TCP, tcp(16), flow=0xab00000))
tell('tcp checksum wrong', ip6(TCP, tcp(2)[:-4] + b'abcd'))
tell('tcp header cut', ip6(TCP, tcp(2)[:12]))
tell('tcp header too short', ip6(TCP, summed(TCP, 16, tcp(2)[:12] + b'\x40' + tcp(2)[13:16] + b'\0\0\0\0', PEER, OURS)))
for a in PEER, '::', '::ffff:10.0.0.1', 'fc00::1', '::1', 'ff02::1', OURS:
    tell('tcp connection from ' + a, ip6(TCP, tcp(2, src=a, port=80), src=a), ip6(TCP, tcp(4, src=a, port=80, seq=1001), src=a))
for a in 'ff02::1', '2001:db8:1::', '::ffff:10.0.0.1':
    for flags in 2, 16:
        tell('tcp to %s, flags %x' % (a, flags), ip6(TCP, tcp(flags, dst=a, port=80), dst=a))
tell('raw', ip6(OTHER, b'x' * 20))
for n in 201, 253, 255, 4, 41, 47, 50, 51, 132, 135, 1, 2:
    tell('protocol %d' % n, ip6(n, b'\x60' + b'\0' * 39))
tell('protocol 201 to a group', ip6(201, b'x' * 20, dst='ff02::1'))
tell('protocol 201 without data', ip6(201, b''))
tell('nothing', ip6(NOTHING, b''))
tell('nothing, with data', ip6(NOTHING, b'x' * 20))

# -- ICMP.
ping = struct.pack('!HH', 9, 1) + b'ping'
tell('echo', ip6(ICMP6, icmp6(ECHO, 0, ping)))
tell('echo code 5', ip6(ICMP6, icmp6(ECHO, 5, ping)))
tell('echo without data', ip6(ICMP6, icmp6(ECHO, 0, b'')))
tell('echo with a class', ip6(ICMP6, icmp6(ECHO, 0, ping), flow=0xab54321))
tell('echo with a wrong checksum', ip6(ICMP6, icmp6(ECHO, 0, ping)[:-1] + b'X'))
for n in 1, 3:
    tell('icmp of %d bytes' % n, ip6(ICMP6, b'\x80\0\0'[:n]))
for a in 'ff02::1', 'ff02::2', '2001:db8:1::', 'ff01::1', 'ff05::1':
    tell('echo to ' + a, ip6(ICMP6, icmp6(ECHO, 0, ping, dst=a), dst=a))
for a in '::', 'ff02::1', '2001:db8:77::1':
    tell('echo from ' + a, ip6(ICMP6, icmp6(ECHO, 0, ping, src=a), src=a))
quoted = ip6(UDP, struct.pack('!HHHH', 7, 5000, 12, 0) + b'data', src=OURS, dst=PEER)
u.setsockopt(S.IPPROTO_IPV6, 25, 1)  # IPV6_RECVERR
for type, codes in (1, (0, 1, 3, 4, 5, 6, 7, 8, 20)), (2, (0, 1)), (3, (0, 1, 2)), (4, (0, 1, 2, 3, 4)), (0, (0,)), (5, (0,)), (100, (0,)), (127, (0,)):
    for code in codes:
        tell('error %d/%d' % (type, code), ip6(ICMP6, icmp6(type, code, struct.pack('!I', 1300 if type == TOO_BIG else 6) + quoted)))
        while True:
            try:
                data, control, flags, sender = u.recvmsg(200, 300, S.MSG_ERRQUEUE)
            except BlockingIOError:
                break
            print('    report', *[b[:16].hex() for level, what, b in control if what == 25])
for mtu in 0, 100, 100000:
    tell('too big for %d' % mtu, ip6(ICMP6, icmp6(TOO_BIG, 0, struct.pack('!I', mtu) + quoted)))
for n in 0, 20, 40, 44:
    tell('error that quotes %d bytes' % n, ip6(ICMP6, icmp6(ERROR, 4, b'\0' * 4 + quoted[:n])))
tell('error to a group', ip6(ICMP6, icmp6(ERROR, 4, b'\0' * 4 + quoted, dst='ff02::1'), dst='ff02::1'))
tell('error with a wrong checksum', ip6(ICMP6, icmp6(ERROR, 4, b'\0' * 4 + quoted)[:-1] + b'?'))
u.setsockopt(S.IPPROTO_IPV6, 25, 0)
while u.getsockopt(S.SOL_SOCKET, S.SO_ERROR):
    pass
for type in 99, 126, 130, 131, 132, 133, 134, 137, 138, 139, 140, 144, 151, 199, 255:
    tell('type %d' % type, ip6(ICMP6, icmp6(type, 0, b'\0' * 20)))

# -- Options.
choices = [
    ('no options', b''), ('filled with something', b'\1\4\0\0\1\0'), ('six of one byte', b'\0' * 6), ('much filling', bytes([1, 12]) + b'\0' * 12),
    ('home address', b'\1\2\0\0' + option(201, to6('2001:db8:1::77'))), ('home address, short', option(201, b'abcd')),
    ('alert', option(5, b'\0\0')), ('alert of 3 bytes', option(5, b'\0\0\0')), ('jumbo', option(0xc2, struct.pack('!I', 70000))),
    ('small jumbo', option(0xc2, struct.pack('!I', 100))), ('label', option(7, b'\0' * 10)), ('tunnel limit', option(4, b'\4')),
    ('measurement', option(0x31, b'\0' * 4)),
] + [('unknown option %x' % n, option(n, b'ab')) for n in (0x1e, 0x5e, 0x9e, 0xde)]
for next, where in (0, 'hop'), (OPTIONS, 'destination'):
    for name, options in choices:
        tell('%s: %s' % (where, name), ip6(next, header(UDP, options) + udp()))
    for n in 0x5e, 0x9e, 0xde:
        tell('%s: unknown option %x to a group' % (where, n), ip6(next, header(UDP, option(n, b'ab')) + udp(dst='ff02::1'), dst='ff02::1'))
    tell(where + ': option longer than the header', ip6(next, bytes([UDP, 0, 0x1e, 20, 0, 0, 0, 0]) + udp()))
    tell(where + ': option without a length', ip6(next, bytes([UDP, 0, 1, 3, 0, 0, 0, 0x1e]) + udp()))
    tell(where + ': header longer than the packet', ip6(next, bytes([UDP, 9, 1, 4, 0, 0, 0, 0]) + udp()))
    tell(where + ': header cut', ip6(next, b'\x11\0\1'))
    tell(where + ': nothing after it', ip6(next, header(UDP)))
    tell(where + ': unknown protocol after it', ip6(next, header(201) + b'x' * 10))
    tell(where + ': nobody at the port after it', ip6(next, header(UDP) + udp(port=99)))
tell('hop after destination', ip6(OPTIONS, header(0) + header(UDP) + udp()))
tell('hop after hop', ip6(0, header(0) + header(UDP) + udp()))
tell('hop and two destinations', ip6(0, header(OPTIONS) + header(OPTIONS) + header(UDP) + udp()))
tell('twelve destinations', ip6(OPTIONS, header(OPTIONS) * 11 + header(UDP) + udp()))
for n in 8, 9:
    tell('%d unknown options' % n, ip6(OPTIONS, header(UDP, option(0x1e) * n) + udp()))

# -- Routing headers.
for type in 0, 1, 2, 3, 4, 200:
    for left in 0, 1:
        tell('routing type %d, %d left' % (type, left), ip6(ROUTING, routing(UDP, type, left) + udp()))
tell('routing, more left than there are', ip6(ROUTING, routing(UDP, 0, 5) + udp()))
tell('routing header cut', ip6(ROUTING, b'\x11\0\0'))
tell('routing header longer than the packet', ip6(ROUTING, bytes([UDP, 20, 0, 0, 0, 0, 0, 0]) + udp()))

# -- Pieces.
big = udp(bytes(range(40)))


def pieces(name, *list):
    tell(name, *list)
    new()


pieces('whole in one piece', piece(UDP, 0, 0, udp()))
pieces('two pieces', piece(UDP, 0, 1, big[:24]), piece(UDP, 24, 0, big[24:]))
pieces('the last first', piece(UDP, 24, 0, big[24:]), piece(UDP, 0, 1, big[:24]))
pieces('three pieces, mixed', piece(UDP, 16, 1, big[16:32]), piece(UDP, 32, 0, big[32:]), piece(UDP, 0, 1, big[:16]))
pieces('a piece twice', piece(UDP, 0, 1, big[:24]), piece(UDP, 0, 1, big[:24]), piece(UDP, 24, 0, big[24:]))
pieces('pieces overlap', piece(UDP, 0, 1, big[:24]), piece(UDP, 16, 0, big[16:]))
pieces('a piece within another', piece(UDP, 0, 1, big[:32]), piece(UDP, 8, 1, big[8:16]), piece(UDP, 32, 0, big[32:]))
pieces('two ends', piece(UDP, 24, 0, big[24:]), piece(UDP, 24, 0, big[24:40]))
pieces('a piece after the end', piece(UDP, 24, 0, big[24:]), piece(UDP, 48, 1, b'x' * 8))
pieces('odd size', piece(UDP, 0, 1, big[:20]))
pieces('nothing in the first', piece(UDP, 0, 1, b''))
pieces('nothing in the last', piece(UDP, 0, 1, big[:24]), piece(UDP, 24, 0, b''))
pieces('beyond the longest packet', piece(UDP, 65528, 0, b'x' * 16))
pieces('fragment header cut', ip6(FRAGMENT, b'\x11\0\0\0\0\0'))
pieces('protocols differ', piece(UDP, 0, 1, big[:24]), piece(TCP, 24, 0, big[24:]))
pieces('protocols differ, the last first', piece(TCP, 24, 0, big[24:]), piece(UDP, 0, 1, big[:24]))
pieces('the first ends in a header', piece(OPTIONS, 0, 1, header(UDP)))
for name, next, n in ('udp', UDP, 7), ('udp', UDP, 8), ('tcp', TCP, 16), ('other', OTHER, 8):
    pieces('first piece with %d bytes of %s' % (n, name), piece(next, 0, 1, b'\x80' * n), piece(next, 24, 0, b'x' * 8))
long = header(UDP) + big
pieces('options within the pieces', piece(OPTIONS, 0, 1, long[:32]), piece(OPTIONS, 32, 0, long[32:]))
pieces('unknown protocol', piece(201, 0, 1, b'x' * 16), piece(201, 16, 0, b'x' * 8))
echo = icmp6(ECHO, 0, struct.pack('!HH', 9, 1) + bytes(40))
pieces('echo', piece(ICMP6, 0, 1, echo[:24]), piece(ICMP6, 24, 0, echo[24:]))
for a, b in (0, 3), (1, 3), (2, 3), (1, 2), (0, 1), (3, 3):
    pieces('marks %d and %d' % (a, b), piece(UDP, 0, 1, big[:24], flow=a << 20), piece(UDP, 24, 0, big[24:], flow=b << 20))
pieces('hop limits differ', piece(UDP, 0, 1, big[:24], hops=9), piece(UDP, 24, 0, big[24:], hops=30))
pieces('a piece within a piece', piece(FRAGMENT, 0, 0, struct.pack('!BBHI', UDP, 0, 0, 7) + udp()))
print('# what never got complete')
time.sleep(4.2)
look()

# -- For somebody else.
def onwards(name, next=UDP, body=None, dst=FAR, src=PEER, **rest):
    tell('onwards: ' + name, ip6(next, udp(src=src, dst=dst) if body is None else body, src=src, dst=dst, **rest))


onwards('plain', flow=0xb812345)
for hops in 0, 1, 2:
    onwards('hops %d' % hops, hops=hops)
for a in '::', LOCAL, '::1', 'ff02::1', OURS, '2001:db8:2::7', 'fec0::1':
    onwards('from ' + a, src=a)
for a in '2001:db8:77::1', '2001:db8:b::1', '2001:db8:c::1', '2001:db8:d::1', 'fec0::1', 'ff0e::1', '::ffff:1.2.3.4':
    onwards('to ' + a, dst=a)
for name, next, options in (
    ('hop header', 0, b''), ('hop option 1e', 0, option(0x1e, b'ab')), ('hop option 9e', 0, option(0x9e, b'ab')), ('hop option de', 0, option(0xde, b'ab')),
    ('alert', 0, option(5, b'\0\0')), ('destination option 9e', OPTIONS, option(0x9e, b'ab')),
):
    onwards(name, next, header(UDP, options) + udp(dst=FAR))
onwards('routing header', ROUTING, routing(UDP, 0, 1) + udp(dst=FAR))
onwards('nothing', NOTHING, b'')
onwards('piece', FRAGMENT, struct.pack('!BBHI', UDP, 0, 8 | 1, 5) + b'x' * 16)
onwards('wrong checksum', UDP, udp(dst=FAR, sum=b'ab'))
setting('ipv6/conf/t1/mtu', 1280)
for n in 1232, 1233:
    onwards('%d bytes of data' % n, UDP, udp(bytes(n), dst=FAR))
onwards('error that is too big', ICMP6, icmp6(ERROR, 0, bytes(1300), dst=FAR))
onwards('echo that is too big', ICMP6, icmp6(ECHO, 0, bytes(1300), dst=FAR))
for type in ERROR, ECHO, 137:
    onwards('icmp %d with hops 1' % type, ICMP6, icmp6(type, 0, bytes(60), dst=FAR), hops=1)
onwards('long with hops 1', UDP, udp(bytes(1400), dst=FAR), hops=1)
setting('ipv6/conf/all/forwarding', 0)
onwards('no router')
onwards('no router, no route', dst='2001:db8:77::1')
tell('no router, echo to the routers', ip6(ICMP6, icmp6(ECHO, 0, ping, dst='ff02::2'), dst='ff02::2'))
