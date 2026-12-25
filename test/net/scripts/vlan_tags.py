"""Frames with VLAN tags: what gets through, and what packet sockets, filters, rules and bridges see of the tag."""
import ctypes
import fcntl
import os
import socket as S
import struct
import time

from calls import inet, title
from netfilter_messages import APPEND, COUNT, CREATE, Tables, attributes, be, expression, is_, load, meta, number, text
from netlink_messages import attribute, kind, link, mac

Q, AD, IP, ALL = 0x8100, 0x88a8, 0x0800, 3
control = S.socket(S.AF_INET, S.SOCK_DGRAM)
try:
    # Without the chatter of IPv6 there are only our own frames.
    with open('/proc/sys/net/ipv6/conf/default/disable_ipv6', 'w') as f:
        f.write('1')
except FileNotFoundError:
    pass


def change(request, name, data):
    fcntl.ioctl(control, request, name.encode().ljust(16, b'\0') + data)


def drain(s, size=2000):
    out = []
    while True:
        try:
            out.append(s.recvmsg(size, 200))
        except BlockingIOError:
            return out


def tap(name, type=S.SOCK_RAW, protocol=ALL):
    s = S.socket(S.AF_PACKET, type, S.htons(protocol))
    s.setblocking(False)
    s.setsockopt(263, 8, 1)
    s.bind((name, protocol))
    return s


def seen(s):
    """Type, direction, length, where the network header is, the tag, and the first bytes."""
    for b, extra, _, a in drain(s):
        status, length, _, _, net, tag, tag_type = struct.unpack('IIIHHHH', extra[0][2])
        yield '%x %d %d @%d %s %s' % (a[1], a[2], length, net, '%x:%x' % (tag_type, tag) if status & 0x50 else '-', b[:22].hex())


def tags(*list):
    return b''.join(struct.pack('!HH', *t) for t in list)


def counted(name):
    for l in open('/proc/net/dev'):
        if l.strip().startswith(name + ':'):
            f = l.split()
            return [int(f[i]) for i in (1, 2, 4, 9, 10, 12)]


def checksum(b):
    t = sum(struct.unpack('!%dH' % (len(b) // 2), b))
    while t > 0xffff:
        t = (t & 0xffff) + (t >> 16)
    return struct.pack('!H', ~t & 0xffff)


# ---- a device that the script feeds

ours, theirs = bytes.fromhex('020000000001'), bytes.fromhex('020000000009')
wire = os.open('/dev/net/tun', os.O_RDWR)
fcntl.ioctl(wire, 0x400454ca, struct.pack('16sH22x', b't0', 0x1002))
os.set_blocking(wire, False)
change(0x8924, 't0', struct.pack('H6s8x', 1, ours))
for request, value in (0x8916, inet(0, '10.7.0.1')), (0x891c, inet(0, '255.255.255.0')), (0x8914, struct.pack('H14x', 0x41)):
    change(request, 't0', value)
time.sleep(0.1)
program = S.socket(S.AF_INET, S.SOCK_DGRAM)
program.bind(('10.7.0.1', 7777))
program.setblocking(False)
watchers = {'raw': tap('t0'), 'dgram': tap('t0', S.SOCK_DGRAM), 'ip': tap('t0', protocol=IP), '8021q': tap('t0', protocol=Q), '8021ad': tap('t0', protocol=AD)}


def message(data=b'hi'):
    udp = struct.pack('!HHHH', 9, 7777, 8 + len(data), 0) + data
    head = struct.pack('!BBHHHBBH', 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0) + S.inet_aton('10.7.0.9') + S.inet_aton('10.7.0.1')
    return struct.pack('!H', IP) + head[:10] + checksum(head) + head[12:] + udp


def answers():
    while True:
        try:
            b = os.read(wire, 2000)
        except BlockingIOError:
            return
        if b[12:14] != b'\x86\xdd':
            yield b[:22].hex()


def feed(words, frame):
    for s in watchers.values():
        drain(s)
    before = counted('t0')
    os.write(wire, ours + theirs + frame)
    time.sleep(0.005)
    print('  %s: %s, counted %s' % (words, [m[0] for m in drain(program)] or 'nothing', [b - a for a, b in zip(before, counted('t0'))]))
    for name, s in watchers.items():
        for l in seen(s):
            print('    %-6s %s' % (name, l))
    for a in answers():
        print('    answer', a)


title('tags on the way in')
combinations = {
    'none': [], '0': [(Q, 0)], '0 with priority 5': [(Q, 0xa000)], '0 0': [(Q, 0)] * 2, '0 0 0': [(Q, 0)] * 3, '5': [(Q, 5)], '0 5': [(Q, 0), (Q, 5)],
    '5 0': [(Q, 5), (Q, 0)], 'ad 0': [(AD, 0)], 'ad 0, 0': [(AD, 0), (Q, 0)], 'ad 5': [(AD, 5)], 'ad 5, 0': [(AD, 5), (Q, 0)], '0, ad 0': [(Q, 0), (AD, 0)],
}
for words, list in combinations.items():
    feed(words, tags(*list) + message())
title('frames that end early')
for size in range(9):
    feed('%d bytes after one' % size, (struct.pack('!HHH', Q, 0, IP) + bytes(64))[:2 + size])
for size in range(4, 12):
    feed('%d bytes after two' % size, (struct.pack('!HHHHH', Q, 0, Q, 0, IP) + bytes(64))[:2 + size])
title('other types')
for type in 0, 40, 1501, 1535, 1536, 0x9999:
    feed('%d' % type, struct.pack('!H', type) + bytes(40))
    feed('%d in a tag' % type, tags((Q, 0)) + struct.pack('!H', type) + bytes(40))
feed('40 without a header', struct.pack('!H', 40) + b'\xff' * 40)
feed('40 without a header, in a tag', tags((Q, 0)) + struct.pack('!H', 40) + b'\xff' * 40)
feed('nothing', struct.pack('!H', 40))
question = struct.pack('!HHHBBH', 0x806, 1, 0x800, 6, 4, 1) + theirs + S.inet_aton('10.7.0.9') + bytes(6) + S.inet_aton('10.7.0.1')
feed('question', question)
feed('question for 5', tags((Q, 5)) + question)
feed('question with priority 1', tags((Q, 0x2000)) + question)
print('  sent', counted('t0')[3:5], 'which counts what was read')

title('filters of sockets')
FULL = b'x' * 1200
for name, what in ('type', 0), ('tag', 44), ('there', 48), ('type of the tag', 60):
    for words in 'none', '0', '0 with priority 5', '0 5', 'ad 5':
        # Keep one byte more than the value says, without its lower or upper part where that would be too much.
        steps = [(0x28 if what == 0 else 0x20, 0xfffff000 + what), (0x54, 0x8fff if what != 60 else 0xfff), (0x04, 1), (0x16, 0)]
        code = ctypes.create_string_buffer(b''.join(struct.pack('HBBI', op, 0, 0, k) for op, k in steps), 8 * len(steps))
        s = tap('t0')
        s.setsockopt(S.SOL_SOCKET, 26, struct.pack('HxxxxxxQ', len(steps), ctypes.addressof(code)))
        drain(s)
        os.write(wire, ours + theirs + tags(*combinations[words]) + message(FULL))
        time.sleep(0.005)
        print('  %s, %s: %s' % (name, words, [len(m[0]) for m in drain(s, 9000)]))
        s.close()
for s in watchers.values():
    s.close()

title('rules')
NETDEV = 5
nf = Tables()


def frame(offset, size):
    return expression('payload', number(1, 1), number(2, 0), number(3, offset), number(4, size))


def write(offset, b):
    return load(b) + expression('payload', number(5, 1), number(2, 0), number(3, offset), number(4, len(b)), number(6, 0), number(7, 0), number(8, 0))


def try_rules(list, frames):
    """The rules that count each frame."""
    nf.do(nf.message(16, 0, struct.pack('!BBH', 0, 0, 10)), nf.nf(2, text(1, 'x'), family=NETDEV, flags=0), nf.message(17, 0, struct.pack('!BBH', 0, 0, 10)))
    nf.batch('table', nf.table('x', family=NETDEV),
             nf.nf(3, text(1, 'x'), text(3, 'c'), attribute(4, number(1, 0) + number(2, 0) + text(3, 't0')), text(7, 'filter'), family=NETDEV),
             *(nf.rule('x', 'c', e, COUNT, family=NETDEV, flags=CREATE | APPEND) for e in list.values()))
    old = [0] * len(list)
    for words in frames:
        os.write(wire, ours + theirs + tags(*combinations.get(words, [(Q, 0x6005)])) + message())
        time.sleep(0.005)
        new = []
        for body in nf.dump(10 << 8 | 7, struct.pack('BBH', NETDEV, 0, 0) + text(1, 'x')):
            for _, e in attributes(dict(attributes(body[4:]))[4]):
                part = dict(attributes(e))
                if part[1] == b'counter\0':
                    new.append(int.from_bytes(dict(attributes(part[2]))[1], 'big'))
        print('  %s: %s' % (words, ', '.join('%s (%d)' % (n, b - a) for n, a, b in zip(list, old, new) if a != b)))
        old = new


try_rules({
    'type vlan': frame(12, 2) + is_(be(Q, 2)), 'type ip': frame(12, 2) + is_(be(IP, 2)), 'type ad': frame(12, 2) + is_(be(AD, 2)), 'vlan 5': frame(14, 2) + is_(be(5, 2)),
    'vlan 0': frame(14, 2) + is_(be(0, 2)), 'in it ip': frame(16, 2) + is_(be(IP, 2)), 'in it vlan': frame(16, 2) + is_(be(Q, 2)), 'to us': frame(0, 6) + is_(ours),
    'around the tag': frame(11, 8) + is_(b'\x09' + tags((Q, 5)) + be(IP, 2) + b'\x45'), 'end': frame(46, 2) + is_(b'hi'), 'behind the end': frame(47, 2) + is_(b'hi', 1),
    'meta ip': meta(1) + is_(be(IP, 2)), 'meta vlan': meta(1) + is_(be(Q, 2)),
}, ['none', '0', '5', '0 0', '5 0', 'ad 5'])
for words, at, b in (
    ('type and number', 12, tags((Q, 7))), ('type', 12, be(AD, 2)), ('number', 14, be(7, 2)), ('half of the number', 15, b'\7'), ('priority', 14, b'\0'),
    ('type and priority', 12, b'\x81\0\0'), ('middle', 13, b'\0\0'), ('source and type', 10, bytes(4)), ('source', 10, b'\1\2'), ('type in it', 16, be(IP, 2)),
    ('number and type in it', 14, be(7, 2) + be(IP, 2)),
):
    print(' ', words)
    try_rules({'write': write(at, b), 'type vlan': frame(12, 2) + is_(be(Q, 2)), 'type ad': frame(12, 2) + is_(be(AD, 2)), 'vlan 7': frame(14, 2) + is_(be(7, 2)),
               'vlan 5': frame(14, 2) + is_(be(0x6005, 2)), 'ip': frame(16, 3) + is_(be(IP, 2) + b'\x45'), 'source': frame(10, 2) + is_(b'\1\2')}, ['5 with priority 3'])

title('two cables and a bridge')
route = S.socket(S.AF_NETLINK, S.SOCK_RAW, 0)


def ask(type, flags, body):
    route.send(struct.pack('IHHII', 16 + len(body), type, flags | 5, 1, 0) + body)
    error = struct.unpack_from('i', route.recv(4000), 16)[0]
    if error:
        raise OSError(-error, 'netlink')


for a, b, n in ('v0', 'v1', 1), ('w0', 'w1', 3):
    ask(16, 0x600, link() + attribute(3, a) + mac(n) + kind('veth', attribute(1, link() + attribute(3, b) + mac(n + 1))))
fcntl.ioctl(control, 0x89a0, b'br0'.ljust(16, b'\0'))
for name in 'v1', 'w0':
    change(0x89a2, 'br0', struct.pack('i20x', S.if_nametoindex(name)))
devices = 'v0', 'v1', 'w0', 'w1', 'br0'
for name in devices:
    change(0x8914, name, struct.pack('H22x', 1))
time.sleep(0.2)
watchers = {(name, type): tap(name, type) for name in devices for type in (S.SOCK_RAW, S.SOCK_DGRAM)}
sender = S.socket(S.AF_PACKET, S.SOCK_RAW, 0)
for to, address in ('w1', bytes([2, 0, 0, 0, 0, 4])), ('all', b'\xff' * 6):
    for words in 'none', '0 with priority 5', '5', '0 5', 'ad 5', 'ad 5, 0':
        for name, protocol in ('v0', 0), ('v0', 0x9000), ('br0', 0):
            if protocol and (words != '5' or to == 'all'):
                continue
            for s in watchers.values():
                drain(s)
            before = {n: counted(n) for n in devices}
            sender.sendto(address + bytes([2, 0, 0, 0, 0, 1]) + tags(*combinations[words]) + struct.pack('!H', 0x9000) + b'0123456789' * 3, (name, protocol))
            time.sleep(0.005)
            print('  %s to %s from %s%s' % (words, to, name, ' as 9000' if protocol else ''))
            quiet = True
            for (n, type), s in watchers.items():
                for l in seen(s):
                    # Bridges and hosts talk about groups at any time.
                    if l.startswith('800 '):
                        quiet = False
                    else:
                        print('    %-3s %-5s %s' % (n, 'raw' if type == S.SOCK_RAW else 'dgram', l))
            if quiet:
                print('   ', {n: [b - a for a, b in zip(before[n], counted(n))] for n in devices})
