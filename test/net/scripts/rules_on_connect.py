"""Routing rules that look at the source address and the ports, for sockets that have not chosen them yet."""
import errno
import socket as S
import struct

from netlink_messages import address, attribute, ip, kind, link, neighbour, route, rule

BLACKHOLE, TABLE, INVERT = 6, 1, 2
NEW, RULE = 0x600, 32
news = S.socket(S.AF_NETLINK, S.SOCK_RAW, 0)
news.setsockopt(270, 11, 1)


def asked(what, body, flags=NEW):
    """The error and its text."""
    news.send(struct.pack('IHHII', 16 + len(body), what, flags | 5, 1, 0) + body)
    answer = news.recv(4096)
    e, = struct.unpack_from('i', answer, 16)
    return errno.errorcode[-e] if e else 0, [x.decode() for x in answer[36:].split(b'\0') if len(x) > 5 and x.isascii()]


def ask(*request):
    e, text = asked(*request)
    if e:
        raise OSError(e, *text)


def tried(call, *arguments):
    try:
        return call(*arguments) or 0
    except OSError as e:
        return errno.errorcode[e.errno]


def name(s):
    host, port = s.getsockname()
    return '%s:%s' % (host, port if port in (0, 76, 77, 200) else 'any')


def ports(kind, first, last):
    return attribute(kind, struct.pack('HH', first, last))


ask(16, link() + attribute(3, 'va') + kind('veth', attribute(1, link() + attribute(3, 'vb'))))
VA, VB = S.if_nametoindex('va'), S.if_nametoindex('vb')
for i in VA, VB:
    ask(16, link(i, 1, 1), 0)
FROM = {VA: '10.1.0.1', VB: '10.2.0.1'}
for i, own in FROM.items():
    ask(20, address(index=i) + attribute(2, ip(own)))


def way(to, dev, source=None, table=254, prefix=16):
    ask(24, route(prefix, table=table, scope=253) + attribute(1, ip(to)) + attribute(4, dev) + (attribute(7, ip(source)) if source else b''))


way('10.3.0.0', VA)
way('10.4.0.0', VA, FROM[VB])
way('10.5.0.0', VB, FROM[VA])
way('239.0.0.0', VA, prefix=8)
way('10.3.0.0', VB, FROM[VB], 77)
way('10.4.0.0', VB, table=77)
way('10.5.0.0', VA, table=77)
way('239.0.0.0', VB, table=77, prefix=8)
for to in '10.3.0.1', '10.4.0.1', '10.5.0.1':
    for i in VA, VB:
        ask(28, neighbour(i, 0x80) + attribute(1, ip(to)) + attribute(2, bytes([2, 0, 0, 0, 0, 1])))


# Only a listener for everything sees what leaves.
wire = S.socket(S.AF_PACKET, S.SOCK_DGRAM, S.htons(3))
wire.setblocking(False)


def sent():
    """The devices through which IPv4 packets left since the last time."""
    out = []
    while True:
        try:
            _, (device, protocol, how, *_) = wire.recvfrom(100)
        except BlockingIOError:
            return out
        if how == S.PACKET_OUTGOING and protocol == 0x0800 and device != 'lo':
            out.append(device)


PING = b'\x08' + bytes(9)
# Only counts inside this network namespace.
with open('/proc/sys/net/ipv4/ping_group_range', 'w') as f:
    f.write('0 9')


def go(kind, to, bind, how):
    kind, protocol = kind
    s = S.socket(S.AF_INET, kind, protocol)
    s.setblocking(False)
    out = [tried(s.bind, bind)] if bind else []
    sent()
    if how == 'again':
        out += [tried(s.connect, ('127.0.0.1', 9)), tried(s.connect, ('127.0.0.1', 9)), name(s)]
    if how == 'sendto':
        out.append(tried(s.sendto, PING, (to, 9)))
    else:
        out.append(tried(s.connect, (to, 9)))
        if kind != S.SOCK_STREAM:
            out.append(tried(s.send, PING))
    out.append(name(s))
    s.close()
    return out + ['through'] + sent()


def source(text, prefix=32, **more):
    return rule(source=prefix, **more) + attribute(2, ip(text)) + attribute(6, 5)


rules = {
    'from the first': source(FROM[VA], action=BLACKHOLE),
    'from the second': source(FROM[VB], action=BLACKHOLE),
    'from the first to a table': source(FROM[VA], table=77),
    'from the second to a table': source(FROM[VB], table=77),
    'from somebody': source('0.0.0.0', table=77, flags=INVERT),
    'not from the first': source('10.1.0.0', 24, table=77, flags=INVERT),
    'from a chosen port': rule(BLACKHOLE) + attribute(6, 5) + ports(23, 20000, 65534),
    'from a chosen port to a table': rule(table=77) + attribute(6, 5) + ports(23, 20000, 65534),
    'from a small port': rule(BLACKHOLE) + attribute(6, 5) + ports(23, 1, 1000),
    'from a chosen port of the first': source(FROM[VA], action=BLACKHOLE) + ports(23, 20000, 65534),
    'to a port': rule(BLACKHOLE) + attribute(6, 5) + ports(24, 9, 9),
}
for title, body in rules.items():
    print('#', title)
    # Only what leaves this machine.
    body = bytes([body[0], 0]) + body[2:]
    ask(RULE, body)
    for to in '10.3.0.1', '10.4.0.1', '10.5.0.1', '239.1.1.1':
        for type in (S.SOCK_STREAM, 0), (S.SOCK_DGRAM, 0), (S.SOCK_RAW, 200), (S.SOCK_DGRAM, 1):
            # The identifiers of ping sockets begin anywhere, so that they would hit the ranges by chance.
            for bind in (('0.0.0.0', 77), (FROM[VA], 76)) if type[1] == 1 else (None, ('0.0.0.0', 77), (FROM[VA], 0)):
                for how in ('connect', 'again') if type[0] == S.SOCK_STREAM else ('connect', 'sendto'):
                    print(to, int(type[0]), type[1], bind, how, *go(type, to, bind, how))
    ask(RULE + 1, body, 0)
print('# ranges of ports')
for what in 23, 24:
    for first, last in (0, 0), (0, 5), (5, 4), (1, 65535), (65535, 65535), (5, 65534), (65534, 65534), (1, 1):
        print(what, first, last, *asked(RULE, rule(table=77) + ports(what, first, last)))
