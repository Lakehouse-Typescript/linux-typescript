"""rtnetlink without any library: requests, dumps, errors, and what listeners hear."""
import errno
import socket
import struct
import time

from calls import title

REQUEST, MULTI, ACK, ECHO, DUMP, REPLACE, EXCL, CREATE = 1, 2, 4, 8, 0x300, 0x100, 0x200, 0x400
CAPPED, HAS_ATTRIBUTES = 0x100, 0x200
ERROR, DONE = 2, 3
KINDS = {16: ('link', 16), 20: ('addr', 8), 24: ('route', 12), 28: ('neigh', 12), 32: ('rule', 12), 64: ('neighbour table', 4), 88: ('nsid', 4)}
NEW, DEL, GET = 0, 1, 2
LINK, ADDR, ROUTE, NEIGH, RULE = 16, 20, 24, 28, 32
NESTED = {('link', 18): 'link info', ('link info', 2): 'data', ('link info', 5): 'port', ('route', 8): 'metrics'}
# Counters, times, the number of processors, and IPv6, which not every kernel has.
SKIP = {'link': {7, 23, 26, 31, 32, 35, 47, 48}, 'data': {4, 5, 16, 17, 18, 19, 41, 8, 39, 48}, 'port': {1, 2, 13, 14, 15, 21, 22, 23}, 'neigh': {3, 13}, 'addr': {6}, 'route': {12}, 'error': {4}}


def attribute(kind, data=b''):
    if isinstance(data, int):
        data = struct.pack('I', data)
    if isinstance(data, str):
        data = data.encode() + b'\0'
    return struct.pack('HH', 4 + len(data), kind) + data + b'\0' * (-len(data) % 4)


def ip(text):
    return socket.inet_aton(text)


def attributes(b, where, indent):
    at = 0
    while at + 4 <= len(b):
        size, kind = struct.unpack_from('HH', b, at)
        data = b[at + 4:at + size]
        name = '%d%s' % (kind & 0x3fff, 'N' if kind & 0x8000 else '')
        inner = NESTED.get((where, kind & 0x3fff))
        if (kind & 0x3fff) not in SKIP.get(where, ()):
            if inner:
                print(indent + name + ':')
                attributes(data, inner, indent + '  ')
            elif len(data) > 1 and data[-1] == 0 and all(32 <= c < 127 for c in data[:-1]):
                print(indent + name, data[:-1].decode())
            else:
                print(indent + name, data.hex())
        at += (size + 3) & ~3


class Netlink:
    def __init__(self, groups=0, strict=False, capped=False):
        self.s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
        self.s.bind((0, groups))
        self.s.setsockopt(270, 11, 1)
        if strict:
            self.s.setsockopt(270, 12, 1)
        if capped:
            self.s.setsockopt(270, 10, 1)
        self.sequence = 0
        self.listens = groups != 0

    def show(self, b):
        """Print one datagram. Tells whether more will follow."""
        at = 0
        more = True
        while at + 16 <= len(b):
            size, kind, flags, _, _ = struct.unpack_from('IHHII', b, at)
            body = b[at + 16:at + size]
            if kind == DONE:
                print('  done', hex(flags), body.hex())
                return False
            if kind == ERROR:
                code, = struct.unpack_from('i', body)
                print('  error', errno.errorcode.get(-code, code), hex(flags), '' if flags & HAS_ATTRIBUTES else len(b))
                if flags & HAS_ATTRIBUTES:
                    head = 20 if flags & CAPPED else 4 + ((struct.unpack_from('I', body, 4)[0] + 3) & ~3)
                    attributes(body[head:], 'error', '    ')
                return False
            if self.listens and (body[:1] == b'\7' or (kind & ~3 == NEIGH and body[8] == 0x40)):
                # The table of a bridge, which changes back and forth, and where multicasts went.
                at += (size + 3) & ~3
                continue
            name, head = KINDS.get(kind & ~3, ('type %d' % kind, 0))
            print('  %s %s' % (('new', 'del', 'get', 'set')[kind & 3], name), hex(flags), body[:head].hex())
            attributes(body[(head + 3) & ~3:], name, '    ')
            more = bool(flags & MULTI)
            at += (size + 3) & ~3
        return more

    def ask(self, words, kind, flags, body):
        print('--', words)
        self.sequence += 1
        self.s.send(struct.pack('IHHII', 16 + len(body), kind, flags | REQUEST, self.sequence, 0) + body)
        self.s.settimeout(1)
        try:
            while self.show(self.s.recv(65536)):
                pass
        except TimeoutError:
            print('  nothing')

    def hear(self):
        self.s.settimeout(0.05)
        try:
            while True:
                self.show(self.s.recv(65536))
        except TimeoutError:
            pass


def link(index=0, flags=0, change=0, family=0):
    return struct.pack('BxHiII', family, 0, index, flags, change)


def address(family=2, prefix=24, flags=0, scope=0, index=0):
    return struct.pack('4Bi', family, prefix, flags, scope, index)


def route(prefix=0, table=254, protocol=4, scope=0, kind=1, family=2, tos=0, source=0, flags=0):
    return struct.pack('8BI', family, prefix, source, tos, table, protocol, scope, kind, flags)


def neighbour(index, state, flags=0, family=2, kind=0):
    return struct.pack('BxxxiHBB', family, index, state, flags, kind)


def rule(action=1, table=0, prefix=0, source=0, family=2, flags=0):
    return struct.pack('8BI', family, prefix, source, 0, table, 0, 0, action, flags)


def kind(name, data=b''):
    return attribute(18, attribute(1, name.encode()) + (attribute(2, data) if data else b''))


def mac(n):
    return attribute(1, bytes([2, 0, 0, 0, 0, n]))


UP = 1
n = Netlink()
# Neighbours, IPv4 addresses, routes and rules. Links tell more or less often how they are.
listener = Netlink(groups=4 | 0x10 | 0x40 | 0x80)

title('making devices')
n.ask('a bridge', LINK, CREATE | EXCL | ACK, link() + attribute(3, 'br0') + mac(1) + kind('bridge'))
n.ask('again', LINK, CREATE | EXCL | ACK, link() + attribute(3, 'br0') + kind('bridge'))
n.ask('a pair', LINK, CREATE | EXCL | ACK, link() + attribute(3, 'v0') + mac(2) + kind('veth', attribute(1, link() + attribute(3, 'v1') + mac(3))))
n.ask('unknown kind', LINK, CREATE | EXCL | ACK, link() + attribute(3, 'x') + kind('nothing'))
n.ask('no kind', LINK, CREATE | EXCL | ACK, link() + attribute(3, 'x'))
n.ask('long name', LINK, CREATE | EXCL | ACK, link() + attribute(3, 'x' * 16) + kind('bridge'))
n.ask('bad name', LINK, CREATE | EXCL | ACK, link() + attribute(3, 'a/b') + kind('bridge'))
n.ask('short header', LINK, ACK, b'\0' * 8)
n.ask('port of a bridge', LINK, ACK, link(3) + attribute(10, 2))
n.ask('port of nothing', LINK, ACK, link(3) + attribute(10, 99))
n.ask('port of a bridge', LINK, ACK, link(3) + attribute(10, 2))
n.ask('up', LINK, ACK, link(2, UP, UP))
n.ask('up', LINK, ACK, link(3, UP, UP))
n.ask('up', LINK, ACK, link(4, UP, UP))
n.ask('unknown index', LINK, ACK, link(99, UP, UP))
n.ask('small mtu', LINK, ACK, link(4) + attribute(4, 10))
n.ask('large mtu', LINK, ACK, link(4) + attribute(4, 100000))
n.ask('group address', LINK, ACK, link(4) + attribute(1, b'\1\0\0\0\0\1'))
n.ask('alias', LINK, ACK, link(4) + attribute(20, 'an alias'))
# Changes of the carrier take effect with a delay.
time.sleep(1.2)
n.ask('one link', LINK + GET, 0, link(4))
n.ask('one link by name', LINK + GET, 0, link() + attribute(3, 'br0'))
n.ask('no such link', LINK + GET, 0, link() + attribute(3, 'none'))
n.ask('no link named', LINK + GET, 0, link())
n.ask('all links', LINK + GET, DUMP, link())
n.ask('links of a master', LINK + GET, DUMP, link() + attribute(10, 2))
n.ask('links of a kind', LINK + GET, DUMP, link() + kind('veth'))

title('addresses')
v1 = address(index=4)
n.ask('an address', ADDR, CREATE | EXCL | ACK, v1 + attribute(1, ip('10.0.0.1')) + attribute(2, ip('10.0.0.1')) + attribute(4, ip('10.0.0.255')) + attribute(3, 'v1'))
n.ask('again', ADDR, CREATE | EXCL | ACK, v1 + attribute(1, ip('10.0.0.1')) + attribute(2, ip('10.0.0.1')))
n.ask('a second', ADDR, CREATE | EXCL | ACK, v1 + attribute(2, ip('10.0.0.2')) + attribute(3, 'v1:x'))
n.ask('point to point', ADDR, CREATE | EXCL | ACK, address(prefix=32, index=2) + attribute(1, ip('10.1.0.2')) + attribute(2, ip('10.1.0.1')))
n.ask('long prefix', ADDR, CREATE | EXCL | ACK, address(prefix=33, index=4) + attribute(2, ip('10.0.0.3')))
n.ask('no address', ADDR, CREATE | EXCL | ACK, v1)
n.ask('no device', ADDR, CREATE | EXCL | ACK, address() + attribute(2, ip('10.0.0.3')))
n.ask('all', ADDR + GET, DUMP, address(prefix=0))
n.ask('not there', ADDR + DEL, ACK, v1 + attribute(2, ip('10.0.0.77')))

title('routes')
to = lambda text: attribute(1, ip(text))
via = attribute(5, ip('10.0.0.9'))
out = attribute(4, 4)
n.ask('through a gateway', ROUTE, CREATE | EXCL | ACK, route(16) + to('10.5.0.0') + via + out)
n.ask('again', ROUTE, CREATE | EXCL | ACK, route(16) + to('10.5.0.0') + via + out)
n.ask('replaced', ROUTE, CREATE | REPLACE | ACK, route(16) + to('10.5.0.0') + attribute(5, ip('10.0.0.8')) + attribute(8, attribute(2, 1400) + attribute(8, 1000)))
n.ask('default', ROUTE, CREATE | EXCL | ACK, route() + via + attribute(6, 50))
n.ask('gateway out of reach', ROUTE, CREATE | EXCL | ACK, route(16) + to('10.6.0.0') + attribute(5, ip('99.0.0.1')))
n.ask('gateway that must be believed', ROUTE, CREATE | EXCL | ACK, route(16, flags=4) + to('10.6.0.0') + attribute(5, ip('99.0.0.1')) + out)
n.ask('host bits', ROUTE, CREATE | EXCL | ACK, route(16) + to('10.7.0.1') + via)
n.ask('blackhole', ROUTE, CREATE | EXCL | ACK, route(16, kind=6) + to('10.8.0.0'))
n.ask('big table', ROUTE, CREATE | EXCL | ACK, route(16, table=0) + to('10.9.0.0') + via + attribute(15, 1000))
n.ask('two hops', ROUTE, CREATE | EXCL | ACK, route(16) + to('10.10.0.0') + attribute(9, struct.pack('HBBi', 16, 0, 0, 4) + via + struct.pack('HBBi', 16, 0, 2, 0) + attribute(5, ip('10.0.0.10'))))
n.ask('no device', ROUTE, CREATE | EXCL | ACK, route(16) + to('10.11.0.0'))
n.ask('unknown device', ROUTE, CREATE | EXCL | ACK, route(16) + to('10.11.0.0') + attribute(4, 99))
n.ask('device that is down', ROUTE, CREATE | EXCL | ACK, route(16, scope=253) + to('10.11.0.0') + attribute(4, 1))
n.ask('all', ROUTE + GET, DUMP, route(kind=0, protocol=0, table=0))
for where in '10.5.1.1', '10.0.0.1', '10.0.0.255', '99.1.1.1', '10.8.0.1', '224.0.0.1', '127.0.0.1':
    n.ask('to ' + where, ROUTE + GET, 0, route(32, table=0, protocol=0, kind=0) + to(where))
n.ask('to 10.10.0.1 as entered', ROUTE + GET, 0, route(32, table=0, protocol=0, kind=0, flags=0x2000) + to('10.10.0.1'))
n.ask('deleted', ROUTE + DEL, ACK, route(16, table=0, protocol=0, scope=255, kind=0) + to('10.5.0.0'))
n.ask('deleted again', ROUTE + DEL, ACK, route(16, table=0, protocol=0, scope=255, kind=0) + to('10.5.0.0'))

title('neighbours')
n.ask('a neighbour', NEIGH, CREATE | EXCL | ACK, neighbour(4, 0x80) + to('10.0.0.9') + attribute(2, b'\2\0\0\0\0\x99'))
n.ask('again', NEIGH, CREATE | EXCL | ACK, neighbour(4, 0x80) + to('10.0.0.9') + attribute(2, b'\2\0\0\0\0\x99'))
n.ask('one device', NEIGH + GET, DUMP, neighbour(0, 0) + attribute(8, 4))
n.ask('of nothing', NEIGH + GET, DUMP, neighbour(0, 0) + attribute(8, 1))
n.ask('without address', NEIGH, CREATE | EXCL | ACK, neighbour(4, 0x80) + to('10.0.0.8'))
n.ask('without device', NEIGH, CREATE | EXCL | ACK, neighbour(0, 0x80) + to('10.0.0.8') + attribute(2, b'\2\0\0\0\0\x99'))
n.ask('short address', NEIGH, CREATE | EXCL | ACK, neighbour(4, 0x80) + to('10.0.0.8') + attribute(2, b'\2\0'))
n.ask('proxy', NEIGH, CREATE | EXCL | ACK, neighbour(4, 0, 8) + to('10.0.0.60'))
n.ask('proxies', NEIGH + GET, DUMP, neighbour(0, 0, 8))
n.ask('one', NEIGH + GET, 0, neighbour(4, 0) + to('10.0.0.9'))
n.ask('none', NEIGH + GET, 0, neighbour(4, 0) + to('10.0.0.33'))
n.ask('deleted', NEIGH + DEL, ACK, neighbour(4, 0) + to('10.0.0.9'))
n.ask('deleted again', NEIGH + DEL, ACK, neighbour(4, 0) + to('10.0.0.9'))

title('rules')
n.ask('from a network', RULE, CREATE | EXCL | ACK, rule(table=7, source=24) + attribute(2, ip('10.0.0.0')) + attribute(6, 100))
n.ask('again', RULE, CREATE | EXCL | ACK, rule(table=7, source=24) + attribute(2, ip('10.0.0.0')) + attribute(6, 100))
n.ask('marked', RULE, CREATE | EXCL | ACK, rule() + attribute(15, 1000) + attribute(10, 5) + attribute(16, 0xff) + attribute(3, 'v1'))
n.ask('no table', RULE, CREATE | EXCL | ACK, rule())
n.ask('all', RULE + GET, DUMP, rule(action=0))
n.ask('deleted', RULE + DEL, ACK, rule(table=7, source=24) + attribute(2, ip('10.0.0.0')))
n.ask('deleted again', RULE + DEL, ACK, rule(table=7, source=24) + attribute(2, ip('10.0.0.0')))

title('strict checks')
s = Netlink(strict=True, capped=True)
s.ask('links with junk', LINK + GET, DUMP, link(index=0, flags=1))
s.ask('addresses of one device', ADDR + GET, DUMP, address(prefix=0, index=4))
s.ask('addresses of no device', ADDR + GET, DUMP, address(prefix=0, index=99))
s.ask('one table', ROUTE + GET, DUMP, route(kind=0, protocol=0, table=0) + attribute(15, 1000))
s.ask('no such table', ROUTE + GET, DUMP, route(kind=0, protocol=0, table=0) + attribute(15, 4321))
s.ask('one protocol', ROUTE + GET, DUMP, route(kind=0, protocol=4, table=0))
s.ask('unknown request', 98, DUMP, b'\0' * 16)
s.ask('error that is cut', LINK + DEL, ACK, link(99))

title('the end')
n.ask('delete one of a pair', LINK + DEL, ACK, link(3))
n.ask('the other one is gone', LINK + GET, 0, link(4))
n.ask('delete the loopback device', LINK + DEL, ACK, link(1))
print('-- heard')
listener.hear()
