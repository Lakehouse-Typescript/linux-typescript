"""nf_tables, NAT and connection tracking: a router between two hosts, set up through netlink."""
import errno
import os
import socket as S
import struct

from calls import Sock, inet, libc, title
from netlink_messages import address, attribute, ip, kind, link, mac, neighbour, route, rule

TABLES, TRACKING, MESSAGES = 10, 1, 12
REQUEST, ACK, DUMP, CREATE, EXCL, APPEND = 1, 4, 0x300, 0x400, 0x200, 0x800
NEWTABLE, GETTABLE, DELTABLE, NEWCHAIN, GETCHAIN, DELCHAIN, NEWRULE, GETRULE, DELRULE, NEWSET, GETSET, DELSET, NEWELEM, GETELEM, DELELEM = range(15)
PREROUTING, INPUT, FORWARD, OUTPUT, POSTROUTING = range(5)
IP, INET = 2, 1
DROP, ACCEPT, JUMP, GOTO, RETURN = 0, 1, -3, -4, -5


def be(v, size=4):
    return v.to_bytes(size, 'big', signed=v < 0)


def text(kind, s):
    return attribute(kind, s.encode() + b'\0')


# ---- expressions

def expression(name, *data):
    return attribute(1, text(1, name) + attribute(2, b''.join(data)))


def number(kind, v):
    return attribute(kind, be(v))


def value(kind, b):
    return attribute(kind, attribute(1, b))


def network(offset, size, register=1):
    return expression('payload', number(1, register), number(2, 1), number(3, offset), number(4, size))


def transport(offset, size, register=1):
    return expression('payload', number(1, register), number(2, 2), number(3, offset), number(4, size))


def meta(key, register=1):
    return expression('meta', number(1, register), number(2, key))


def is_(b, operation=0, register=1):
    return expression('cmp', number(1, register), number(2, operation), value(3, b))


def load(b, register=1):
    return expression('immediate', number(1, register), value(2, b))


def verdict(code, chain=None):
    return expression('immediate', number(1, 0), attribute(2, attribute(2, number(1, code) + (text(2, chain) if chain else b''))))


def lookup(name, register=1, to=None, flags=0):
    return expression('lookup', text(1, name), number(2, register), b'' if to is None else number(3, to), number(5, flags) if flags else b'')


def reject(kind, code):
    return expression('reject', number(1, kind), attribute(2, bytes([code])))


COUNT = expression('counter')
L4, IIF, OIF, MARK = 16, 6, 7, 3
tcp, udp, icmp = (meta(L4) + is_(bytes([n])) for n in (6, 17, 1))
into, out_of = (lambda name, k=k: meta(k) + is_(name.encode().ljust(16, b'\0')) for k in (6, 7))
source, destination = network(12, 4), network(16, 4)
to_port = lambda n: transport(2, 2) + is_(be(n, 2))
state = lambda bits: (expression('ct', number(1, 1), number(2, 0))
                      + expression('bitwise', number(1, 1), number(2, 1), number(3, 4), value(4, struct.pack('I', bits)), value(5, bytes(4)))
                      + is_(bytes(4), 1))
ESTABLISHED, RELATED, NEW, INVALID = 2, 4, 8, 1
MASQUERADE = expression('masq')


def to(where, port=None, kind=1):
    """dnat, or snat when `kind` is 0."""
    return (load(ip(where)) + (load(be(port, 2), 2) if port else b'')
            + expression('nat', number(1, kind), number(2, IP), number(3, 1), number(5, 2) if port else b''))


# ---- messages

class Channel:
    def __init__(self, family):
        self.s = S.socket(S.AF_NETLINK, S.SOCK_RAW, family)
        self.s.bind((0, 0))
        self.s.settimeout(1)
        self.sequence = 0

    def message(self, kind, flags, body):
        self.sequence += 1
        return struct.pack('IHHII', 16 + len(body), kind, flags | REQUEST, self.sequence, 0) + body

    def answers(self):
        while True:
            b = self.s.recv(1 << 17)
            at = 0
            while at < len(b):
                size, kind, _, sequence, _ = struct.unpack_from('IHHII', b, at)
                yield kind, sequence, b[at + 16:at + size]
                at += (size + 3) & ~3

    def do(self, *messages):
        """Send at once, and return the errors in the order of the messages that asked for an answer."""
        self.s.send(b''.join(messages))
        waiting = sum(1 for m in messages if m[6] & ACK)
        errors = []
        for kind, _, body in self.answers():
            if kind == 2:
                errors.append(errno.errorcode.get(-struct.unpack_from('i', body)[0], 0))
            if len(errors) >= waiting:
                return errors

    def dump(self, kind, body, flags=DUMP):
        self.s.send(self.message(kind, flags, body))
        out = []
        for kind, _, body in self.answers():
            if kind == 2:
                return errno.errorcode.get(-struct.unpack_from('i', body)[0], 0)
            if kind == 3:
                return out
            out.append(body)


def attributes(b):
    at = 0
    while at + 4 <= len(b):
        size, kind = struct.unpack_from('HH', b, at)
        yield kind & 0x3fff, b[at + 4:at + size]
        at += (size + 3) & ~3


class Tables(Channel):
    def __init__(self):
        super().__init__(MESSAGES)

    def nf(self, kind, *attrs, family=IP, flags=CREATE, system=TABLES):
        return self.message(system << 8 | kind, flags | (0 if kind in (GETTABLE, GETCHAIN, GETRULE, GETSET, GETELEM) else ACK), struct.pack('BBH', family, 0, 0) + b''.join(attrs))

    def batch(self, words, *messages):
        # The group of the outer messages names the subsystem.
        edge = lambda kind: self.message(kind, 0, struct.pack('!BBH', 0, 0, TABLES))
        print('  %s: %s' % (words, ' '.join(map(str, self.do(edge(16), *messages, edge(17))))))

    def table(self, name, **more):
        return self.nf(NEWTABLE, text(1, name), **more)

    def chain(self, table, name, hook=None, priority=0, type='filter', policy=None, **more):
        hooked = [] if hook is None else [attribute(4, number(1, hook) + number(2, priority)), text(7, type)]
        return self.nf(NEWCHAIN, text(1, table), text(3, name), *hooked, *([] if policy is None else [number(5, policy)]), **more)

    def rule(self, table, chain, *expressions, flags=CREATE | APPEND, **more):
        return self.nf(NEWRULE, text(1, table), text(2, chain), attribute(4, b''.join(expressions)), flags=flags, **more)

    def set(self, table, name, id, key, size, *more, flags=0):
        return self.nf(NEWSET, text(1, table), text(2, name), number(3, flags), number(4, key), number(5, size), number(10, id), *more)

    def elements(self, table, name, *elements, kind=NEWELEM):
        return self.nf(kind, text(1, table), text(2, name), attribute(3, b''.join(attribute(1, e) for e in elements)))

    def show(self, table, family=IP):
        """All rules with their counters."""
        last = None
        for body in self.dump(TABLES << 8 | GETRULE, struct.pack('BBH', family, 0, 0) + text(1, table)):
            a = dict(attributes(body[4:]))
            if a[2] != last:
                last = a[2]
                print('  chain', last[:-1].decode())
            words = []
            for _, e in attributes(a[4]):
                part = dict(attributes(e))
                name = part[1][:-1].decode()
                data = dict(attributes(part.get(2, b'')))
                if name == 'counter':
                    words.append('counter %d %d' % (int.from_bytes(data[2], 'big'), int.from_bytes(data[1], 'big')))
                else:
                    words.append(name + ''.join(' %d:%s' % (k, v.hex()) for k, v in data.items()))
            print('   ', int.from_bytes(a[3], 'big'), ', '.join(words))

    def tuple(self, b):
        a = dict(attributes(b))
        where = dict(attributes(a[1]))
        proto = dict(attributes(a[2]))
        ports = [int.from_bytes(proto[k], 'big') for k in (2, 3) if k in proto]
        return '%d %s>%s %s' % (proto[1][0], S.inet_ntoa(where[1]), S.inet_ntoa(where[2]), ' '.join('any' if p > 20000 else str(p) for p in ports))

    def connections(self):
        lines = []
        for body in self.dump(TRACKING << 8 | 1, struct.pack('BBH', IP, 0, 0)):
            a = dict(attributes(body[4:]))
            state = '-'
            if 4 in a:
                state = dict(attributes(dict(attributes(a[4]))[1]))[1][0]
            lines.append('  %s | %s | status %x state %s mark %s' % (self.tuple(a[1]), self.tuple(a[2]), int.from_bytes(a[3], 'big'), state, a.get(8, b'').hex()))
        print('\n'.join(sorted(lines)) or '  none')

    def forget(self):
        self.do(self.nf(2, system=TRACKING, flags=0))


# ---- the network: client 10.1.0.2 -- 10.1.0.1 router 10.2.0.1 -- 10.2.0.2 server

class Place:
    """A network namespace."""

    def __init__(self, new=True):
        if new and libc.unshare(0x40000000):
            raise OSError('unshare')
        self.fd = os.open('/proc/self/ns/net', os.O_RDONLY)
        self.links = Channel(0)

    def __enter__(self):
        assert libc.setns(self.fd, 0) == 0

    def __exit__(self, *_):
        assert libc.setns(router.fd, 0) == 0

    def set(self, kind, flags, body):
        error, = self.links.do(self.links.message(kind, flags | ACK, body))
        assert error == 0, error

    def index(self, name):
        with self:
            return S.if_nametoindex(name)

    def up(self, name, address_):
        i = self.index(name)
        self.set(16, 0, link(i, 1, 1))
        if address_:
            self.set(20, CREATE, address(index=i) + attribute(1, ip(address_)) + attribute(2, ip(address_)))

    def via(self, gateway):
        self.set(24, CREATE, route() + attribute(5, ip(gateway)))


router = Place(False)
client = Place()
server = Place()
router.__exit__()
for n, (place, name) in enumerate(((client, 'in0'), (server, 'out0')), 1):
    router.set(16, CREATE | EXCL, link() + attribute(3, name) + mac(n * 16 + 1)
               + kind('veth', attribute(1, link() + attribute(3, 'eth0') + mac(n * 16 + 2) + attribute(28, struct.pack('I', place.fd)))))
    router.up(name, '10.%d.0.1' % n)
    place.up('lo', None)
    place.up('eth0', '10.%d.0.2' % n)
    # Questions about neighbours would be counted as well.
    place.set(28, CREATE, neighbour(place.index('eth0'), 0x80) + attribute(1, ip('10.%d.0.1' % n)) + attribute(2, bytes([2, 0, 0, 0, 0, n * 16 + 1])))
    router.set(28, CREATE, neighbour(router.index(name), 0x80) + attribute(1, ip('10.%d.0.2' % n)) + attribute(2, bytes([2, 0, 0, 0, 0, n * 16 + 2])))
client.via('10.1.0.1')
server.via('10.2.0.1')
with open('/proc/sys/net/ipv4/ip_forward', 'w') as f:
    f.write('1')


def ask(where, name, to, port, data=b'hello', type=S.SOCK_STREAM):
    """Connect, send, and see what happens. Returns the socket."""
    with where:
        s = Sock(name, type=type, block=True)
    s.s.settimeout(0.3)
    try:
        s.s.connect((to, port))
        if data:
            s.s.send(data)
        r = 0
    except OSError as e:
        r = errno.errorcode.get(e.errno, 'timeout')
    # The poll mask depends on whether the answer comes before or after connect(2) returns.
    print('  %s.ask(%s:%d) = %s' % (name, to, port, r))
    return s


def answer(l, name='s'):
    """Take a connection, answer it and tell where it came from."""
    l.s.settimeout(0.3)
    try:
        c, a = l.s.accept()
    except TimeoutError:
        print('  nobody came')
        return None
    print('  %s from %s' % (name, a[0]))
    c.settimeout(0.3)
    c.send(c.recv(99).upper())
    return Sock(name, real=c)


def ping(where, to):
    with where:
        s = S.socket(S.AF_INET, S.SOCK_RAW, 1)
    s.settimeout(0.3)
    s.sendto(b'\x08\0' + be(~(0x0800 + 7) & 0xffff, 2) + b'\0\7\0\0', (to, 0))
    try:
        b, a = s.recvfrom(999)
        print('  ping', to, 'answered by', a[0], b[20:22].hex())
    except TimeoutError:
        print('  ping', to, 'nothing')
    s.close()


with server:
    web = Sock('web')
    echo = Sock('echo', type=S.SOCK_DGRAM)
web.bind(inet(80, '0.0.0.0'))
web.listen()
echo.bind(inet(53, '0.0.0.0'))
local = Sock('local')
local.bind(inet(8080, '0.0.0.0'))
local.listen()
t = Tables()

title('no tables')
c = ask(client, 'c', '10.2.0.2', 80)
s = answer(web)
print(' ', c.s.recv(99))
print(' ', t.dump(TABLES << 8 | GETTABLE, struct.pack('BBH', IP, 0, 0)))
c.close(), s.close()

title('refusals')
t.batch('unknown', t.chain('t', 'c'), t.rule('t', 'c'), t.set('t', 's', 1, 7, 4), t.nf(DELTABLE, text(1, 't')))
t.batch('table', t.table('t'))
t.batch('table twice', t.table('t'), t.table('t', flags=CREATE | EXCL))
t.batch('chain types', t.chain('t', 'a', INPUT, type='nat'), t.chain('t', 'b', FORWARD, type='nat'), t.chain('t', 'c', 9), t.chain('t', 'd', INPUT, type='no'), t.chain('t', 'e', INPUT, type='route'))
t.batch('policies', t.chain('t', 'a', INPUT, policy=1), t.chain('t', 'b', policy=1), t.chain('t', 'c', INPUT, policy=5))
t.batch('nothing of a failed batch stays', t.chain('t', 'good'), t.rule('t', 'bad', COUNT))
print(' ', [len(x) for x in t.dump(TABLES << 8 | GETCHAIN, struct.pack('BBH', IP, 0, 0))])
t.batch('jumps', t.chain('t', 'x'), t.chain('t', 'y'), t.rule('t', 'x', verdict(JUMP, 'y')), t.rule('t', 'x', verdict(JUMP, 'z')))
t.batch('a circle', t.chain('t', 'x'), t.chain('t', 'y'), t.rule('t', 'x', verdict(JUMP, 'y')), t.rule('t', 'y', verdict(JUMP, 'x')), t.chain('t', 'i', INPUT), t.rule('t', 'i', verdict(JUMP, 'x')))
t.batch('registers', t.chain('t', 'x'), t.rule('t', 'x', is_(b'abcd', register=9)), t.rule('t', 'x', is_(b'', register=1)), t.rule('t', 'x', expression('nothing')), t.rule('t', 'x', expression('meta', number(1, 1), number(2, 200))), t.rule('t', 'x', network(0, 200)))
t.batch('nat outside its place', t.chain('t', 'x', INPUT), t.rule('t', 'x', to('10.0.0.1')), t.rule('t', 'x', MASQUERADE))
t.batch('in use', t.chain('t', 'x'), t.chain('t', 'y'), t.rule('t', 'x', verdict(GOTO, 'y')), t.nf(DELCHAIN, text(1, 't'), text(3, 'y')))
t.batch('delete', t.nf(DELTABLE, text(1, 't')))

title('who is to blame when a table makes no sense')
IPV4, PORT, VERDICT = 7, 13, 0xffffff00
element = lambda key, *more: value(1, key) + b''.join(more)
goes = lambda code, chain=None: attribute(2, attribute(2, number(1, code) + (text(2, chain) if chain else b'')))


def whole(words, *messages):
    t.batch(words, t.table('t'), *messages)
    t.batch('delete', t.nf(DELTABLE, text(1, 't')))


x, y, p = t.chain('t', 'x', INPUT), t.chain('t', 'y', INPUT, 5), t.chain('t', 'p')
wrong, late = to('10.0.0.1'), t.rule('t', 'x', COUNT)
ways, numbers = t.set('t', 'w', 3, PORT, 2, number(6, VERDICT), flags=8), t.set('t', 's', 1, PORT, 2)
whole('all that follow', x, t.rule('t', 'x', wrong), p, numbers, t.elements('t', 's', element(be(1, 2))), late, t.rule('t', 'p', COUNT))
whole('own errors first', x, t.rule('t', 'x', wrong), t.rule('t', 'no', COUNT), late)
whole('two chains', x, y, t.rule('t', 'y', MASQUERADE), late)
whole('unused chain', p, t.rule('t', 'p', wrong), x, t.rule('t', 'x', verdict(JUMP, 'p')))
whole('used chain', p, x, t.rule('t', 'x', verdict(JUMP, 'p')), late, t.rule('t', 'p', wrong), late)
whole('through a map', ways, x, p, t.rule('t', 'p', wrong), t.rule('t', 'x', transport(2, 2), lookup('w', to=0)), t.elements('t', 'w', element(be(1, 2), goes(JUMP, 'p'))), late)
whole('circle through a map', ways, x, p, t.rule('t', 'p', transport(2, 2), lookup('w', to=0)), t.elements('t', 'w', element(be(1, 2), goes(JUMP, 'p'))), t.rule('t', 'x', verdict(JUMP, 'p')), late)
whole('circle nobody enters', p, t.rule('t', 'p', verdict(JUMP, 'p')), x)

title('a firewall that keeps state')
t.batch('rules', t.table('f'), t.chain('f', 'forward', FORWARD, policy=DROP), t.chain('f', 'web'),
        t.rule('f', 'forward', state(ESTABLISHED | RELATED), COUNT, verdict(ACCEPT)),
        t.rule('f', 'forward', state(INVALID), COUNT, verdict(DROP)),
        t.rule('f', 'forward', into('in0'), tcp, COUNT, verdict(JUMP, 'web')),
        t.rule('f', 'forward', udp, to_port(53), COUNT, verdict(ACCEPT)),
        t.rule('f', 'forward', udp, COUNT, reject(0, 3)),
        t.rule('f', 'web', to_port(80), COUNT, verdict(ACCEPT)),
        t.rule('f', 'web', to_port(81), COUNT, reject(1, 0)),
        t.rule('f', 'web', to_port(82), COUNT, reject(0, 13)),
        t.rule('f', 'web', COUNT, verdict(RETURN)))
c = ask(client, 'c', '10.2.0.2', 80)
s = answer(web)
print(' ', c.s.recv(99))
for port in 81, 82, 83:
    ask(client, 'c%d' % port, '10.2.0.2', port).close()
u = ask(client, 'u', '10.2.0.2', 53, type=S.SOCK_DGRAM)
echo.recv()
u.close()
u = ask(client, 'u', '10.2.0.2', 54, type=S.SOCK_DGRAM)
u.error()
u.close()
ping(client, '10.2.0.2')
ask(server, 'back', '10.1.0.2', 80).close()
t.show('f')
t.connections()
c.close(), s.close()

title('what nobody knows is invalid')
t.forget()
c = ask(client, 'c', '10.2.0.2', 80)
s = answer(web)
t.forget()
s.send('late')
c.recv()
t.connections()
t.show('f')
c.reset(), s.reset()
t.batch('delete', t.nf(DELTABLE, text(1, 'f')))
t.forget()

title('a published port and masquerading')
t.batch('rules', t.table('n'),
        t.chain('n', 'pre', PREROUTING, -100, 'nat'), t.chain('n', 'out', OUTPUT, -100, 'nat'), t.chain('n', 'post', POSTROUTING, 100, 'nat'),
        t.rule('n', 'pre', tcp, to_port(8000), COUNT, to('10.2.0.2', 80)),
        t.rule('n', 'pre', tcp, to_port(8001), COUNT, load(be(8080, 2)), expression('redir', number(1, 1))),
        t.rule('n', 'pre', udp, to_port(5353), COUNT, to('10.2.0.2', 53)),
        t.rule('n', 'out', tcp, to_port(8000), COUNT, to('10.2.0.2', 80)),
        t.rule('n', 'post', source, is_(ip('10.1.0.2')), out_of('out0'), COUNT, MASQUERADE))
c = ask(client, 'c', '10.1.0.1', 8000)
s = answer(web)
print(' ', c.s.recv(99))
c.names()
t.connections()
c.close(), s.close()
c = ask(router, 'r', '10.1.0.1', 8000)
s = answer(web)
c.close(), s.close()
c = ask(client, 'c', '10.1.0.1', 8001)
s = answer(local)
print(' ', c.s.recv(99))
s.names()
c.close(), s.close()
u = ask(client, 'u', '10.1.0.1', 5353, type=S.SOCK_DGRAM)
echo.s.settimeout(0.3)
b, a = echo.s.recvfrom(99)
print(' ', b, a[0])
echo.s.sendto(b'answer', a)
print(' ', u.s.recv(99))
u.close()
ping(client, '10.2.0.2')
c = ask(client, 'c', '10.1.0.1', 9)
t.show('n')

title('errors come back through the translation')
u = ask(client, 'u', '10.2.0.2', 99, type=S.SOCK_DGRAM)
u.s.settimeout(0.3)
u.error()
u.close()
t.batch('delete', t.nf(DELTABLE, text(1, 'n')))
t.forget()

title('two clients with the same port share one address')
t.batch('rules', t.table('n'), t.chain('n', 'post', POSTROUTING, 100, 'nat'), t.rule('n', 'post', out_of('out0'), COUNT, MASQUERADE))
pair = []
for where, name in (client, 'c'), (router, 'r'):
    with where:
        x = Sock(name, type=S.SOCK_DGRAM)
    x.bind(inet(7000, '0.0.0.0'))
    x.connect(inet(53, '10.2.0.2'))
    x.send('from ' + name)
    b, a = echo.s.recvfrom(99)
    print(' ', b, a[0], 'same' if a[1] == 7000 else 'other')
    echo.s.sendto(b'to ' + name.encode(), a)
    pair.append(x)
for x in pair:
    x.s.settimeout(0.3)
    print(' ', x.s.recv(99))
    x.close()
t.batch('delete', t.nf(DELTABLE, text(1, 'n')))
t.forget()

title('sets and maps')
t.batch('table', t.table('s'), t.chain('s', 'forward', FORWARD), t.chain('s', 'known'),
        t.set('s', 'ports', 1, PORT, 2), t.elements('s', 'ports', element(be(80, 2)), element(be(81, 2))),
        t.set('s', 'nets', 2, IPV4, 4, flags=4),
        t.elements('s', 'nets', element(ip('10.2.0.0')), element(ip('10.2.1.0'), number(3, 1)), element(ip('10.9.0.0')), element(ip('10.10.0.0'), number(3, 1))),
        t.set('s', 'ways', 3, PORT, 2, number(6, VERDICT), flags=8),
        t.elements('s', 'ways', element(be(80, 2), goes(JUMP, 'known')), element(be(82, 2), goes(DROP))),
        t.rule('s', 'forward', destination, lookup('nets'), COUNT),
        t.rule('s', 'forward', destination, lookup('nets', flags=1), COUNT),
        t.rule('s', 'forward', tcp, transport(2, 2), lookup('ports'), COUNT),
        t.rule('s', 'forward', tcp, transport(2, 2), lookup('ways', to=0), COUNT),
        t.rule('s', 'known', COUNT))
t.batch('refused', t.elements('s', 'none', element(b'a')), t.elements('s', 'ports', element(b'long key')), t.elements('s', 'ports', element(be(99, 2)), kind=DELELEM),
        t.elements('s', 'ways', element(be(9, 2))), t.nf(DELSET, text(1, 's'), text(2, 'ports')), t.nf(DELCHAIN, text(1, 's'), text(3, 'known')))
t.batch('overlap', t.elements('s', 'nets', element(ip('10.2.0.128')), element(ip('10.2.2.0'), number(3, 1))))
for port in 80, 81, 82, 83:
    c = ask(client, 'c', '10.2.0.2', port, data=None)
    c.reset()
t.show('s')
for name in 'ports', 'nets', 'ways':
    for body in t.dump(TABLES << 8 | GETELEM, struct.pack('BBH', IP, 0, 0) + text(1, 's') + text(2, name)):
        a = dict(attributes(body[4:]))
        lines = sorted(' '.join('%d:%s' % (k, v.hex()) for k, v in attributes(e)) for _, e in attributes(a.get(3, b'')))
        print('  ' + name, *lines, sep='\n    ')
t.batch('delete', t.nf(DELTABLE, text(1, 's')))
t.forget()

title('ranges that touch and overlap')


def points(words):
    """`10s 20e` is the range from 10 up to 20."""
    return [element(be(int(w[:-1])), number(3, 1) if w[-1] == 'e' else b'') for w in words.split()]


for words in ('10s 20e, 10s 20e', '10s 20e, 10s 15e', '10s 20e, 15s 20e', '10s 20e, 12s 15e', '10s 20e, 5s 25e', '10s 20e, 5s 15e', '10s 20e, 15s 25e', '10s 20e, 5s 10e',
              '10s 20e, 20s 25e', '10s 20e, 5s 20e', '10s 20e 20s 30e, 10s 30e', '10s 20e 30s 40e, 20s 30e', '20s, 10s, 30s', '20e, 10e', '20e, 10s, 20s', '10s 10e, 20s'):
    t.batch('table', t.table('t'), t.set('t', 'r', 1, IPV4, 4, flags=4))
    for part in words.split(', '):
        t.batch(part, t.elements('t', 'r', *points(part)))
    t.batch('delete', t.nf(DELTABLE, text(1, 't')))


def box(a, b, c=None, d=None):
    """Two ports, or two ranges of ports."""
    both = lambda v, w: be(v, 2) + b'\0\0' + be(w, 2) + b'\0\0'
    return element(both(a, b), value(10, both(c, d)) if c else b'')


for change in ('10 10 20 20', '15 15 25 25', '12 12 15 15', '5 5 30 30', '21 10 22 20', '5 5 9 9', '15 15', '9 9', '30 30 20 40'):
    for words, kind in ('add', NEWELEM), ('delete', DELELEM):
        fields = t.set('t', 'b', 2, PORT, 8, attribute(9, attribute(2, attribute(1, number(1, 2)) * 2)), flags=4 | 0x80)
        t.batch('table', t.table('t'), fields, t.elements('t', 'b', box(10, 10, 20, 20)))
        t.batch('%s %s' % (words, change), t.elements('t', 'b', box(*map(int, change.split())), kind=kind))
        t.batch('delete', t.nf(DELTABLE, text(1, 't')))

title('marks choose a route')
router.set(24, CREATE, route(table=9, kind=6))
router.set(32, CREATE, rule(table=9) + attribute(10, 5) + attribute(6, 100))
t.batch('rules', t.table('m'), t.chain('m', 'pre', PREROUTING, -150),
        t.rule('m', 'pre', udp, to_port(53), load(struct.pack('I', 5)), expression('meta', number(3, 1), number(2, MARK)), COUNT))
u = ask(client, 'u', '10.2.0.2', 53, type=S.SOCK_DGRAM)
echo.recv()
u.close()
t.show('m')
t.batch('delete', t.nf(DELTABLE, text(1, 'm')))
u = ask(client, 'u', '10.2.0.2', 53, type=S.SOCK_DGRAM)
echo.recv()
u.close()

title('a limit')
t.batch('rules', t.table('l', family=INET), t.chain('l', 'in', INPUT, family=INET),
        t.rule('l', 'in', udp, to_port(9999), expression('limit', attribute(1, struct.pack('!Q', 1)), attribute(2, struct.pack('!Q', 3600)), number(3, 3)), COUNT, family=INET),
        t.rule('l', 'in', udp, to_port(9999), COUNT, verdict(DROP), family=INET))
for _ in range(6):
    S.socket(S.AF_INET, S.SOCK_DGRAM).sendto(b'x', ('127.0.0.1', 9999))
t.show('l', INET)
t.batch('delete', t.nf(DELTABLE, text(1, 'l'), family=INET))

title('numbers that only count within one batch')


def goto_id(n):
    return attribute(4, expression('immediate', number(1, 0), attribute(2, attribute(2, number(1, GOTO) + number(3, n)))))


def lookup_id(n, name=None):
    return attribute(4, expression('lookup', *([text(1, name)] if name else []), number(2, 1), number(4, n)))


numbered = lambda table, name, n: t.nf(NEWCHAIN, text(1, table), text(3, name), number(11, n))
in_chain = lambda table, n, *more: t.nf(NEWRULE, text(1, table), number(11, n), *more, flags=CREATE | APPEND)
in_named = lambda table, name, *more, flags=CREATE | APPEND: t.nf(NEWRULE, text(1, table), text(2, name), *more, flags=flags)
drop = lambda kind, table, n, *more: t.nf(kind, text(1, table), text(3 if kind == DELCHAIN else 2, n), *more)
two = lambda: [t.table('a'), t.table('b'), t.chain('a', 'here'), t.chain('b', 'there')]
marks = lambda table, id: t.set(table, 'marks%d' % id, id, 0, 4)
NOTHING = attribute(4)
for words, *steps in (
        ('jump by number', numbered('a', 'to', 7), in_named('a', 'here', goto_id(7))),
        ('jump to a chain of another table', numbered('b', 'to', 7), in_named('a', 'here', goto_id(7))),
        ('jump to a chain that is gone', numbered('a', 'to', 7), drop(DELCHAIN, 'a', 'to'), in_named('a', 'here', goto_id(7))),
        ('jump to a chain that came back', numbered('a', 'to', 7), drop(DELCHAIN, 'a', 'to'), t.chain('a', 'to'), in_named('a', 'here', goto_id(7))),
        ('jump to one of two with this number', numbered('a', 'to', 7), numbered('a', 'other', 7), drop(DELCHAIN, 'a', 'to'), in_named('a', 'here', goto_id(7))),
        ('the other of the two', numbered('a', 'to', 7), numbered('a', 'other', 7), drop(DELCHAIN, 'a', 'other'), in_named('a', 'here', goto_id(7))),
        ('jump to nothing', in_named('a', 'here', goto_id(7))),
        ('a number for an old chain', numbered('a', 'here', 7), t.chain('a', 'x'), in_named('a', 'x', goto_id(7))),
        ('rule by number', numbered('a', 'to', 7), in_chain('a', 7, NOTHING)),
        ('rule in another table', numbered('b', 'to', 7), in_chain('a', 7, NOTHING)),
        ('rule in a chain that is gone', numbered('a', 'to', 7), drop(DELCHAIN, 'a', 'to'), in_chain('a', 7, NOTHING)),
        ('look up by number', marks('a', 5), in_named('a', 'here', lookup_id(5))),
        ('look up in another table', marks('b', 5), in_named('a', 'here', lookup_id(5))),
        ('look up in a set that is gone', marks('a', 5), drop(DELSET, 'a', 'marks5'), in_named('a', 'here', lookup_id(5))),
        ('a wrong name with a good number', marks('a', 5), in_named('a', 'here', lookup_id(5, 'nowhere'))),
        ('elements by number', marks('a', 5), t.nf(NEWELEM, text(1, 'a'), number(4, 5), attribute(3))),
        ('elements by the second number of a set', marks('a', 5), t.set('a', 'marks5', 6, 0, 4), t.nf(NEWELEM, text(1, 'a'), number(4, 6), attribute(3))),
        ('one number for two sets', marks('a', 5), t.set('a', 'more', 5, 0, 8), drop(DELSET, 'a', 'marks5'), t.nf(NEWELEM, text(1, 'a'), number(4, 5), attribute(3))),
        ('elements in another table', marks('b', 5), t.nf(NEWELEM, text(1, 'a'), number(4, 5), attribute(3))),
        ('elements of a set that is gone', marks('a', 5), drop(DELSET, 'a', 'marks5'), t.nf(NEWELEM, text(1, 'a'), number(4, 5), attribute(3))),
        ('next to a rule', in_named('a', 'here', number(9, 3), NOTHING), in_named('a', 'here', number(10, 3), NOTHING)),
        ('next to a rule elsewhere', in_named('b', 'there', number(9, 3), NOTHING), in_named('a', 'here', number(10, 3), NOTHING)),
        ('next to a rule in another chain', t.chain('a', 'x'), in_named('a', 'x', number(9, 3), NOTHING), in_named('a', 'here', number(10, 3), NOTHING)),
        ('next to a rule that is gone', in_named('a', 'here', number(9, 3), NOTHING), drop(DELRULE, 'a', 'here', number(9, 3)), in_named('a', 'here', number(10, 3), NOTHING)),
        ('next to one that was in the middle', *(in_named('a', 'here', number(9, n), NOTHING) for n in range(3)), drop(DELRULE, 'a', 'here', number(9, 1)),
         in_named('a', 'here', number(10, 1), NOTHING), in_named('a', 'here', number(10, 1), NOTHING, flags=CREATE)),
        ('next to several that are gone', *(in_named('a', 'here', number(9, n), NOTHING) for n in range(4)), *(drop(DELRULE, 'a', 'here', number(9, n)) for n in (1, 2)),
         in_named('a', 'here', number(10, 2), NOTHING), in_named('a', 'here', number(10, 1), NOTHING, flags=CREATE)),
        ('one number for two rules', *(in_named('a', 'here', number(9, 1), NOTHING) for n in range(3)), in_named('a', 'here', number(10, 1), NOTHING), drop(DELRULE, 'a', 'here', number(9, 1))),
        ('delete by number', in_named('a', 'here', number(9, 3), NOTHING), drop(DELRULE, 'a', 'here', number(9, 3))),
        ('delete twice', in_named('a', 'here', number(9, 3), NOTHING), drop(DELRULE, 'a', 'here', number(9, 3)), drop(DELRULE, 'a', 'here', number(9, 3))),
        ('delete a rule elsewhere', in_named('b', 'there', number(9, 3), NOTHING), drop(DELRULE, 'a', 'here', number(9, 3))),
        ('delete a rule of another chain', t.chain('a', 'x'), in_named('a', 'x', number(9, 3), NOTHING), drop(DELRULE, 'a', 'here', number(9, 3))),
        ('a table that is gone', numbered('b', 'to', 7), t.nf(DELTABLE, text(1, 'b')), t.table('b'), in_chain('b', 7, NOTHING))):
    t.batch('tables', *two())
    t.batch(words, *steps)
    t.show('a')
    t.batch('delete', *(t.nf(DELTABLE, text(1, n)) for n in 'ab'))
