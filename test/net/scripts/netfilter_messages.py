"""Builders for messages about tables and connections, and a socket to send them."""
import errno
import socket as S
import struct

from netlink_messages import attribute, ip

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
