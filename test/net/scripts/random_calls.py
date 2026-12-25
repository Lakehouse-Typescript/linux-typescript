"""Random sequences of socket calls. Prints every result, and the poll masks that changed.

The same seed always gives the same calls, so the output of two kernels can be compared.
Nothing blocks, and nothing here depends on time or on the size of buffers. Small pieces of
TCP data go out at once (TCP_NODELAY), because otherwise they wait for acknowledgements.
usage: random_calls.py FIRST_SEED SEQUENCES CALLS [KIND,KIND...]
"""
import ctypes, errno, fcntl, os, random, select, socket, struct, sys

libc = ctypes.CDLL(None, use_errno=True)
TCP, UDP, STREAM, DGRAM, SEQPACKET = 'tcp', 'udp', 'stream', 'dgram', 'seqpacket'
LITE, PING, RAW, ICMP = 'udplite', 'ping', 'raw', 'icmp'
TCP6, UDP6, LITE6, PING6, RAW6, ICMP6 = 'tcp6', 'udp6', 'udplite6', 'ping6', 'raw6', 'icmp6'
KINDS = {TCP: (2, 1), UDP: (2, 2), STREAM: (1, 1), DGRAM: (1, 2), SEQPACKET: (1, 5), LITE: (2, 2, 136), PING: (2, 2, 1), RAW: (2, 3, 200), ICMP: (2, 3, 1),
         TCP6: (10, 1), UDP6: (10, 2), LITE6: (10, 2, 136), PING6: (10, 2, 58), RAW6: (10, 3, 200), ICMP6: (10, 3, 58)}
# How much in front of the data is different each time.
HEADERS = {PING: 8, RAW: 20, PING6: 8}
FLAGS = {0x1: 'OOB', 0x2: 'PEEK', 0x20: 'TRUNC', 0x40: 'DONTWAIT', 0x100: 'WAITALL', 0x4000: 'NOSIGNAL', 0x8000: 'MORE'}
show_flags = lambda f: '|'.join(n for b, n in FLAGS.items() if f & b) or '0'


def result(r):
    return errno.errorcode[ctypes.get_errno()] if r < 0 else r


def mapped(address):
    return address[8:20] == b'\0' * 10 + b'\xff\xff'


class Sequence:
    def __init__(self, seed, kinds):
        self.r = random.Random(seed)
        self.seed = seed
        self.kinds = kinds
        self.fds = []  # [fd, kind, last poll mask]
        self.port = 2000 + seed * 4 % 28000
        self.urgent = False
        # What a TCP socket was used for. Kernels do not agree about those that change from client to server or back.
        self.roles = {}

    def address(self, kind):
        r = self.r
        if KINDS[kind][0] == 2:
            if r.random() < 0.05:
                return struct.pack('H14x', 0)
            ip = r.choice(['127.0.0.1', '127.0.0.1', '127.0.0.1', '127.0.0.2', '0.0.0.0'])
            port = 0 if r.random() < 0.05 else self.port + r.randrange(3)
            return struct.pack('!2s H4s8x', struct.pack('H', 2), port, socket.inet_aton(ip))
        if KINDS[kind][0] == 10:
            if r.random() < 0.05:
                return struct.pack('H26x', 0)
            port = 0 if r.random() < 0.05 else self.port + r.randrange(3)
            if r.random() < 0.04:
                return struct.pack('!2s H4s8x', struct.pack('H', 2), port, socket.inet_aton('127.0.0.1'))
            ip = r.choice(['::1', '::1', '::1', '::1', '::', '::ffff:127.0.0.1', '::ffff:127.0.0.1', '::ffff:0.0.0.0'])
            return struct.pack('!2s H I16s4x', struct.pack('H', 10), port, 0, socket.inet_pton(10, ip))
        if r.random() < 0.03:
            return struct.pack('H', r.choice([0, 1, 2]))
        return struct.pack('H', 1) + b'\0t%d.%d' % (self.seed, r.randrange(3))

    def show(self, b):
        if len(b) < 2:
            return repr(b)
        family = struct.unpack_from('H', b)[0]
        if family == 2 and len(b) == 16:
            port = struct.unpack_from('!H', b, 2)[0]
            return '%s:%s' % (socket.inet_ntoa(b[4:8]), port - self.port if 0 <= port - self.port < 3 else 'any' if port else 'none')
        if family == 10 and len(b) == 28:
            port = struct.unpack_from('!H', b, 2)[0]
            return '[%s]:%s' % (socket.inet_ntop(10, b[8:24]), port - self.port if 0 <= port - self.port < 3 else 'any' if port else 'none')
        if family == 1 and b[2:4] != b'\0t' and len(b) == 8:
            return 'autobound'
        return '%d %r' % (family, b[2:].split(b'.')[-1])

    def name(self, call, fd):
        b, n = ctypes.create_string_buffer(128), ctypes.c_uint(128)
        r = call(fd, b, ctypes.byref(n))
        return result(r) if r < 0 else self.show(b.raw[:n.value])

    def option(self, fd, level, name):
        v, n = ctypes.c_int(-1), ctypes.c_uint(4)
        r = libc.getsockopt(fd, level, name, ctypes.byref(v), ctypes.byref(n))
        return result(r) if r < 0 else v.value

    def step(self):
        r = self.r
        if not self.fds or (len(self.fds) < 7 and r.random() < 0.12):
            kind = r.choice(self.kinds)
            family, type, *protocol = KINDS[kind]
            if family == 1 and r.random() < 0.4:
                pair = (ctypes.c_int * 2)()
                libc.socketpair(1, type | 0o4000, 0, pair)
                self.fds += [[pair[0], kind, None], [pair[1], kind, None]]
                return 'socketpair %s' % kind
            fd = libc.socket(family, type | 0o4000, *protocol or [0])
            if kind in (TCP, TCP6):
                libc.setsockopt(fd, 6, 1, struct.pack('i', 1), 4)
            self.fds.append([fd, kind, None])
            return 'socket %s' % kind
        # The first ones are used more, so that they get somewhere.
        i = min(r.randrange(len(self.fds)), r.randrange(len(self.fds)))
        fd, kind, _ = self.fds[i]
        op = r.choice(OPS)
        return '%d %s' % (i, getattr(self, op)(i, fd, kind))

    def close(self, i, fd, kind):
        if self.r.random() < 0.5:
            return self.names(i, fd, kind)
        del self.fds[i]
        self.roles.pop(fd, None)
        self.roles.pop((fd, 'peer'), None)
        return 'close %s' % result(libc.close(fd))

    def bind(self, i, fd, kind):
        a = self.address(kind)
        return 'bind %s = %s' % (self.show(a), result(libc.bind(fd, a, len(a))))

    def other_role(self, fd, kind, role):
        return kind == TCP6 and self.roles.setdefault(fd, role) != role

    def connect(self, i, fd, kind):
        a = self.address(kind)
        if kind in (RAW6, ICMP6) and mapped(a) and a[20:24] == bytes(4):
            # Which address that is depends on the own one in a strange way.
            a = a[:20] + b'\x7f\0\0\1' + a[24:]
        # A socket that tried IPv4 once sends nothing at all to an IPv6 address.
        if self.other_role(fd, kind, 'client') or (kind == TCP6 and self.roles.setdefault((fd, 'peer'), mapped(a)) != mapped(a)):
            return 'names %s' % self.name(libc.getsockname, fd)
        return 'connect %s = %s' % (self.show(a), result(libc.connect(fd, a, len(a))))

    def listen(self, i, fd, kind):
        n = self.r.randrange(3)
        if self.other_role(fd, kind, 'server'):
            return 'names %s' % self.name(libc.getsockname, fd)
        return 'listen %d = %s' % (n, result(libc.listen(fd, n)))

    def accept(self, i, fd, kind):
        b, n = ctypes.create_string_buffer(128), ctypes.c_uint(128)
        r = libc.accept4(fd, b, ctypes.byref(n), 0o4000)
        if r < 0:
            return 'accept = %s' % result(r)
        self.fds.append([r, kind, None])
        return 'accept from %s' % self.show(b.raw[:n.value])

    def message(self, kind, data):
        """Most of what is sent as ICMP is an echo request or an answer."""
        if kind == PING and self.r.random() < 0.8:
            return struct.pack('!BBHHH', 8, 0, 0, 0, 1) + data
        if kind in (PING6, ICMP6) and self.r.random() < 0.8:
            return struct.pack('!BBHHH', self.r.choice([128, 128, 129, 1, 200]) if kind == ICMP6 else 128, 0, 0, self.port if kind == ICMP6 else 0, 1) + data
        if kind == ICMP and self.r.random() < 0.8:
            head = struct.pack('!BBHHH', self.r.choice([0, 8, 13, 40]), 0, 0, self.port, 1) + data
            total = sum(struct.unpack('!%dH' % ((len(head) + 1) // 2), head + b'\0' * (len(head) % 2)))
            total = (total & 0xffff) + (total >> 16)
            return head[:2] + struct.pack('!H', 0xffff & ~((total & 0xffff) + (total >> 16))) + head[4:]
        return data

    def send(self, i, fd, kind):
        r = self.r
        flags = 0x4000 | r.choice([0, 0, 0, 0, 0, 1, 0x8000])
        data = self.message(kind, bytes([97 + r.randrange(26)]) * r.choice([0, 1, 2, 3, 10, 100, 1000]))
        if kind == ICMP6 and flags & 0x8000:
            # Over loopback, Linux loses messages with pieces of odd size.
            data += b'z' * (len(data) % 2)
        n = libc.send(fd, data, len(data), flags)
        self.urgent |= n > 0 and flags & 1 and kind == STREAM
        return 'send %d %s = %s' % (len(data), show_flags(flags), result(n))

    def sendto(self, i, fd, kind):
        a = self.address(kind)
        data = self.message(kind, b'z' * self.r.choice([0, 1, 5, 50]))
        n = libc.sendto(fd, data, len(data), 0x4000, a, len(a))
        return 'sendto %d %s = %s' % (len(data), self.show(a), result(n))

    def recv(self, i, fd, kind):
        r = self.r
        flags = r.choice([0, 0, 0, 0, 2, 2, 0x20, 1, 0x100, 3])
        size = r.choice([1 if flags & 2 and kind == STREAM else 0, 1, 2, 5, 50, 3000, 3000])
        b, a, n = ctypes.create_string_buffer(3000), ctypes.create_string_buffer(128), ctypes.c_uint(128)
        got = libc.recvfrom(fd, b, size, flags, a, ctypes.byref(n))
        data = b.raw[HEADERS.get(kind, 0):max(0, min(got, size))]
        # Truncated bytes of a stream are thrown away, there is nothing to see. ICMP can hold whole headers.
        text = '' if got <= 0 or (flags & 0x20 and kind in (TCP, TCP6)) or kind in (ICMP, ICMP6) else ''.join('%c%d' % (c, len(p)) for c, p in runs(data))
        return 'recv %d %s = %s %s from %s' % (size, show_flags(flags), result(got), text, self.show(a.raw[:n.value]) if got >= 0 and n.value else '-')

    def shutdown(self, i, fd, kind):
        how = self.r.choice([0, 1, 1, 2])
        return 'shutdown %d = %s' % (how, result(libc.shutdown(fd, how)))

    def names(self, i, fd, kind):
        return 'names %s %s' % (self.name(libc.getsockname, fd), self.name(libc.getpeername, fd))

    def get(self, i, fd, kind):
        r = self.r
        level, name = r.choice([(1, 4), (1, 4), (1, 4), (1, 30), (1, 3), (1, 18), (1, 2), (1, 10), (6, 1), (6, 3)])
        if level == 6 and kind not in (TCP, TCP6):
            level, name = 1, 4
        if KINDS[kind][0] == 10 and r.random() < 0.3:
            level, name = 41, r.choice([26, 26, 16, 49, 67, 24, 1])
        return 'option %d/%d is %s' % (level, name, self.option(fd, level, name))

    def set(self, i, fd, kind):
        r = self.r
        level, name, value = r.choice([(1, 2, 1), (1, 2, 1), (1, 2, 0), (1, 15, 1), (1, 10, 1), (1, 10, 0), (1, 18, 5), (1, 18, 1), (1, 9, 1), (6, 3, 1), (6, 3, 0), (1, 13, None)])
        if level == 6 and kind not in (TCP, TCP6):
            level, name, value = 1, 2, 1
        if KINDS[kind][0] == 10 and r.random() < 0.4:
            level, name, value = r.choice([(41, 26, 0), (41, 26, 1), (41, 16, 5), (41, 16, -1), (41, 67, 7), (41, 1, 2), (41, 1, 10)])
        v = struct.pack('ii', r.randrange(2), 0) if value is None else struct.pack('i', value)
        return 'set %d/%d %s = %s' % (level, name, v.hex(), result(libc.setsockopt(fd, level, name, v, len(v))))

    def ioctl(self, i, fd, kind):
        name, code = self.r.choice([('waiting', 0x541B), ('waiting', 0x541B), ('at mark', 0x8905)])
        if name == 'waiting' and self.urgent and kind == STREAM:
            # Linux goes on counting an urgent byte that was thrown away.
            return 'waiting'
        v = ctypes.c_int(-1)
        r = libc.ioctl(fd, ctypes.c_ulong(code), ctypes.byref(v))
        return '%s %s' % (name, result(r) if r < 0 else v.value)

    def polls(self):
        p = select.poll()
        for fd, _, _ in self.fds:
            p.register(fd, 0x3fff & ~0x20)
        got = dict(p.poll(0))
        out = []
        for i, f in enumerate(self.fds):
            mask = got.get(f[0], 0)
            if mask != f[2]:
                f[2] = mask
                out.append('%d:%x' % (i, mask))
        return ' '.join(out)

    def run(self, count):
        print('# sequence', self.seed)
        for _ in range(count):
            line = self.step()
            print('%s [%s]' % (line, self.polls()))
        for fd, _, _ in self.fds:
            os.close(fd)


def runs(data):
    out = []
    for c in data:
        if out and out[-1][0] == c:
            out[-1][1].append(c)
        else:
            out.append((c, [c]))
    return [(chr(c), p) for c, p in out]


OPS = ['close', 'bind', 'bind', 'connect', 'connect', 'connect', 'listen', 'listen', 'accept', 'accept', 'accept', 'send', 'send', 'send', 'send',
       'sendto', 'recv', 'recv', 'recv', 'recv', 'shutdown', 'names', 'get', 'set', 'ioctl']

first, sequences, calls = map(int, sys.argv[1:4])
if len(sys.argv) > 4 and PING in sys.argv[4]:  # which is about IPv6 too
    with open('/proc/sys/net/ipv4/ping_group_range', 'w') as f:
        f.write('0 0')
families = [[TCP], [UDP], [STREAM], [DGRAM], [SEQPACKET], [STREAM, DGRAM, SEQPACKET], [TCP, UDP]]
for seed in range(first, first + sequences):
    kinds = sys.argv[4].split(',') if len(sys.argv) > 4 else families[seed % len(families)]
    Sequence(seed, kinds).run(calls)
    sys.stdout.flush()
