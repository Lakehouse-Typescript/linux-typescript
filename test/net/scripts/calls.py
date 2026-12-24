"""Sockets that print every call, its result, and the poll mask afterwards.

The scripts beside this one run twice: against the kernel of the machine and
against ours. Both must print the same, so ports that the kernel chose are
printed as "any", and nothing depends on time.
"""
import ctypes
import errno
import select
import socket as S
import struct

libc = ctypes.CDLL(None, use_errno=True)
QUIET = S.MSG_NOSIGNAL
MORE, PEEK, TRUNC, OOB = S.MSG_MORE, S.MSG_PEEK, S.MSG_TRUNC, S.MSG_OOB
LAST_FIXED_PORT = 20000


def word(r):
    """An errno by its name, anything else as it is."""
    return errno.errorcode.get(ctypes.get_errno(), '?') if r < 0 else r


def inet(port, ip='127.0.0.1'):
    return struct.pack('!2sH4s8x', b'\2\0', port, S.inet_aton(ip))


def unix(name):
    """An abstract name."""
    return b'\1\0\0' + name.encode()


UNSPEC = b'\0' * 16


def tell_address(a):
    if isinstance(a, bytes):
        a = a.decode('latin1')
    if isinstance(a, str):
        return repr(a)
    if not a:
        return '-'
    return '%s:%s' % (a[0], 'none' if a[1] == 0 else 'any' if a[1] > LAST_FIXED_PORT else a[1])


class Sock:
    def __init__(self, name, family=S.AF_INET, type=S.SOCK_STREAM, real=None, block=False):
        self.name = name
        self.s = real or S.socket(family, type)
        self.s.setblocking(block)

    def mask(self):
        p = select.poll()
        # POLLNVAL cannot be asked for, and POLLMSG means nothing.
        p.register(self.s, 0x3bdf)
        got = p.poll(0)
        return '%x' % got[0][1] if got else '0'

    def tell(self, call, r):
        print('  %s.%s = %s [%s]' % (self.name, call, r, self.mask() if self.s.fileno() >= 0 else '-'))
        return r

    def bind(self, a):
        return self.tell('bind(%s)' % self.where(a), word(libc.bind(self.s.fileno(), a, len(a))))

    def connect(self, a):
        return self.tell('connect(%s)' % self.where(a), word(libc.connect(self.s.fileno(), a, len(a))))

    def where(self, a):
        if a[:2] == b'\1\0':
            return repr(a[2:].decode('latin1'))
        if a[:2] == b'\0\0':
            return 'nothing'
        if a[:2] != b'\2\0' or len(a) < 8:
            return a.hex()
        return tell_address((S.inet_ntoa(a[4:8]), struct.unpack('!H', a[2:4])[0]))

    def listen(self, n=5):
        return self.tell('listen(%d)' % n, word(libc.listen(self.s.fileno(), n)))

    def accept(self, name):
        try:
            c, a = self.s.accept()
        except OSError as e:
            self.tell('accept()', errno.errorcode[e.errno])
            return None
        self.tell('accept()', tell_address(a))
        return Sock(name, real=c)

    def send(self, data=b'x', flags=0, to=None):
        if isinstance(data, str):
            data = data.encode()
        shown = data if len(data) < 20 else '%d bytes' % len(data)
        if to is None:
            r = libc.send(self.s.fileno(), data, len(data), flags | QUIET)
        else:
            r = libc.sendto(self.s.fileno(), data, len(data), flags | QUIET, to, len(to))
        return self.tell('send(%s, %x%s)' % (shown, flags, '' if to is None else ', ' + self.where(to)), word(r))

    def recv(self, n=99, flags=0):
        b = ctypes.create_string_buffer(n + 1)
        r = libc.recv(self.s.fileno(), b, n, flags)
        return self.tell('recv(%d, %x)' % (n, flags), word(r) if r < 0 else (r, b.raw[:min(r, n, 20)]))

    def shutdown(self, how):
        return self.tell('shutdown(%d)' % how, word(libc.shutdown(self.s.fileno(), how)))

    def option(self, level, name, value):
        self.s.setsockopt(level, name, value)
        return self

    def reuse(self):
        return self.option(S.SOL_SOCKET, S.SO_REUSEADDR, 1)

    def error(self):
        e = self.s.getsockopt(S.SOL_SOCKET, S.SO_ERROR)
        return self.tell('error', errno.errorcode.get(e, 0))

    def names(self):
        try:
            peer = tell_address(self.s.getpeername())
        except OSError as e:
            peer = errno.errorcode[e.errno]
        return self.tell('names', '%s %s' % (tell_address(self.s.getsockname()), peer))

    def port(self):
        return self.s.getsockname()[1]

    def look(self):
        print('  %s [%s]' % (self.name, self.mask()))

    def close(self):
        self.s.close()
        print('  %s.close()' % self.name)

    def reset(self):
        """Close with an RST."""
        self.option(S.SOL_SOCKET, S.SO_LINGER, struct.pack('ii', 1, 0))
        self.close()


def pair(type, a='a', b='b'):
    x, y = S.socketpair(S.AF_UNIX, type)
    return Sock(a, real=x), Sock(b, real=y)


def tcp_pair(a='a', b='b'):
    """`a` connected, `b` accepted."""
    with S.socket() as l:
        l.bind(('127.0.0.1', 0))
        l.listen()
        x = S.socket()
        x.setsockopt(S.IPPROTO_TCP, S.TCP_NODELAY, 1)
        x.connect(l.getsockname())
        y = l.accept()[0]
        y.setsockopt(S.IPPROTO_TCP, S.TCP_NODELAY, 1)
    return Sock(a, real=x), Sock(b, real=y)


def udp_pair(a='a', b='b'):
    x, y = S.socket(S.AF_INET, S.SOCK_DGRAM), S.socket(S.AF_INET, S.SOCK_DGRAM)
    x.bind(('127.0.0.1', 0))
    y.bind(('127.0.0.1', 0))
    x.connect(y.getsockname())
    y.connect(x.getsockname())
    return Sock(a, real=x), Sock(b, real=y)


def title(*words):
    print('#', *words)


def play(steps, moves):
    """Each letter of `steps` is a key of `moves`."""
    for c in steps:
        moves[c]()
