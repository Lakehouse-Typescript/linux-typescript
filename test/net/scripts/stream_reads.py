"""How reads of a stream that want more than there is treat errors, and whether peeking waits."""
import ctypes
import errno
import fcntl
import select
import socket
import struct
import time

OOB, PEEK, WAITALL, DONTWAIT = socket.MSG_OOB, socket.MSG_PEEK, socket.MSG_WAITALL, socket.MSG_DONTWAIT
SO_PEEK_OFF = 42


def tried(f):
    try:
        return f()
    except OSError as e:
        return errno.errorcode[e.errno]


def mask(s):
    p = select.poll()
    p.register(s, 0x7fff & ~select.POLLNVAL)
    r = p.poll(0)
    return hex(r[0][1]) if r else 0


def pair(kind):
    if kind == 'unix':
        return socket.socketpair()
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        a = socket.socket()
        a.connect(listener.getsockname())
        return a, listener.accept()[0]


for kind in 'unix', 'tcp':
    for flags in 0, DONTWAIT, WAITALL, WAITALL | DONTWAIT, PEEK, PEEK | WAITALL:
        for want, low in (4, 1), (4, 5), (5, 1), (5, 5), (5, 7), (9, 1), (9, 5), (9, 7):
            a, b = pair(kind)
            a.setsockopt(socket.SOL_SOCKET, socket.SO_RCVLOWAT, low)
            # The other end closes with something unread, which is an error here.
            a.send(b'unread')
            b.send(b'hello')
            select.select([b], [], [])
            b.close()
            time.sleep(0.002)
            out = [mask(a)]
            for f in flags, flags | DONTWAIT, DONTWAIT:
                out += [tried(lambda: a.recv(want, f)), mask(a)]
            print(kind, hex(flags), want, low, *out)
            a.close()
for kind in 'unix', 'tcp':
    for offset in -1, 0, 2:
        for flags, low in (PEEK, 1), (PEEK, 7), (PEEK | WAITALL, 1):
            for pieces in [b'12345'], [b'123', b'45']:
                a, b = pair(kind)
                for p in pieces:
                    b.send(p)
                time.sleep(0.002)
                a.setsockopt(socket.SOL_SOCKET, socket.SO_RCVLOWAT, low)
                a.setsockopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, struct.pack('ll', 0, 60000))
                a.setsockopt(socket.SOL_SOCKET, SO_PEEK_OFF, offset)
                start = time.monotonic()
                got = tried(lambda: a.recv(9, flags))
                print(kind, offset, hex(flags), low, len(pieces), got, 'waited' if time.monotonic() - start > 0.05 else 'at once', a.getsockopt(socket.SOL_SOCKET, SO_PEEK_OFF))

# Python does not even ask the system for nothing.
libc = ctypes.CDLL(None, use_errno=True)
for inline in 0, 1:
    for flags in OOB, OOB | PEEK:
        for where, size in (None, 0), (8, 0), (8, 1), (8, 5):
            a, b = pair('tcp')
            a.setsockopt(socket.SOL_SOCKET, socket.SO_OOBINLINE, inline)
            b.send(b'abU', OOB)
            b.send(b'cd')
            out = [mask(a)]
            for i in 0, 1:
                ctypes.set_errno(0)
                out += [libc.recv(a.fileno(), ctypes.c_void_p(where), size, flags), errno.errorcode.get(ctypes.get_errno()), mask(a)]
            print('urgent', inline, hex(flags), where, size, *out)


def unsent(s):
    return struct.unpack('i', fcntl.ioctl(s, 0x894b, b'\0' * 4))[0]


# Data that may wait goes out at once while the other side has not confirmed an urgent byte. A socket
# that is connected to itself confirms late.
MORE = 0x8000
for own in 0, 1:
    for cork in 0, 1:
        for steps in 'm', '2m', '2Um', '2Urm', '2Umrm', '2UmUm', '2UnUm':
            a, b = pair('tcp')
            if own:
                a.close()
                a = b = socket.socket()
                a.bind(('127.0.0.1', 0))
                a.connect(a.getsockname())
            a.setblocking(False)
            b.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            b.setsockopt(socket.IPPROTO_TCP, socket.TCP_CORK, cork)
            out = []
            for step in steps:
                if step == 'r':
                    out.append(tried(lambda: a.recv(99)))
                else:
                    b.send(*{'m': (b'mm', MORE), '2': (b'ab',), 'U': (b'U', OOB), 'n': (b'n',)}[step])
                out.append('%s %d' % (step, unsent(b)))
            print('held back', own, cork, *out)
