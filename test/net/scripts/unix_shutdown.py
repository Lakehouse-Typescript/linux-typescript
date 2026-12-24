"""What the ends of a unix socket connection see when one of them was shut down before it connected."""
import errno
import itertools
import select
import socket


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


ALL = (None, socket.SHUT_RD, socket.SHUT_WR, socket.SHUT_RDWR)
number = 0
for kind in socket.SOCK_STREAM, socket.SOCK_SEQPACKET, socket.SOCK_DGRAM:
    for before, mine, other in itertools.product(ALL, ALL, ALL):
        number += 1
        name = b'\0shut%d' % number
        listener, client = socket.socket(socket.AF_UNIX, kind), socket.socket(socket.AF_UNIX, kind)
        listener.bind(name)
        if kind != socket.SOCK_DGRAM:
            listener.listen(1)
        if before is not None:
            client.shutdown(before)
        client.connect(name)
        ends = client, listener if kind == socket.SOCK_DGRAM else listener.accept()[0]
        out = [mask(s) for s in ends]
        for s, how in zip(ends, (mine, other)):
            if how is not None:
                out.append(tried(lambda: s.shutdown(how)))
            out += [mask(s) for s in ends]
        for s in ends:
            out += [tried(lambda: s.recv(9, socket.MSG_DONTWAIT)), tried(lambda: s.send(b'x', socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL))]
        print(int(kind), before, mine, other, *out, *(tried(lambda: s.recv(9, socket.MSG_DONTWAIT)) for s in ends))
