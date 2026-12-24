"""Messages put together with MSG_MORE on raw and ping sockets, what is checked first, and ping sockets with one identifier."""
import errno
import itertools
import socket as S
import struct

MORE, OOB = 0x8000, S.MSG_OOB
RAW, ICMP, PING = (S.SOCK_RAW, 200), (S.SOCK_RAW, 1), (S.SOCK_DGRAM, 1)
ECHO = struct.pack('!BBHHH', 8, 0, 0, 1, 2)
HERE, THERE, NOWHERE = ('127.0.0.1', 0), ('127.0.0.2', 0), ('10.1.1.1', 0)
# Only counts inside this network namespace.
with open('/proc/sys/net/ipv4/ping_group_range', 'w') as f:
    f.write('0 9')


def tried(call, *arguments):
    try:
        return call(*arguments) or 0
    except OSError as e:
        return errno.errorcode[e.errno]


def checksum(b):
    n = sum(struct.unpack('!%dH' % ((len(b) + 1) // 2), b + b'\0' * (len(b) % 2)))
    while n >> 16:
        n = (n & 65535) + (n >> 16)
    return n


def arrived(wire, kind):
    out = []
    while True:
        try:
            p, (source, _) = wire.recvfrom(1 << 16)
        except BlockingIOError:
            return out
        b = p[20:]
        if b[:1] == b'\0' and kind != RAW:
            continue  # An answer.
        if kind != RAW:
            # The identifier of a ping socket is any number.
            b = b[:2] + (b' right ' if checksum(b) == 65535 else b' wrong ') + (b'' if kind == PING else b[4:6]) + b[6:]
        out.append('%s>%s tos %d ttl %d size %d %s' % (source[-1], p[19], p[1], p[8], len(p), b[:24].hex()))


def play(title, kind, *steps):
    wire = S.socket(S.AF_INET, S.SOCK_RAW, kind[1])
    wire.setblocking(False)
    wire.setsockopt(S.SOL_SOCKET, S.SO_RCVBUF, 1 << 18)
    s = S.socket(S.AF_INET, *kind)
    s.setblocking(False)
    print('#', title)
    for what, *a in steps:
        if what == 'send':
            data, flags, to = a
            data = b'' if data is None else (b'' if kind == RAW else ECHO) + data
            r = tried(s.send, data, flags) if to is None else tried(s.sendto, data, flags, to)
        else:
            r = tried(getattr(s, what), *a)
        print(' ', what, str(a)[:70], '=', r, s.getsockopt(S.SOL_SOCKET, S.SO_ERROR), *arrived(wire, kind))
    s.close()
    print('  the end', *arrived(wire, kind))


for name, kind in ('raw', RAW), ('icmp', ICMP), ('ping', PING):
    def go(title, *steps):
        play(name + ' ' + title, kind, *steps)
    go('two', ('send', b'ab', MORE, HERE), ('send', b'cd', 0, HERE))
    go('three', ('send', b'ab', MORE, HERE), ('send', b'c', MORE, HERE), ('send', b'e', 0, HERE), ('send', b'f', 0, HERE))
    go('another place', ('send', b'ab', MORE, HERE), ('send', b'cd', 0, THERE))
    go('no way', ('send', b'ab', MORE, HERE), ('send', b'cd', 0, NOWHERE), ('send', b'ef', 0, HERE))
    go('connected', ('connect', HERE), ('send', b'ab', MORE, None), ('connect', THERE), ('send', b'cd', 0, None))
    go('nobody', ('send', b'ab', 0, None), ('send', b'ab', MORE, HERE), ('send', b'cd', 0, None), ('send', b'ef', 0, HERE))
    go('urgent', ('send', b'ab', OOB, HERE), ('send', b'ab', MORE, HERE), ('send', b'cd', OOB, HERE), ('send', b'ef', 0, HERE))
    go('empty', ('send', b'', MORE, HERE), ('send', b'', 0, HERE), ('send', b'x', MORE, HERE), ('send', None, 0, HERE), ('send', b'y', 0, HERE))
    go('left behind', ('send', b'x', MORE, HERE), ('send', b'x', MORE, HERE))
    go('settings', ('send', b'x', MORE, HERE), ('setsockopt', 0, S.IP_TOS, 16), ('setsockopt', 0, S.IP_TTL, 9), ('send', b'x', 0, HERE), ('send', b'x', 0, HERE))
    # A real system sometimes gets the checksum of a long echo request wrong, depending on what was sent before.
    long = 400 if kind == PING else 40000
    go('large', ('send', b'x' * long, MORE, HERE), ('send', b'y' * long, 0, HERE), ('send', b'y', 0, HERE))
    go('too large', ('send', b'x', MORE, HERE), ('send', b'y' * 65600, 0, HERE), ('send', b'y' * 65600, OOB, HERE), ('send', b'y', 0, HERE))
    go('shut', ('connect', HERE), ('send', b'x', MORE, None), ('shutdown', 1), ('send', b'y', 0, None), ('send', None, 0, None), ('send', b'z', OOB, None))
    go('own header', ('send', b'x', MORE, HERE), ('setsockopt', 0, S.IP_HDRINCL, 1), ('send', b'y' * 40, 0, HERE), ('setsockopt', 0, S.IP_HDRINCL, 0), ('send', b'z', 0, HERE))

print('# one identifier')
for reuse in itertools.product((0, 1), repeat=2):
    for first, second in itertools.product(('127.0.0.1', '0.0.0.0'), ('127.0.0.1', '127.0.0.2', '0.0.0.0')):
        a, b = S.socket(S.AF_INET, *PING), S.socket(S.AF_INET, *PING)
        for s, value in (a, reuse[0]), (b, reuse[1]):
            s.setblocking(False)
            s.setsockopt(S.SOL_SOCKET, S.SO_REUSEADDR, value)
        out = [tried(a.bind, (first, 5)), tried(b.bind, (second, 5))]
        for s in a, b:
            tried(s.sendto, ECHO, HERE)
        # Answers go to the socket that came last.
        for s in a, a, b, b:
            out.append(tried(lambda: len(s.recv(99))))
        print(reuse, first, second, *out)
