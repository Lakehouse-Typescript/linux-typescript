"""Binding for a second time: after a refusal, a failed connect and a disconnect. What stays of the first address."""
import ctypes
import errno
import socket as S

libc = ctypes.CDLL(None)
# Only counts inside this network namespace.
with open('/proc/sys/net/ipv4/ping_group_range', 'w') as f:
    f.write('0 9')
held = [S.socket(S.AF_INET, kind) for kind in (S.SOCK_STREAM, S.SOCK_DGRAM)]
for s in held:
    s.bind(('127.0.0.1', 1))
NOBODY = ('127.0.0.1', 9)
NOWHERE = ('10.1.1.1', 9)


def tried(call, *arguments):
    try:
        return call(*arguments) or 0
    except OSError as e:
        return errno.errorcode[e.errno]


def name(s):
    ip, port = s.getsockname()
    return '%s:%s' % (ip, port if port in (0, 1, 2, 5, 77) else 'any')


def disconnect(s):
    return libc.connect(s.fileno(), b'\0' * 16, 16)


def between(s, how):
    if how == 'nothing':
        return []
    if how == 'nowhere':
        return [tried(s.connect, NOWHERE)]
    if how == 'sent':
        return [tried(s.sendto, b'\x08' + bytes(9), NOBODY)]
    if how == 'listened':
        return [s.listen(1), disconnect(s)]
    done = [tried(s.connect, NOBODY)]
    if how == 'disconnected':
        done.append(disconnect(s))
    if how == 'refused':
        done += [tried(s.connect, NOBODY), tried(s.connect, NOWHERE)]
    return done


def run(title, kind, protocol, ways, places):
    for first in None, ('127.0.0.1', 0), ('0.0.0.0', 0), ('127.0.0.1', 77), ('127.0.0.3', 0):
        for how in ways:
            for again in places:
                s = S.socket(S.AF_INET, kind, protocol)
                s.setblocking(False)
                out = [tried(s.bind, first)] if first else []
                out += between(s, how) + [name(s)]
                for place in again:
                    out += [tried(s.bind, place), name(s)]
                if kind == S.SOCK_STREAM:
                    # After listening it never connects again, and trying has effects of its own.
                    out += [tried(s.connect, NOBODY), name(s), tried(s.bind, ('0.0.0.0', 2)), name(s)]
                print(title, first, how, again, *out)
                s.close()


ports = [
    [('127.0.0.1', 1)], [('127.0.0.1', 1), ('127.0.0.2', 0)], [('9.9.9.9', 0)], [('0.0.0.0', 1), ('0.0.0.0', 2)],
    [('127.0.0.2', 0), ('127.0.0.1', 1)], [('0.0.0.0', 0)],
]
run('tcp', S.SOCK_STREAM, 0, ['nothing', 'connected', 'refused', 'disconnected', 'nowhere', 'listened'], ports)
run('udp', S.SOCK_DGRAM, 0, ['nothing', 'connected', 'disconnected', 'nowhere', 'sent'], ports)
places = [
    [('9.9.9.9', 0)], [('127.0.0.2', 0)], [('0.0.0.0', 0)], [('127.0.0.1', 5)], [('224.0.0.1', 0)], [('127.255.255.255', 0)],
]
for title, kind, protocol in ('raw', S.SOCK_RAW, 200), ('icmp', S.SOCK_RAW, 1), ('ping', S.SOCK_DGRAM, 1):
    run(title, kind, protocol, ['nothing', 'connected', 'disconnected', 'nowhere', 'sent'], places)


# A connection that ended leaves its accepted socket free to bind, no matter whether that was before accept(2).
for how in 'reset', 'reset before', 'closed', 'half closed', 'disconnected':
    for ip, port in ('127.0.0.1', 0), ('127.0.0.1', 5), ('127.0.0.1', 'same'), ('127.0.0.2', 'same'), ('0.0.0.0', 0), ('9.9.9.9', 0):
        with S.socket() as listener, S.socket() as other:
            listener.bind(('127.0.0.1', 0))
            listener.listen(5)
            same = listener.getsockname()[1]
            other.connect(listener.getsockname())
            if how == 'reset before':
                other.setsockopt(S.SOL_SOCKET, S.SO_LINGER, b'\1\0\0\0' + bytes(4))
                other.close()
            a = listener.accept()[0]
            a.setblocking(False)
            if how == 'reset':
                other.setsockopt(S.SOL_SOCKET, S.SO_LINGER, b'\1\0\0\0' + bytes(4))
            if how == 'disconnected':
                disconnect(a)
            elif how != 'reset before':
                other.close()
            if how == 'closed':
                a.shutdown(1)
            out = []
            for call in lambda: a.bind((ip, same if port == 'same' else port)), lambda: a.listen(1), lambda: a.connect(NOBODY):
                out += [tried(call), a.getsockname()[0] + ':same' if a.getsockname()[1] == same else name(a)]
            print('accepted', how, ip, port, *out)
            a.close()
