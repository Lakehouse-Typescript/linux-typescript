"""What accept4(2), socket(2) and socketpair(2) check, and in which order, when no descriptor is free."""
import ctypes
import errno
import os
import resource
import socket as S

libc = ctypes.CDLL(None, use_errno=True)


def call(name, *arguments):
    ctypes.set_errno(0)
    r = getattr(libc, name)(*arguments)
    return errno.errorcode[ctypes.get_errno()] if r < 0 else r


def shown(r):
    """Closes what was made."""
    if isinstance(r, str):
        return r
    os.close(r)
    return 'made'


tcp, unix, idle, datagrams = S.socket(), S.socket(S.AF_UNIX), S.socket(), S.socket(S.AF_INET, S.SOCK_DGRAM)
tcp.bind(('127.0.0.1', 0))
unix.bind(b'')
peers = []
for s in tcp, unix:
    s.listen(5)
    s.setblocking(False)
    for i in 0, 1, 2:
        peers.append(S.socket(s.family))
        peers[-1].connect(s.getsockname())
        peers[-1].send(b'%d' % i)
null = os.open('/dev/null', os.O_RDONLY)
files = {'closed': 999, 'null': null, 'idle': idle.fileno(), 'datagrams': datagrams.fileno(), 'tcp': tcp.fileno(), 'unix': unix.fileno()}
numbers = (ctypes.c_int * 2)()
free = os.dup(0)
os.close(free)
_, most = resource.getrlimit(resource.RLIMIT_NOFILE)
for room in 0, 1, 2:
    resource.setrlimit(resource.RLIMIT_NOFILE, (free + room, most))
    print('#', room, 'free')
    for name, fd in files.items():
        print(name, 'bad flags', call('accept4', fd, None, None, 1), 'accept', shown(call('accept4', fd, None, None, 0)))
    for family, kind, protocol in (
        (1, 1, 0), (1, 1, 99), (1, 9, 0), (1, 1 | 1 << 20, 0), (2, 1, 0), (2, 2, 0), (2, 1, 99), (2, 9, 0), (2, 3, 1), (17, 3, 0), (16, 3, 0),
        (16, 3, 99), (99, 1, 0), (-1, 1, 0),
    ):
        numbers[0] = numbers[1] = -7
        pair = call('socketpair', family, kind, protocol, numbers)
        told = ['a number' if n >= 0 else n for n in numbers]
        if pair == 0:
            for n in numbers:
                os.close(n)
        print(family, kind, protocol, 'socket', shown(call('socket', family, kind, protocol)), 'pair', pair, *told, 'nowhere', call('socketpair', family, kind, protocol, ctypes.c_void_p(8)))
resource.setrlimit(resource.RLIMIT_NOFILE, (most, most))
print('# the rest of the queue')
for s in tcp, unix:
    try:
        print(s.accept()[0].recv(9))
    except OSError as e:
        print(errno.errorcode[e.errno])
