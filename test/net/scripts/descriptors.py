"""What travels beside the data of Unix sockets: descriptors and credentials."""
import array
import gc
import os
import select
import struct

from calls import PEEK, S, pair, title

INT = struct.calcsize('i')
RIGHTS, CREDENTIALS = S.SCM_RIGHTS, 2
PASSCRED = 16
KINDS = {'stream': S.SOCK_STREAM, 'dgram': S.SOCK_DGRAM, 'seqpacket': S.SOCK_SEQPACKET}


def outcome(f, *a):
    try:
        return f(*a)
    except OSError as e:
        return os.strerror(e.errno)


def rights(*fds):
    return (S.SOL_SOCKET, RIGHTS, array.array('i', fds))


def credentials(pid=None, uid=None, gid=None):
    return (S.SOL_SOCKET, CREDENTIALS, struct.pack('3i', os.getpid() if pid is None else pid, os.getuid() if uid is None else uid, os.getgid() if gid is None else gid))


def send(s, data, *extra, flags=0):
    print('  send', data, [(x[1], len(x[2])) for x in extra], '=', outcome(s.s.sendmsg, [data], list(extra), flags))


def receive(s, size=100, room=200, flags=0, keep=False):
    """Read once. Descriptors are named by what `readlink` has to say about them."""
    r = outcome(s.s.recvmsg, size, room, S.MSG_DONTWAIT | flags)
    if isinstance(r, str):
        print('  receive =', r)
        return []
    data, extra, seen, _ = r
    fds = []
    told = []
    for level, kind, body in extra:
        if kind == RIGHTS:
            got = array.array('i', body[:len(body) // INT * INT])
            told.append(('rights', [os.readlink('/proc/self/fd/%d' % f).split(':')[0] for f in got]))
            fds += got
        else:
            pid, uid, gid = struct.unpack('3i', body)
            told.append(('credentials', 'me' if pid == os.getpid() else pid, uid, gid))
    print('  receive =', data, told, hex(seen))
    if not keep:
        for f in fds:
            os.close(f)
    return fds


def ended(fd):
    """Whether the writing end of a pipe is gone."""
    p = select.poll()
    p.register(fd, select.POLLIN)
    return p.poll(0)


title('descriptors stay with their bytes')
for word, kind in KINDS.items():
    print('--', word)
    a, b = pair(kind)
    r, w = os.pipe()
    send(a, b'one', rights(r))
    send(a, b'two', rights(w, a.s.fileno()))
    send(a, b'three')
    receive(b, 2)
    receive(b, 2)
    receive(b)
    receive(b)
    receive(b)
    send(a, b'', rights(r))
    receive(b)

title('looking twice')
for word, kind in KINDS.items():
    print('--', word)
    a, b = pair(kind)
    send(a, b'x', rights(r))
    receive(b, flags=PEEK)
    receive(b, 0, flags=PEEK)
    receive(b, 0)
    receive(b)
    receive(b)

title('too little room')
a, b = pair(S.SOCK_DGRAM)
for room in 0, 1, 12, 16, 19, 20, 23, 24, 25, 27, 28, 32:
    send(a, b'%d' % room, rights(r, w, r))
    receive(b, room=room)
send(a, b'close on exec', rights(r))
for fd in receive(b, flags=S.MSG_CMSG_CLOEXEC, keep=True):
    print('  inherited', os.get_inheritable(fd))
    os.close(fd)

title('wrong ones')
for name, extra in {
    'not open': [rights(999)], 'negative': [rights(-1)], 'none': [rights()], 'half': [(S.SOL_SOCKET, RIGHTS, b'\0\0')], 'two lists': [rights(r), rights(w)],
    'too many': [rights(*[r] * 254)], 'as many as possible': [rights(*[r] * 253)], 'unknown kind': [(S.SOL_SOCKET, 77, b'abcd')],
    'other level': [(S.IPPROTO_IP, 8, b'\0' * 12)], 'short credentials': [(S.SOL_SOCKET, CREDENTIALS, b'\0' * 8)], 'long credentials': [(S.SOL_SOCKET, CREDENTIALS, b'\0' * 16)],
    'other process': [credentials(pid=1)], 'no process': [credentials(pid=999999)], 'other user': [credentials(uid=5, gid=6)], 'no user': [credentials(uid=-1)],
}.items():
    print('--', name)
    send(a, b'?', *extra)
    r2 = outcome(b.s.recvmsg, 10, 2000, S.MSG_DONTWAIT)
    print('  ', r2 if isinstance(r2, str) else (r2[0], [(k, len(d)) for _, k, d in r2[1]], hex(r2[2])))
    for _, k, d in r2[1] if not isinstance(r2, str) else ():
        for fd in array.array('i', d) if k == RIGHTS else ():
            os.close(fd)

title('credentials')
for word, kind in KINDS.items():
    print('--', word)
    a, b = pair(kind)
    send(a, b'before')
    b.s.setsockopt(S.SOL_SOCKET, PASSCRED, 1)
    send(a, b'after')
    send(a, b'given', credentials(uid=5, gid=6))
    send(a, b'with descriptor', credentials(uid=5, gid=6), rights(r))
    send(a, b'descriptor only', rights(r))
    for _ in range(5):
        receive(b)
    b.s.setsockopt(S.SOL_SOCKET, PASSCRED, 0)
    send(a, b'off')
    receive(b)
    print('  peer', struct.unpack('3i', a.s.getsockopt(S.SOL_SOCKET, S.SO_PEERCRED, 12))[1:])

title('descriptors nobody can reach')
for word, kind in KINDS.items():
    for shape in 'itself', 'each other', 'chain', 'reachable':
        print('--', word, shape)
        r, w = os.pipe()
        a, b = pair(kind)
        c, d = pair(kind)
        if shape == 'itself':
            a.s.sendmsg([b'x'], [rights(w, b.s.fileno())])
        if shape == 'each other':
            a.s.sendmsg([b'x'], [rights(w, d.s.fileno())])
            c.s.sendmsg([b'x'], [rights(b.s.fileno())])
        if shape == 'chain':
            a.s.sendmsg([b'x'], [rights(w)])
            c.s.sendmsg([b'x'], [rights(b.s.fileno())])
        if shape == 'reachable':
            a.s.sendmsg([b'x'], [rights(w, b.s.fileno())])
        os.close(w)
        keep = b if shape == 'reachable' else None
        for s in a, b, c, d:
            if s is not keep:
                s.s.close()
        # The real thing cleans up when it gets round to it, and any new socket reminds it.
        for _ in range(20):
            x, y = S.socketpair()
            x.sendmsg([b'x'], [rights(x.fileno())])
            x.close()
            y.close()
            if ended(r):
                break
            select.select([], [], [], 0.01)
        print('  pipe', ended(r) and 'ended')
        os.close(r)
        if keep:
            receive(keep)
            keep.s.close()

title('a listener with a connection that nobody accepted')
r, w = os.pipe()
l = S.socket(S.AF_UNIX)
l.bind('\0l')
l.listen()
c = S.socket(S.AF_UNIX)
c.connect('\0l')
c.sendmsg([b'x'], [rights(w, l.fileno())])
os.close(w)
c.close()
print('  still there', not ended(r))
l.close()
gc.collect()
for _ in range(20):
    x, y = S.socketpair()
    x.sendmsg([b'x'], [rights(x.fileno())])
    x.close()
    y.close()
    if ended(r):
        break
    select.select([], [], [], 0.01)
print('  gone', bool(ended(r)))
