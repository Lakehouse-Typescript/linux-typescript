"""Programs that sockets run for what they receive: filters, and the choice between sockets with SO_REUSEPORT."""
import ctypes, errno, os, select, socket as S, struct, time

libc = ctypes.CDLL(None, use_errno=True)
FILTER, DETACH, LOCK, BPF, TEAM, TEAM_BPF, TEAM_DETACH = 26, 27, 44, 50, 51, 52, 68
REUSEPORT, MARK = 15, 36
# Instructions, and places that are not in the packet.
RETURN, RETURN_A, ADD, WORD, HALF, BYTE, LENGTH, EQUAL = 0x06, 0x16, 0x04, 0x20, 0x28, 0x30, 0x80, 0x15
FACTS, NET, LINK = 0xfffff000, 0xfff00000, 0xffe00000
port = 5000


def tried(f):
    try:
        return f()
    except OSError as e:
        return errno.errorcode[e.errno]


def new_port():
    global port
    port += 1
    return port


def attach(s, *program, option=FILTER):
    code = b''.join(struct.pack('HBBI', *(i if len(i) == 4 else (i[0], 0, 0, i[1]))) for i in program)
    buf = ctypes.create_string_buffer(code)
    s.setsockopt(S.SOL_SOCKET, option, struct.pack('H6xQ', len(program), ctypes.addressof(buf)))


def attached(s, room=100):
    buf, n = ctypes.create_string_buffer(room * 8), ctypes.c_int(room)
    r = libc.getsockopt(s.fileno(), S.SOL_SOCKET, FILTER, buf, ctypes.byref(n))
    return errno.errorcode[ctypes.get_errno()] if r < 0 else (n.value, buf.raw[:n.value * 8].hex())


def receive(s):
    return tried(lambda: s.recv(70000, S.MSG_DONTWAIT))


def tcp_pair():
    listener, a = S.socket(), S.socket()
    for s in listener, a:
        s.bind(('127.0.0.1', new_port()))
    listener.listen(1)
    a.connect(listener.getsockname())
    return a, listener.accept()[0]


def pairs():
    for name, t in ('dgram', S.SOCK_DGRAM), ('seqpacket', S.SOCK_SEQPACKET), ('stream', S.SOCK_STREAM):
        yield name, S.socketpair(S.AF_UNIX, t)
    a, b = S.socket(S.AF_INET, S.SOCK_DGRAM), S.socket(S.AF_INET, S.SOCK_DGRAM)
    for s in a, b:
        s.bind(('127.0.0.1', new_port()))
    a.connect(b.getsockname())
    yield 'udp', (a, b)
    yield 'tcp', tcp_pair()
    a, b = (S.socket(S.AF_INET, S.SOCK_RAW, 200) for _ in 'ab')
    a.connect(('127.0.0.1', 0))
    yield 'raw', (a, b)
    a, b = (S.socket(16, S.SOCK_RAW, 2) for _ in 'ab')
    b.bind((0, 0))
    a.connect((b.getsockname()[0], 0))
    yield 'netlink', (a, b)


def through(*program):
    """How much of a thousand bytes gets to every kind of socket."""
    out = []
    for name, (a, b) in pairs():
        a.setsockopt(S.SOL_SOCKET, MARK, 77)
        attach(b, *program)
        sent = a.send(b'\1\2\3\4' + b'x' * 996)
        got = receive(b)
        out.append('%s %s%s' % (name, len(got) if isinstance(got, bytes) else got, '' if sent == 1000 else ' of %d' % sent))
        a.close()
        b.close()
    return ', '.join(out)


print('---- filters')
for n in 0, 1, 10, 40, 5000:
    print('keep', n, '-', through((RETURN, n)))
print('length -', through((LENGTH, 0), (RETURN_A, 0)))
# What a program finds is how much it lets through, plus one.
for name, code, at in (
    ('byte 0', BYTE, 0), ('byte 3', BYTE, 3), ('protocol', WORD, FACTS), ('kind', WORD, FACTS + 4), ('device', WORD, FACTS + 8),
    ('mark', WORD, FACTS + 20), ('queue', WORD, FACTS + 24), ('kind of device', WORD, FACTS + 28), ('tag', WORD, FACTS + 44),
    ('has a tag', WORD, FACTS + 48), ('payload at', WORD, FACTS + 52), ('ip 0', BYTE, NET), ('ip 9', BYTE, NET + 9), ('ip 16', HALF, NET + 16),
    ('ip 18', WORD, NET + 18), ('link 0', BYTE, LINK), ('link 12', BYTE, LINK + 12), ('link 23', BYTE, LINK + 23), ('nowhere', BYTE, 70000),
):
    print(name, '-', through((code, at), (ADD, 1), (RETURN_A, 0)))

print('---- options')
s = S.socket(S.AF_UNIX, S.SOCK_DGRAM)
print(attached(s), tried(lambda: s.setsockopt(1, DETACH, 0)), tried(lambda: s.setsockopt(1, DETACH, b'')))
attach(s, (RETURN, 5))
print(attached(s), attached(s, 0))
attach(s, (BYTE, 0), (RETURN_A, 0))
print(attached(s, 1), attached(s, 2))
for option in FILTER, TEAM:
    r = S.socket(S.AF_INET, S.SOCK_DGRAM)
    r.setsockopt(1, REUSEPORT, 1)
    for value in b'', b'x', bytes(16), struct.pack('H6xQ', 1, 0), struct.pack('H6xQ', 1, 1), struct.pack('H6xQ', 5000, 1):
        print(tried(lambda: r.setsockopt(1, option, value)), end=' ')
    print(tried(lambda: attach(r, (BYTE, 0), option=option)))
s.setsockopt(1, LOCK, 1)
print('locked', tried(lambda: attach(s, (RETURN, 1))), tried(lambda: s.setsockopt(1, DETACH, 0)), tried(lambda: s.setsockopt(1, LOCK, 0)))
for value in b'', b'x', b'\xff\xff\xff\xff', struct.pack('i', 999), struct.pack('i', s.fileno()), struct.pack('iii', 999, 0, 0):
    fresh = S.socket(S.AF_UNIX, S.SOCK_DGRAM)
    shared, alone = (S.socket(S.AF_INET, S.SOCK_DGRAM) for _ in 'ab')
    shared.setsockopt(1, REUSEPORT, 1)
    print('bpf', len(value), *(tried(lambda: x.setsockopt(1, o, value)) for x, o in ((fresh, BPF), (s, BPF), (shared, TEAM_BPF), (alone, TEAM_BPF))))

print('---- connections')
l = S.socket()
l.bind(('127.0.0.1', new_port()))
l.listen(1)
attach(l, (RETURN, 0))
c = S.socket()
c.setblocking(False)
c.connect_ex(l.getsockname())
print('no handshake', select.select([l], [c], [], 0.05))
c.close()
attach(l, (RETURN, 9999))
c = S.socket()
c.connect(l.getsockname())
a, _ = l.accept()
print('inherited', attached(a), tried(lambda: a.setsockopt(1, DETACH, 0)), attached(a), attached(l))
a, b = tcp_pair()
attach(b, (RETURN, 40))
a.send(b'0123456789' * 3)
print('the first bytes', receive(b))
b.setsockopt(1, DETACH, 0)
time.sleep(0.5)
print('the rest', receive(b))
a, b = S.socketpair(S.AF_UNIX, S.SOCK_DGRAM)
for keep in 0, 1:
    attach(b, (RETURN, keep))
    r, w = os.pipe()
    a.sendmsg([b'xyz'], [(S.SOL_SOCKET, S.SCM_RIGHTS, struct.pack('i', w))])
    os.close(w)
    print('a file', tried(lambda: b.recvmsg(9, 99, S.MSG_DONTWAIT)[0]), 'gone', select.select([r], [], [], 0)[0] == [r])

print('---- netlink')
DUMP = struct.pack('IHHII', 32, 18, 0x301, 1, 0) + bytes(16)
BAD = struct.pack('IHHII', 32, 18, 5, 1, 0) + struct.pack('BxHiII', 0, 0, 999, 0, 0)


def messages(s):
    out = []
    while True:
        r = receive(s)
        if isinstance(r, str):
            return out, r, s.getsockopt(S.SOL_SOCKET, S.SO_ERROR)
        out.append((len(r) if len(r) < 60 else 'many', struct.unpack_from('H', r, 4)[0] if len(r) > 5 else None))


def loopback(up):
    s = S.socket(16, S.SOCK_RAW, 0)
    s.send(struct.pack('IHHII', 32, 16, 5, 1, 0) + struct.pack('BxHiII', 0, 0, 1, up, 1))
    s.recv(999)
    s.close()


for n in 0, 1, 20, 1 << 20:
    s = S.socket(16, S.SOCK_RAW, 0)
    attach(s, (RETURN, n))
    s.send(DUMP)
    print('dump', n, *messages(s), end=' ')
    s.send(BAD)
    print('error', *messages(s))
for wanted in 16, 17:
    s = S.socket(16, S.SOCK_RAW, 0)
    s.bind((0, 1))
    attach(s, (HALF, 4), (EQUAL, 0, 1, wanted << 8), (RETURN, 9999), (RETURN, 0))
    loopback(0)
    print('news', wanted, *messages(s))
    s.close()
    loopback(1)

print('---- teams')


def member(p, t=S.SOCK_DGRAM, ip='127.0.0.1', program=None):
    s = S.socket(S.AF_INET, t)
    s.setsockopt(1, REUSEPORT, 1)
    if program:
        attach(s, *program, option=TEAM)
    s.bind((ip, p))
    if t == S.SOCK_STREAM:
        s.listen(5)
    return s


def chosen(team, *data):
    out = []
    for d in data:
        c = S.socket(S.AF_INET, team[0].type)
        c.connect(('127.0.0.1', team[0].getsockname()[1]))
        if team[0].type == S.SOCK_DGRAM:
            c.send(d)
        ready = select.select(team, [], [], 1)[0]
        for s in ready:
            s.recv(99) if s.type == S.SOCK_DGRAM else s.accept()[0].close()
        out.append(','.join(str(team.index(s)) for s in ready))
        c.close()
    return ' '.join(out)


for name, kind, option, bound in (
    ('udp', (2, 2), 0, 0), ('udp', (2, 2), 1, 0), ('udp', (2, 2), 0, 1), ('udp', (2, 2), 1, 1), ('tcp', (2, 1), 0, 0), ('tcp', (2, 1), 1, 0),
    ('tcp', (2, 1), 0, 1), ('raw', (2, 3, 1), 0, 0), ('raw', (2, 3, 1), 1, 0), ('unix', (1, 2), 0, 0), ('netlink', (16, 3), 0, 0),
):
    s = S.socket(*kind)
    if option:
        s.setsockopt(1, REUSEPORT, 1)
    if bound:
        s.bind(('127.0.0.1', new_port()))
    leave = lambda: s.setsockopt(1, TEAM_DETACH, 0)
    print(name, option, bound, tried(leave), tried(lambda: attach(s, (RETURN, 0), option=TEAM)), tried(leave), tried(leave))
p = new_port()
team = [member(p) for _ in range(4)]
FIRST_BYTE = (BYTE, 0), (RETURN_A, 0)
attach(team[0], *FIRST_BYTE, option=TEAM)
print('first byte', chosen(team, b'\0', b'\1', b'\2', b'\3', b'\1\2\3', b''))
attach(team[2], (LENGTH, 0), (RETURN_A, 0), option=TEAM)
print('length', chosen(team, b'', b'x', b'xx', b'xxx'))
for name, program in (
    ('protocol', [(WORD, FACTS), (ADD, 0xfffff801)]), ('kind', [(WORD, FACTS + 4)]), ('device', [(WORD, FACTS + 8)]), ('ip 9', [(BYTE, NET + 9), (ADD, 0xfffffff0)]),
):
    attach(team[1], *program, (RETURN_A, 0), option=TEAM)
    print(name, chosen(team, b'abc'))
attach(team[0], *FIRST_BYTE, option=TEAM)
team.append(member(p))
print('one more', chosen(team, b'\4', b'\0'))
team.pop(1).close()
print('one less', chosen(team, b'\0', b'\1', b'\2', b'\3'))
team.append(member(p, ip='0.0.0.0'))
print('another address', chosen(team, b'\0', b'\3'))
team[0].setsockopt(1, LOCK, 1)
print('locked', tried(lambda: attach(team[0], (RETURN, 1), option=TEAM)), tried(lambda: attach(team[1], (RETURN, 1), option=TEAM)), end=' ')
print(tried(lambda: team[0].setsockopt(1, TEAM_DETACH, 0)), tried(lambda: team[0].setsockopt(1, TEAM_DETACH, 0)))
attach(team[1], (RETURN, 2), option=TEAM)
attach(team[1], (RETURN, 0))
print('the chosen one has a filter', select.select(team, [], [], 0)[0], S.socket(2, 2).sendto(b'x', team[0].getsockname()), select.select(team, [], [], 0)[0])
team[0].setsockopt(1, REUSEPORT, 0)
print('without the option', tried(lambda: attach(team[0], (RETURN, 1), option=TEAM)), chosen(team, b'x'))
for s in team:
    s.close()
for t in S.SOCK_DGRAM, S.SOCK_STREAM:
    p = new_port()
    team = [member(p, t, program=[(RETURN, 1)]), member(p, t), member(p, t)]
    print('the first has a program', chosen(team, b'', b''), end=' ')
    attach(team[2], (RETURN, 2), option=TEAM)
    print(chosen(team, b'', b''), tried(lambda: member(p, t, program=[(RETURN, 0)])))
p = new_port()
team = [member(p, S.SOCK_STREAM) for _ in range(3)]
for program in [(RETURN, 0)], [(RETURN, 1)], [(RETURN, 2)], [(LENGTH, 0), (RETURN_A, 0)], [(BYTE, 0), (RETURN, 2)], [(BYTE, NET + 9), (ADD, 0xfffffffb), (RETURN_A, 0)]:
    attach(team[1], *program, option=TEAM)
    print('connection', chosen(team, b'', b''))
team.pop(0).close()
attach(team[0], (RETURN, 0), option=TEAM)
print('one less', chosen(team, b'', b''))
