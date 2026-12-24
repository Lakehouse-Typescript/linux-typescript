"""Unix sockets: names, queues, and what is left when one end goes."""
from calls import OOB, PEEK, S, Sock, TRUNC, pair, play, title, unix

STREAM, DGRAM, SEQPACKET = S.SOCK_STREAM, S.SOCK_DGRAM, S.SOCK_SEQPACKET
KINDS = {'stream': STREAM, 'dgram': DGRAM, 'seqpacket': SEQPACKET}
NOTHING = b'\0\0'
count = 0


def fresh(name, kind):
    return Sock(name, S.AF_UNIX, kind)


def new_name():
    global count
    count += 1
    return 'n%d' % count


title('types must match')
for a, bound in KINDS.items():
    n = new_name()
    l = fresh('l', bound)
    l.bind(unix(n))
    for b, other in KINDS.items():
        print('--', a, b)
        s = fresh('s', other)
        s.connect(unix(n))
        s.send(to=unix(n))
        s.bind(unix(n))

title('who connects to whom')
for word, kind in ('stream', STREAM), ('seqpacket', SEQPACKET):
    for server in 'bound', 'listening', 'full', 'shut', 'closed':
        for client in 'fresh', 'connected', 'pair', 'listening', 'bound', 'itself', 'dead', 'shut':
            print('--', word, server, client)
            n = new_name()
            l = fresh('l', kind)
            l.bind(unix(n))
            keep = []
            if server != 'bound':
                l.listen(0 if server == 'full' else 5)
            if client == 'itself':
                c = l
            elif client in ('pair', 'dead'):
                c, x = pair(kind, 'c', 'x')
                if client == 'dead':
                    x.close()
                keep.append(x)
            else:
                c = fresh('c', kind)
            if client in ('bound', 'listening'):
                c.bind(unix('c' + n))
            if client == 'listening':
                c.listen()
            if client == 'connected':
                x = fresh('x', kind)
                x.bind(unix('x' + n))
                x.listen()
                c.connect(unix('x' + n))
                keep.append(x)
            if client == 'shut':
                c.shutdown(2)
            if server == 'full':
                f = fresh('f', kind)
                f.connect(unix(n))
                keep.append(f)
            if server == 'shut':
                l.shutdown(0)
            if server == 'closed':
                l.close()
            if c.s.fileno() >= 0:
                c.connect(unix(n))
                c.names()

title('a listener goes away')
for word, kind in ('stream', STREAM), ('seqpacket', SEQPACKET):
    for data in False, True:
        for accepted in False, True:
            print('--', word, data, accepted)
            n = new_name()
            l = fresh('l', kind)
            l.bind(unix(n))
            l.listen()
            c = fresh('c', kind)
            c.connect(unix(n))
            if data:
                c.send('abc')
            if accepted:
                l.accept('a').close()
            l.close()
            c.recv()
            c.look()
            c.send()

title('one end closes')
for word, kind in KINDS.items():
    for mine in '', 'x':
        for theirs in '', 'y':
            print('--', word, mine, theirs)
            a, b = pair(kind)
            if mine:
                a.send(mine)
            if theirs:
                b.send(theirs)
            b.close()
            a.look()
            a.recv()
            a.recv()
            a.send()
            a.error()
            a.look()

title('one end closes and has not read everything')
for sizes in ('',), ('x',), ('', ''), ('', 'x'), ('x', ''), ('', '', ''):
    print('--', *map(len, sizes))
    a, b = pair(SEQPACKET)
    for data in sizes:
        b.send(data)
    a.recv(flags=PEEK)
    a.close()
    b.look()
    b.error()

title('shutdown')
for word, kind in KINDS.items():
    for how in 0, 1, 2:
        print('--', word, how)
        a, b = pair(kind)
        b.send('old')
        a.shutdown(how)
        b.look()
        b.send('new')
        a.recv()
        a.recv()
        a.send()
        b.recv()

title('datagram sockets change their mind')
x = fresh('x', DGRAM)
x.bind(unix('x'))
for steps in 'su', 'sx', 'sux', 'un', 'scx', 'xsx':
    print('--', steps)
    a, b = pair(DGRAM)
    play(steps, {'s': lambda: b.send('q'), 'u': lambda: a.connect(NOTHING), 'x': lambda: a.connect(unix('x')), 'n': lambda: a.connect(unix('nobody')), 'c': b.close})
    a.recv()
    a.send()
    a.look()
    x.recv()
    if b.s.fileno() >= 0:
        b.error()
        b.send()
        b.look()

title('a name in use')
for steps in 'l', 'la', 'ac', 'a', '', 'c', 'cl', 'lc':
    print('--', steps)
    n = new_name()
    l = fresh('l', STREAM)
    l.bind(unix(n))
    l.listen()
    c = fresh('c', STREAM)
    c.connect(unix(n))
    a = l.accept('a')
    play(steps, {'l': l.close, 'a': a.close, 'c': c.close})
    fresh('y', STREAM).connect(unix(n))
    z = fresh('z', STREAM)
    z.bind(unix(n))
    z.bind(unix(n + 'b'))

title('urgent data')
a, b = pair(STREAM)
a.send('abc', OOB)
b.recv(0)
b.recv(1, OOB | PEEK)
b.recv(1, OOB)
b.recv(1, OOB)
b.recv()
a.send('X', OOB)
b.recv(5)
a.send('Y', OOB)
a.send('n')
b.recv(1, OOB)
b.recv(5)
for word, kind in ('dgram', DGRAM), ('seqpacket', SEQPACKET):
    a, b = pair(kind)
    a.send('x', OOB)
    b.recv(1, OOB)

title('reading less than there is')
for word, kind in KINDS.items():
    print('--', word)
    a, b = pair(kind)
    a.send('abcdef')
    a.send('gh')
    b.recv(3, PEEK)
    b.recv(3, TRUNC)
    b.recv()
    b.recv()
    a.send('')
    b.recv()

title('a queue that is full')
r = fresh('r', DGRAM)
r.bind(unix('full'))
s = fresh('s', DGRAM)
s.connect(unix('full'))
while s.send() == 1:
    pass
fresh('t', DGRAM).send(to=unix('full'))
r.recv()
s.look()
s.send()
r.close()
s.look()
s.send()
s.send()
