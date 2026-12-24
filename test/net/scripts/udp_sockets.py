"""UDP: which address and port a socket has, who hears what, and how errors arrive."""
from calls import MORE, OOB, PEEK, S, Sock, TRUNC, UNSPEC, inet, play, title, udp_pair

DGRAM = S.SOCK_DGRAM


def udp(name, *where, reuse=False):
    s = Sock(name, type=DGRAM)
    if reuse:
        s.reuse()
    if where:
        s.bind(inet(*where))
    return s


title('what gives a socket its port')
for what, call in {
    'recv': lambda s: s.recv(), 'send': lambda s: s.send(), 'send nothing': lambda s: s.send(''), 'listen': lambda s: s.listen(),
    'shutdown': lambda s: s.shutdown(2), 'to port 0': lambda s: s.send(to=inet(0)), 'urgent': lambda s: s.send(flags=OOB),
    'wrong family': lambda s: s.send(to=b'\1\0' + b'\0' * 14), 'too big': lambda s: s.send('x' * 70000, to=inet(9)),
    'broadcast': lambda s: s.send(to=inet(9, '255.255.255.255')), 'no route': lambda s: s.send(to=inet(9, '8.8.8.8')),
    'connect': lambda s: s.connect(inet(9)), 'connect without route': lambda s: s.connect(inet(9, '8.8.8.8')),
}.items():
    print('--', what)
    s = udp('s')
    call(s)
    s.names()

title('nobody there')
for to in (9, '127.0.0.1'), (9, '127.0.0.2'), (9, '0.0.0.0'):
    for peer in None, (9,), (9, '127.0.0.2'), (0,):
        s = udp('s')
        if peer:
            s.connect(inet(*peer))
        s.send(to=inet(*to))
        s.recv()
        s.names()

title('an error waits for the next call')
s = udp('s')
s.connect(inet(9))
for steps in 'ss', 'sr', 'se', 'sc', 'sm', 'sus':
    print('--', steps)
    play(steps, {
        's': s.send, 'r': s.recv, 'e': s.error, 'c': lambda: s.connect(inet(9)), 'm': lambda: s.send(flags=MORE), 'u': lambda: s.connect(UNSPEC),
    })
    s.error()
    s.connect(inet(9))

title('shutdown')
for how in 0, 1, 2:
    for later in 'connected', 'not connected':
        print('--', how, later)
        a, b = udp_pair()
        if later == 'not connected':
            b.connect(UNSPEC)
        a.send('1')
        a.send('2')
        b.shutdown(how)
        b.recv()
        a.send('3')
        b.recv()
        b.recv()
        b.send()
        b.connect(UNSPEC)
        a.send('4')
        b.recv()
        b.recv()

title('who hears a datagram')
v = udp('v', 9001)
for first in '127.0.0.1', '0.0.0.0':
    for second in '127.0.0.1', '0.0.0.0':
        for third in 'none', 'connected', 'connected to another':
            print('--', first, second, third)
            group = [udp('a', 9000, first, reuse=True), udp('b', 9000, second, reuse=True)]
            if third != 'none':
                c = udp('c', 9000, '0.0.0.0', reuse=True)
                c.connect(inet(9001 if third == 'connected' else 9002))
                group.append(c)
            v.send('x', to=inet(9000))
            v.send('y', to=inet(9000, '127.0.0.2'))
            heard = [s.recv() for s in group]
            for s in group:
                s.close()

title('port 0 as the other end means everybody')
u = udp('u', 9010)
u.connect(inet(0))
u.names()
v.send('1', to=inet(9010))
u.recv()
w = udp('w', 0, '127.0.0.2')
w.send('2', to=inet(9010))
u.recv()

title('ports after a disconnect')
for where in None, (0,), (9020,), (0, '0.0.0.0'), (9020, '0.0.0.0'):
    for connected in False, True:
        print('--', where, connected)
        s = udp('s', *(where or ()))
        if connected:
            s.connect(inet(9))
        before = s.port()
        s.connect(UNSPEC)
        print('  same port', s.port() == before)
        s.names()
        s.bind(inet(9021))
        s.names()
        s.close()

title('pieces of one datagram')
r = udp('r', 9030)
q = udp('q', 9031)
for steps in 'mms', 'mp', 'mt', 'mc', 'mu', 'mx', 'mk', 'mbs':
    print('--', steps)
    s = udp('s')
    s.connect(inet(9030))
    play(steps, {
        'm': lambda: s.send('ab', MORE), 's': lambda: s.send('cd'), 'p': r.recv, 't': lambda: s.send('ef', to=inet(9031)), 'c': lambda: s.connect(inet(9031)),
        'u': lambda: s.connect(UNSPEC), 'x': s.close, 'b': lambda: s.send('x' * 65500, MORE),
        'k': lambda: s.option(17, 1, 1).option(17, 1, 0),
    })
    if s.s.fileno() >= 0:
        s.send('.')
    for x in r, q:
        x.recv()
        x.recv()

title('reading less than there is')
a, b = udp_pair()
a.send('abcdef')
b.recv(3, PEEK)
b.recv(3, PEEK | TRUNC)
b.recv(0, PEEK)
b.recv(2, TRUNC)
b.recv()
a.send('')
b.recv(0)
b.recv(0)

title('an address without a port')
NO_PORT = 24
peer = udp('peer', 7)
for what, call in {
    'nothing': lambda s: s.recv(), 'bind again': lambda s: s.bind(inet(0, '127.0.0.2')), 'bind to a port': lambda s: s.bind(inet(8)), 'connect': lambda s: s.connect(inet(7)),
    'send': lambda s: s.send(to=inet(7)), 'send to nobody': lambda s: s.send(), 'connect and back': lambda s: (s.connect(inet(7)), s.names(), s.connect(UNSPEC)),
    'without the option': lambda s: s.option(S.IPPROTO_IP, NO_PORT, 0).bind(inet(0)), 'shutdown': lambda s: s.shutdown(2),
}.items():
    print('--', what)
    s = udp('s').option(S.IPPROTO_IP, NO_PORT, 1)
    s.bind(inet(0))
    s.names()
    call(s)
    s.names()
