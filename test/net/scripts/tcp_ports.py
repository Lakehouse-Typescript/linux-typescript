"""Which port a TCP socket has, for how long, and who else may have it."""
from calls import S, Sock, UNSPEC, inet, play, title

NOBODY = inet(1)
port = 8000


def next_port():
    global port
    port += 1
    return port


title('names after failures')
for bound in None, 0, 7990:
    for steps in ('cec', 'ccc', 'crc', 'cecn', 'cecb', 'csc', 'cu', 'ceu', 'ccu', 'cel', 'ccl', 'cl', 'l2c', 'l2l', 'l2b', 'lu', 'lub', 'cbu', 'bcub', 'bccub', 'cubub'):
        print('--', bound, steps)
        s = Sock('s').reuse()
        if bound is not None:
            s.bind(inet(bound))
        play(steps, {
            'c': lambda: s.connect(NOBODY), 'e': s.error, 'r': s.recv, 's': s.send, 'u': lambda: s.connect(UNSPEC), 'l': s.listen,
            '2': lambda: s.shutdown(2), 'b': lambda: s.bind(inet(7991)), 'n': s.names,
        })
        s.names()
        s.close()

title('a port that somebody has')
for other in 'listener', 'bound':
    for mine in 0, 1:
        for theirs in 0, 1:
            print('--', other, mine, theirs)
            p = next_port()
            o = Sock('o').option(S.SOL_SOCKET, S.SO_REUSEADDR, theirs)
            o.bind(inet(p))
            if other == 'listener':
                o.listen()
            for ip in '127.0.0.1', '127.0.0.2', '0.0.0.0':
                s = Sock('s').option(S.SOL_SOCKET, S.SO_REUSEADDR, mine)
                s.bind(inet(p, ip))
                s.listen()
                s.names()
                s.close()

title('SO_REUSEPORT')
p = next_port()
group = []
for i in range(3):
    s = Sock('s%d' % i).option(S.SOL_SOCKET, S.SO_REUSEPORT, 1)
    s.bind(inet(p))
    s.listen()
    group.append(s)
s = Sock('without')
s.bind(inet(p))

title('listen again')
for reuse in 0, 1:
    for steps in ('', 'c', 'ca', 'caF', 'caS', 'caX', 'caFS', 'caSF', 'cS'):
        print('--', reuse, steps)
        p = next_port()
        l = Sock('l').option(S.SOL_SOCKET, S.SO_REUSEADDR, reuse)
        l.bind(inet(p))
        l.listen()
        s, a = Sock('s').option(S.SOL_SOCKET, S.SO_REUSEADDR, reuse), None

        def accept():
            global a
            a = l.accept('a')
        play(steps, {'c': lambda: s.connect(inet(p)), 'a': accept, 'F': lambda: a.close(), 'S': s.close, 'X': lambda: a.reset()})
        l.shutdown(2)
        l.listen()
        l.bind(inet(p))
        n = Sock('n').option(S.SOL_SOCKET, S.SO_REUSEADDR, reuse)
        n.bind(inet(p))
        l.close()
        n.bind(inet(p))
        n.listen()

title('TIME_WAIT')
server = Sock('l').reuse()
server.bind(inet(7999))
server.listen()
for reuse in 0, 1:
    for first in 'client', 'server':
        print('--', reuse, first)
        p = next_port()
        s = Sock('s').option(S.SOL_SOCKET, S.SO_REUSEADDR, reuse)
        s.bind(inet(p))
        s.connect(inet(7999))
        a = server.accept('a')
        for x in (s, a) if first == 'client' else (a, s):
            x.shutdown(1)
        s.look()
        s.close()
        n = Sock('n').option(S.SOL_SOCKET, S.SO_REUSEADDR, reuse)
        n.bind(inet(p))
        n.names()
        n.listen()

title('ports of the system')
for wanted in 0, 80, 1023:
    s = Sock('s')
    s.bind(inet(wanted))
    s.names()
s = Sock('s')
s.bind(inet(80, '10.9.9.9'))
s.bind(b'\2\0\0\0')
s.bind(b'\1\0' + b'\0' * 14)
s.names()
