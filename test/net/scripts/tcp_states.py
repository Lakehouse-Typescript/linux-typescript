"""What connections and listeners say in every state: results, errors and poll masks."""
import struct

from calls import MORE, OOB, PEEK, S, Sock, UNSPEC, inet, play, tcp_pair, title

SERVER = 7000
NOBODY = inet(1)

server = Sock('l').reuse()
server.bind(inet(SERVER))
server.listen(50)

title('a refused connection')
for block in True, False:
    for how in None, 0, 1, 2:
        s = Sock('s', block=block)
        s.connect(NOBODY)
        if how is not None:
            s.shutdown(how)
        s.names()
        s.connect(NOBODY)
        s.recv()
        s.connect(NOBODY)
        s.error()
        s.send()
        s.connect(UNSPEC)
        s.names()

title('shut before it connects')
for how in 0, 1, 2:
    s = Sock('s')
    s.shutdown(how)
    s.connect(inet(SERVER))
    a = server.accept('a')
    s.send()
    if a:
        a.recv()
        a.send()
        s.recv()
        a.shutdown(1)
    s.shutdown(1)
    s.connect(inet(SERVER))
    s.look()

title('one end does something, then the other connects again')
for steps in ('cc', 'Fcc', 'Xcc', 'Xecc', '1Fcc', 'F1cc', '2Fcc', 'Hcc', 'H1cpc', '1Hucp', 'X2cc', 'rcc', 'srcc', 'uc', 'lcc', 'bcc', 'XeuXc'):
    print('--', steps)
    s = Sock('s')
    s.connect(inet(SERVER))
    a = server.accept('a')

    def closed():
        if a.s.fileno() >= 0:
            a.close()
            s.look()

    def reset():
        if a.s.fileno() >= 0:
            a.reset()
            s.look()

    play(steps, {
        'c': lambda: s.connect(inet(SERVER)), 'e': s.error, 'p': s.look, 'r': s.recv, 's': a.send, 'u': lambda: s.connect(UNSPEC),
        '0': lambda: s.shutdown(0), '1': lambda: s.shutdown(1), '2': lambda: s.shutdown(2), 'l': s.listen, 'b': lambda: s.bind(inet(0)),
        'F': closed, 'X': reset, 'H': lambda: a.shutdown(1),
    })
    server.s.close()
    server = Sock('l').reuse()
    server.bind(inet(SERVER))
    server.listen(50)

title('what the listener finds in its queue')
for steps in ('X', 'sX', 'sF', '1X', 'u', '1u', '2u', 's2u'):
    print('--', steps)
    s = Sock('s')
    s.connect(inet(SERVER))
    play(steps, {
        'X': s.reset, 'F': s.close, 's': lambda: s.send('abc'), 'u': lambda: s.connect(UNSPEC), '1': lambda: s.shutdown(1), '2': lambda: s.shutdown(2),
    })
    server.look()
    a = server.accept('a')
    a.names()
    a.recv()
    a.recv()
    a.send()
    a.look()
    a.error()

title('halves of a connection')
for steps in ('0t', '0t1', '01t', '0t1T', 't01', '1t0', '2t', 't2', '0T1u', '01Tu', '0trr', '01trs', 'tTrr', 'tUrs'):
    print('--', steps)
    s, a = tcp_pair('s', 'a')

    def looked(call):
        def both():
            call()
            s.look()
            a.look()
        return both
    play(steps, {
        's': looked(lambda: s.send('abc')), 'r': looked(s.recv), 't': looked(lambda: a.send('abc')), 'T': looked(lambda: a.shutdown(1)), 'u': looked(lambda: a.shutdown(0)),
        'U': looked(lambda: a.shutdown(2)), '0': looked(lambda: s.shutdown(0)), '1': looked(lambda: s.shutdown(1)), '2': looked(lambda: s.shutdown(2)),
    })
    for x in s, a:
        x.error()
        x.recv()
        x.send()
    s.reset()

title('a listener that was shut down')
for how in 0, 1, 2:
    for order in 'before', 'after':
        print('--', how, order)
        l = Sock('l').reuse()
        l.bind(inet(0))
        if order == 'after':
            l.listen()
        l.shutdown(how)
        l.listen()
        s = Sock('s')
        s.connect(inet(l.port()))
        l.look()
        a = l.accept('a')
        if a:
            a.look()
            a.send()
            s.send()
            a.recv()
            s.recv()
            a.shutdown(1)
            s.look()

title('a connection to itself')
for how in None, 0, 1, 2:
    s = Sock('s')
    s.bind(inet(7100 + (how or 9)))
    if how is not None:
        s.shutdown(how)
    s.connect(inet(7100 + (how or 9)))
    s.error()
    s.send('abc')
    s.recv()
    s.shutdown(1)
    s.recv()
    s.connect(inet(SERVER))

title('urgent data')
for inline in 0, 1:
    a, b = tcp_pair()
    b.option(S.SOL_SOCKET, S.SO_OOBINLINE, inline)
    a.send('ab')
    a.send('cd', OOB)
    a.send('ef')
    b.recv(1, OOB | PEEK)
    b.recv(9, PEEK)
    b.recv(1, OOB)
    b.recv(1, OOB)
    b.recv()
    b.recv()
    b.recv()
    a.send('x', OOB)
    a.send('y', OOB)
    b.recv(1, OOB)
    b.recv()
    b.recv()

title('nothing to send, nothing to read')
a, b = tcp_pair()
a.send('')
b.recv(0)
a.send('abc')
b.recv(0)
b.recv(0, PEEK)
b.recv(2, S.MSG_TRUNC)
b.recv(2)
a.shutdown(1)
b.recv(0)
b.recv(0)

title('a listener cannot talk')
l = Sock('l')
l.listen()
l.names()
l.recv()
l.send()
l.connect(NOBODY)
l.error()
l.connect(UNSPEC)
l.names()
l.listen()

title('options of the listener are those of the connection')
l = Sock('l')
for level, name, value in ((S.SOL_SOCKET, S.SO_KEEPALIVE, 1), (S.IPPROTO_TCP, S.TCP_NODELAY, 1), (S.IPPROTO_TCP, S.TCP_KEEPIDLE, 77), (S.SOL_SOCKET, S.SO_PRIORITY, 3)):
    l.option(level, name, value)
l.option(S.SOL_SOCKET, S.SO_LINGER, struct.pack('ii', 1, 5))
l.option(S.SOL_SOCKET, S.SO_RCVTIMEO, struct.pack('ll', 3, 0))
l.bind(inet(0))
l.listen()
s = Sock('s')
s.connect(inet(l.port()))
a = l.accept('a')
print([a.s.getsockopt(level, name) for level, name in ((1, S.SO_KEEPALIVE), (6, S.TCP_NODELAY), (6, S.TCP_KEEPIDLE), (1, S.SO_PRIORITY), (1, S.SO_REUSEADDR), (1, S.SO_ACCEPTCONN))],
      a.s.getsockopt(1, S.SO_LINGER, 8).hex(), a.s.getsockopt(1, S.SO_RCVTIMEO, 16).hex())
