"""UDP-Lite: checksums that cover a part of a datagram, and ports apart from those of UDP."""
import errno
import socket as S
import struct

from calls import MORE, Sock, inet, title

LITE = 136
SEND_COVERAGE, RECEIVE_COVERAGE = 10, 11
HERE = S.inet_aton('127.0.0.1')


def lite(name, port=None, ip='127.0.0.1', wanted=None):
    s = Sock(name, real=S.socket(S.AF_INET, S.SOCK_DGRAM, LITE))
    if wanted is not None:
        s.option(LITE, RECEIVE_COVERAGE, wanted)
    if port is not None:
        s.bind(inet(port, ip))
    return s


def attempt(call, *arguments):
    try:
        return call(*arguments)
    except OSError as e:
        return errno.errorcode[e.errno]


def counters():
    lines = [x.split() for x in open('/proc/net/snmp') if x.startswith('UdpLite:')]
    return {k: int(v) for k, v in zip(lines[0][1:], lines[1][1:])}


before = counters()


def counted():
    global before
    now = counters()
    print('  counted', {k: now[k] - before[k] for k in now if now[k] != before[k]})
    before = now


title('options')
s = lite('s')
for level in LITE, S.IPPROTO_UDP:
    for option in SEND_COVERAGE, RECEIVE_COVERAGE, 12:
        for value in 1, 0, 7, 8, 9, 65535, 65536, -1:
            print(level, option, value, attempt(s.s.setsockopt, level, option, value), attempt(s.s.getsockopt, level, option))
u = Sock('u', type=S.SOCK_DGRAM)
for option in SEND_COVERAGE, RECEIVE_COVERAGE:
    print('UDP', attempt(u.s.setsockopt, LITE, option, 9), attempt(u.s.getsockopt, LITE, option))
print(attempt(S.socket, S.AF_INET, S.SOCK_STREAM, LITE))

title('ports of its own')
u.bind(inet(700))
r = lite('r', 700)
lite('again', 700)
lite('other address', 700, '127.0.0.2')

title('what goes out')
raw = S.socket(S.AF_INET, S.SOCK_RAW, LITE)
raw.setblocking(False)
c = lite('c', 701)
for coverage in 0, 7, 9, 10, 12, 13, 14, 100:
    print('-- coverage', coverage)
    c.option(LITE, SEND_COVERAGE, coverage)
    c.send('hello', to=inet(700))
    print('  ', raw.recv(99)[20:].hex())
    r.recv()
u.look()

title('what is let in')
for wanted in None, 0, 8, 10, 13, 20:
    r = lite('r', 702, wanted=wanted)
    for coverage in 0, 8, 10, 13:
        print('-- wanted', wanted, 'sent', coverage)
        c.option(LITE, SEND_COVERAGE, coverage)
        c.send('hello', to=inet(702))
        r.recv()
        raw.recv(99)
    r.close()
counted()

title('made by hand')


def checksum(b, coverage):
    d = HERE + HERE + struct.pack('!BBH', 0, LITE, len(b)) + b[:coverage]
    d += b'\0' * (len(d) % 2)
    x = sum(struct.unpack('!%dH' % (len(d) // 2), d))
    while x > 65535:
        x = (x & 65535) + (x >> 16)
    return ~x & 65535


r = lite('r', 703)
for what, coverage, size, change in (
    ('whole', 13, 13, None), ('zero for whole', 0, 13, None), ('header', 8, 13, None), ('too small', 7, 13, None), ('one', 1, 13, None), ('too big', 14, 13, None),
    ('wrong sum', 13, 13, 'sum'), ('no sum', 13, 13, 'none'), ('wrong but not covered', 9, 13, 'end'), ('short', 8, 7, None),
):
    print('--', what)
    b = struct.pack('!HHHH', 5, 703, coverage, 0) + b'hello'
    x = checksum(b, coverage or 13)
    b = b[:6] + struct.pack('!H', {'sum': x ^ 1, 'none': 0}.get(change, x)) + b[8:]
    if change == 'end':
        b = b[:-1] + b'X'
    raw.sendto(b[:size], ('127.0.0.1', 0))
    r.recv()
    counted()

title('nobody there')
c.connect(inet(799))
c.send()
c.recv()
counted()

title('large ones')
r = lite('r', 705)
c.connect(inet(705))
for size, coverage in (1472, 0), (1473, 0), (65507, 0), (65508, 0), (30000, 20):
    c.option(LITE, SEND_COVERAGE, coverage)
    c.send('x' * size)
    r.recv(70000)
c.send('ab', MORE)
c.send('cd')
r.recv()

title('files')
for line in open('/proc/net/udplite'):
    print(' ', *line.split()[1:4])
print(*(x for x in open('/proc/net/sockstat') if x.startswith('UDPLITE')))
