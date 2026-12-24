"""What we believe when a router says that a packet is too big or that there is a better way."""
import os
import socket as S
import struct
import time

from calls import title
from netlink_messages import attribute, route
from raw_packets import ICMP, OTHER, OURS, PEER, UDP, describe, icmp, ip, setting, udp
from tun_network import tun

FAR, GATEWAY = '99.1.1.1', '10.7.0.40'
CLONED = 0x200
news = S.socket(S.AF_NETLINK, S.SOCK_RAW, 0)
news.setsockopt(270, 12, 1)


def ask(kind, flags, body):
    news.send(struct.pack('IHHII', 16 + len(body), kind, flags | 1, 1, 0) + body)


def replies():
    while True:
        b = news.recv(65536)
        while b:
            size, kind, flags = struct.unpack_from('IHH', b)
            if kind == 3:
                return
            yield kind, b[16:size]
            if not flags & 2:
                return
            b = b[(size + 3) & ~3:]


def attributes(b):
    out = {}
    while b:
        size, kind = struct.unpack_from('HH', b)
        out[kind] = b[4:size]
        b = b[(size + 3) & ~3:]
    return out


def words(m):
    a = attributes(m[12:])
    out = [S.inet_ntoa(a[1])]
    if 5 in a:
        out.append('via ' + S.inet_ntoa(a[5]))
    if struct.unpack_from('I', m, 8)[0] & 0x40000:
        out.append('redirected')
    for kind, v in attributes(a.get(8, b'')).items():
        out.append('%s %d' % ({1: 'locked', 2: 'mtu'}.get(kind, kind), *struct.unpack('I', v)))
    left = struct.unpack_from('I', a[12], 8)[0]
    if left:
        out.append('for %d minutes' % round(left / 6000))
    return ' '.join(out)


def way(to=FAR):
    ask(26, 0, route(prefix=32, table=0, protocol=0, kind=0) + attribute(1, S.inet_aton(to)))
    for kind, m in replies():
        return words(m)


def everything():
    ask(26, 0x300, route(table=0, protocol=0, kind=0, flags=CLONED))
    return sorted(words(m) for _, m in replies())


def forget():
    with open('/proc/sys/net/ipv4/route/flush', 'w') as f:
        f.write('1')


def about(proto=UDP, body=None, dst=PEER, src=OURS):
    return ip(proto, udp(src=src, dst=dst) if body is None else body, src=src, dst=dst)


def too_big(quoted, mtu, src=PEER):
    os.write(tun, ip(ICMP, icmp(3, 4, struct.pack('!HH', 5, mtu) + quoted), src=src))


def redirect(gateway, quoted, src=GATEWAY, code=1):
    os.write(tun, ip(ICMP, icmp(5, code, S.inet_aton(gateway) + quoted), src=src))


def flags_of(f, *a, **k):
    f(*a, **k)
    r = way(PEER if f is too_big else FAR)
    forget()
    return r


def sent(s, n, to=PEER):
    try:
        s.sendto(bytes(n), (to, 9))
    except OSError as e:
        return e.strerror
    out = []
    while True:
        try:
            out.append(describe(os.read(tun, 9000)).split('protocol 17, ')[1])
        except BlockingIOError:
            return ' | '.join(out)


ask(24, 0x605, route(prefix=8, protocol=4, scope=0) + attribute(1, S.inet_aton('99.0.0.0')) + attribute(5, S.inet_aton(GATEWAY)))
print(next(replies())[1][:4].hex(), way())

title('too big')
print('no socket:', flags_of(too_big, about(), 576))
s = S.socket(S.AF_INET, S.SOCK_DGRAM)
s.bind((OURS, 5000))
print('unconnected:', flags_of(too_big, about(), 576))
s.connect((PEER, 4000))
print('connected:', flags_of(too_big, about(), 576))
print('another peer:', flags_of(too_big, about(body=udp(src=OURS, dst=PEER, port=4001)), 576))
print('from a router:', flags_of(too_big, about(), 576, src='10.7.0.50'))
for mtu in 0, 68, 551, 552, 1500, 9000:
    print('mtu %d:' % mtu, flags_of(too_big, about(), mtu))
for mode in range(6):
    s.setsockopt(0, 10, mode)
    print('mode %d:' % mode, flags_of(too_big, about(), 576))
s.setsockopt(0, 10, 1)
for mtu in 1000, 600, 800, 0, 1200:
    too_big(about(), mtu)
    print('one after the other, %d:' % mtu, way(PEER))
forget()
for mode in 1, 2, 3:
    setting('ip_no_pmtu_disc', mode)
    print('ip_no_pmtu_disc %d:' % mode, flags_of(too_big, about(), 576))
setting('ip_no_pmtu_disc', 0)

title('too big, other protocols')
for name, proto, body in ('echo', ICMP, icmp(8)), ('answer', ICMP, icmp(0)), ('time', ICMP, icmp(13)), ('other', OTHER, b'12345678'), ('tcp', 6, bytes(20)):
    print(name, 'without a socket:', flags_of(too_big, about(proto, body), 576))
    if proto != 6:
        with S.socket(S.AF_INET, S.SOCK_RAW, proto):
            print(name, 'with a raw socket:', flags_of(too_big, about(proto, body), 576))
            print(name, 'not ours:', flags_of(too_big, about(proto, body, src='10.7.0.99'), 576))

title('what is sent then')
for mtu in 1000, 0:
    s.setsockopt(0, 10, 1)
    too_big(about(), mtu)
    for mode in range(6):
        s.setsockopt(0, 10, mode)
        print('learned %d, mode %d: IP_MTU %d,' % (mtu, mode, s.getsockopt(0, 14)), ' / '.join(sent(s, n) for n in (500, 540, 1100)))
    forget()

title('redirects')
far = about(dst=FAR)
t = S.socket(S.AF_INET, S.SOCK_DGRAM)
print('no socket:', flags_of(redirect, '10.7.0.41', about(dst=FAR, body=udp(src=OURS, dst=FAR, port=7))))
s.close()
s = S.socket(S.AF_INET, S.SOCK_DGRAM)
s.bind((OURS, 5000))
print('unconnected:', flags_of(redirect, '10.7.0.41', far))
s.connect((FAR, 4000))
print('connected:', flags_of(redirect, '10.7.0.41', far))
print('not from the gateway:', flags_of(redirect, '10.7.0.41', far, src=PEER))
for gateway in '10.8.0.1', GATEWAY, OURS, '10.7.0.255', '224.0.0.5':
    print('to %s:' % gateway, flags_of(redirect, gateway, far))
for code in 0, 2, 3, 4:
    print('code %d:' % code, flags_of(redirect, '10.7.0.41', far, code=code))
print('unknown protocol:', flags_of(redirect, '10.7.0.41', about(200, b'12345678', dst=FAR)))
setting('ip_forward', 1)
print('router:', flags_of(redirect, '10.7.0.41', far))
setting('conf/all/accept_redirects', 1)
print('router that listens:', flags_of(redirect, '10.7.0.41', far))
setting('ip_forward', 0)
for off in 'all', 'tun0':
    setting('conf/%s/accept_redirects' % off, 0)
    print('off for %s:' % off, flags_of(redirect, '10.7.0.41', far))
setting('conf/all/accept_redirects', 1)
for name in 'shared_media', 'secure_redirects':
    for off in 'all', 'tun0':
        setting('conf/%s/%s' % (off, name), 0)
        print('no %s for %s:' % (name, off), flags_of(redirect, '10.7.0.41', far), '/', flags_of(redirect, '10.8.0.1', far))
setting('conf/all/shared_media', 1)

title('both together')
redirect('10.7.0.41', far)
print(way(), '/', way('99.1.1.2'))
too_big(far, 1000, src=GATEWAY)
print(way(), '/', way('99.1.1.2'))
s.connect((PEER, 4000))
too_big(about(), 100)
way(PEER)
for line in everything():
    print('  ', line)
forget()
print('forgotten', everything())
