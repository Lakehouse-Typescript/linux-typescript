"""What a machine sends to itself: which device it seems to come from, and what devices of sockets have to do with it."""
import errno
import fcntl
import select
import socket as S
import struct

from calls import title
from netlink_messages import address, attribute, ip, kind, link, neighbour, route, rule
from raw_packets import icmp
from raw_packets import ip as packet
from raw_packets import udp as datagram

PORT = 4000
LOCAL = 2
news = S.socket(S.AF_NETLINK, S.SOCK_RAW, 0)


def ask(what, body, flags=0x600):
    news.send(struct.pack('IHHII', 16 + len(body), what, flags | 5, 1, 0) + body)
    e, = struct.unpack_from('i', news.recv(4096), 16)
    if e:
        raise OSError(-e, 'netlink request %d' % what)


def setting(name, v):
    with open('/proc/sys/net/ipv4/' + name, 'w') as f:
        f.write(str(v))


def add_address(device, text):
    ask(20, address(index=device) + attribute(2, ip(text)) + attribute(4, ip(text[:text.rindex('.')] + '.255')))


def add_route(text, device, prefix=24, **more):
    ask(24, route(prefix, scope=254 if more else 253, **more) + attribute(1, ip(text)) + attribute(4, device))


for a, b in ('va', 'vb'), ('da', 'db'):
    ask(16, link() + attribute(3, a) + kind('veth', attribute(1, link() + attribute(3, b))))
names = {name: S.if_nametoindex(name) for name in ('lo', 'va', 'vb', 'da', 'db')}
for i in names.values():
    ask(16, link(i, 1, 1), 0)
add_address(names['va'], '10.0.0.2')
add_address(names['va'], '10.0.0.3')
add_address(names['vb'], '10.1.0.1')
add_address(names['da'], '10.2.0.1')
add_route('10.9.0.0', names['lo'])
add_route('10.8.0.0', names['lo'], kind=LOCAL, table=255)
add_route('10.8.1.0', names['va'], kind=LOCAL, table=255)
add_route('10.8.2.0', names['lo'], kind=LOCAL, table=77)
ask(32, rule(table=77, prefix=24) + attribute(1, ip('10.8.2.0')))
WHO = {i: name for name, i in names.items()} | {S.if_nametoindex('tun0'): 'tun0'}


def result(call, *arguments):
    try:
        return call(*arguments)
    except OSError as e:
        return errno.errorcode[e.errno]


def bound(type, device, protocol=0):
    s = S.socket(S.AF_INET, type, protocol)
    s.setblocking(False)
    s.setsockopt(S.SOL_IP, S.IP_PKTINFO, 1)
    s.setsockopt(S.SOL_SOCKET, S.SO_REUSEADDR, 1)
    s.setsockopt(S.SOL_SOCKET, S.SO_BROADCAST, 1)
    if device:
        s.setsockopt(S.SOL_SOCKET, S.SO_BINDTODEVICE, device.encode())
    return s


def heard(s):
    """Who sent the next datagram, and what IP_PKTINFO says about it."""
    try:
        _, news, _, peer = s.recvmsg(99, 99)
    except BlockingIOError:
        return 'nothing'
    device, local, to = struct.unpack('i4s4s', news[0][2])
    return 'from %s through %s, local %s, to %s' % (peer[0], WHO[device], S.inet_ntoa(local), S.inet_ntoa(to))


def connection(s, to):
    s.connect_ex((to, PORT))
    p = select.poll()
    p.register(s, 0x1c)
    events = p.poll(0)
    return 'waits' if not events else 'refused' if events[0][1] & 8 else 'connected'


title('devices of sockets')
for listens in '', 'va', 'lo':
    for sends in '', 'va', 'vb', 'lo':
        print('-- listener', listens or 'any', 'sender', sends or 'any')
        for to in '10.0.0.3', '10.1.0.1', '127.0.0.1':
            r, l = bound(S.SOCK_DGRAM, listens), bound(S.SOCK_STREAM, listens)
            r.bind(('', PORT))
            l.bind(('', PORT))
            l.listen(1)
            s, c = bound(S.SOCK_DGRAM, sends), bound(S.SOCK_STREAM, sends)
            sent = result(s.sendto, b'x', (to, PORT))
            print(' ', to, sent, heard(r), '-', connection(c, to))
            for x in r, l, s, c:
                x.close()

title('routes that lead here')
r = bound(S.SOCK_DGRAM, '')
r.bind(('', PORT))
for to in '10.9.0.1', '10.8.0.1', '10.8.1.1', '10.8.2.1', '127.255.255.255', '10.0.0.255':
    s = bound(S.SOCK_DGRAM, '')
    print(to, result(s.sendto, b'x', (to, PORT)), heard(r))

title('packets that only look like ours')
play = S.socket(S.AF_PACKET, S.SOCK_DGRAM)
for source, to in ('10.0.0.2', '10.0.0.2'), ('127.0.0.1', '127.0.0.1'), ('10.1.0.1', '10.0.0.2'), ('10.0.0.9', '10.0.0.2'), ('10.0.0.9', '10.9.0.1'):
    play.sendto(packet(body=datagram(src=source, dst=to), src=source, dst=to), ('lo', 0x800, 0, 0, b'\xff' * 6))
    print(source, to, heard(r))

title('leaving with an address of the loopback device')
for to in '10.0.0.9', '10.0.0.2', '10.0.0.255', '224.0.0.1':
    for allowed in 0, 1:
        setting('conf/va/route_localnet', allowed)
        s = bound(S.SOCK_DGRAM, '')
        s.bind(('127.0.0.1', 0))
        print(to, 'allowed' if allowed else 'forbidden', result(s.sendto, b'x', (to, PORT)), result(s.connect, (to, PORT)))
setting('conf/va/route_localnet', 0)

title('answers to an echo')
setting('icmp_echo_ignore_broadcasts', 0)
for name, i in names.items():
    setting('conf/%s/rp_filter' % name, 0)
setting('conf/all/rp_filter', 0)
for text, device in ('10.0.0.9', 'va'), ('10.1.0.9', 'vb'), ('10.2.0.9', 'da'):
    ask(28, neighbour(names[device], 0x80) + attribute(1, ip(text)) + attribute(2, b'\2\0\0\0\0\t'), 0x500)
raw = bound(S.SOCK_RAW, '', 1)
raw.setsockopt(S.SOL_IP, S.IP_MULTICAST_IF, S.inet_aton('10.0.0.2'))
taps = S.socket(S.AF_PACKET, S.SOCK_DGRAM, S.htons(3))
taps.settimeout(0.1)


def answers():
    """The echo reply that goes out."""
    try:
        while True:
            b, (name, protocol, way, *_) = taps.recvfrom(999)
            if way == 4 and protocol == 0x800 and b[9] == 1 and b[20] == 0:
                return '%s to %s through %s' % (S.inet_ntoa(b[12:16]), S.inet_ntoa(b[16:20]), name)
    except TimeoutError:
        return 'none'


def mac(name):
    return fcntl.ioctl(raw, 0x8927, name.encode().ljust(40, b'\0'))[18:24]


for to in '10.0.0.3', '10.9.0.1', '10.8.0.1', '10.8.2.1', '224.0.0.1', '127.255.255.255':
    print(to, result(raw.sendto, icmp(8), (to, 0)), answers())
for device, peer in ('va', 'vb'), ('vb', 'va'):
    for source in '10.0.0.9', '10.1.0.9', '10.2.0.9':
        for to in '10.0.0.3', '224.0.0.1', '10.0.0.255', '255.255.255.255':
            everybody = to[-3:] == '255'
            play.sendto(packet(1, icmp(8), src=source, dst=to), (peer, 0x800, 0, 0, b'\xff' * 6 if everybody else mac(device)))
            print(source, 'to', to, 'on', device, '-', answers())

title('who gets an answer from ARP')
wire = S.socket(S.AF_PACKET, S.SOCK_RAW)
wire.bind(('vb', 0x806))
wire.settimeout(0.01)


def learned():
    return sorted(x.split()[0] for x in open('/proc/net/arp') if x.split()[-1] == 'va')


number = 0
for name in 'nothing', 'accept_local', 'rp_filter', 'route_localnet':
    print('--', name)
    for n in 'accept_local', 'rp_filter', 'route_localnet':
        setting('conf/va/' + n, int(n == name))
    for source in '10.0.0.8', '10.0.0.2', '10.1.0.1', '10.2.0.8', '127.0.0.1', '0.0.0.0', '224.0.0.5', '255.255.255.255', '240.0.0.1':
        for target in '10.0.0.2', '127.0.0.1':
            number += 1
            sender = bytes([2, 0, 0, 0, 1, number])
            before = learned()
            wire.send(b'\xff' * 6 + sender + struct.pack('!HHHBBH', 0x806, 1, 0x800, 6, 4, 1) + sender + S.inet_aton(source) + b'\0' * 6 + S.inet_aton(target))
            try:
                while True:
                    b = wire.recv(99)
                    if b[:6] == sender and b[21] == 2:
                        break
            except TimeoutError:
                continue
            print(' ', source, 'asks for', target, '- gets an answer', 'and is remembered' if learned() != before else '')
