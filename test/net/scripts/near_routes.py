"""Who can be reached with SO_DONTROUTE and MSG_DONTROUTE, and where broadcast and multicast go without a route."""
import errno
import socket as S
import struct

from netlink_messages import address, attribute, ip, kind, link, route, rule

PORT = 9
news = S.socket(S.AF_NETLINK, S.SOCK_RAW, 0)


def ask(what, body, flags=0x600):
    news.send(struct.pack('IHHII', 16 + len(body), what, flags | 5, 1, 0) + body)
    e, = struct.unpack_from('i', news.recv(4096), 16)
    if e:
        raise OSError(-e, 'netlink request %d' % what)


def tried(call, *arguments):
    try:
        return call(*arguments)
    except OSError as e:
        return errno.errorcode[e.errno]


ask(16, link() + attribute(3, 'va') + kind('veth', attribute(1, link() + attribute(3, 'vb'))))
VA = S.if_nametoindex('va')
for i in S.if_nametoindex('lo'), VA, S.if_nametoindex('vb'):
    ask(16, link(i, 1, 1), 0)
ask(20, address(index=VA) + attribute(2, ip('10.9.0.1')) + attribute(4, ip('10.9.0.255')))
UNIVERSE, SITE, LINK, HOST = 0, 200, 253, 254


def way(to, prefix=24, scope=UNIVERSE, dev=True, via=None, what=24, flags=0x600, **more):
    body = route(prefix, scope=scope, **more) + attribute(1, ip(to))
    if via:
        body += attribute(5, ip(via))
    ask(what, body + (attribute(4, VA) if dev else b''), flags)


way('10.10.0.0', via='10.9.0.2')
way('10.11.0.0', scope=LINK)
way('10.12.0.0')
way('10.13.0.0', scope=HOST)
way('10.14.0.0', scope=SITE)
way('10.15.0.0', scope=LINK)
way('10.15.0.0', 28, via='10.9.0.2')
way('10.16.0.0', kind=7, dev=False)
way('10.17.0.0', kind=8, dev=False, scope=LINK)
way('10.18.0.0', scope=LINK, table=77)
ask(32, rule(table=77, prefix=24) + attribute(1, ip('10.18.0.0')))


def reach(kind, to, option=0, flag=0, late=False, **more):
    out = []
    for how in 'sendto', 'connect':
        s = S.socket(S.AF_INET, kind, 200 if kind == S.SOCK_RAW else 0)
        s.setblocking(False)
        if 'device' in more:
            s.setsockopt(S.SOL_SOCKET, S.SO_BINDTODEVICE, more['device'].encode())
        if 'source' in more:
            s.bind((more['source'], 0))
        if not late:
            s.setsockopt(S.SOL_SOCKET, S.SO_DONTROUTE, option)
        if how == 'sendto':
            out.append(tried(s.sendto, b'x', flag, (to, PORT)))
        else:
            out.append(tried(s.connect, (to, PORT)))
            s.setsockopt(S.SOL_SOCKET, S.SO_DONTROUTE, option)
            if kind != S.SOCK_STREAM:
                out.append(tried(s.send, b'x', flag))
        s.close()
    return out


print('# on the link')
for type in S.SOCK_DGRAM, S.SOCK_RAW, S.SOCK_STREAM:
    for to in ['127.0.0.1', '10.9.0.1', '10.9.0.2', '10.9.0.255', '255.255.255.255', '224.1.1.1', '1.1.1.1'] + ['10.%d.0.5' % i for i in range(10, 19)]:
        print(int(type), to, 'option', *reach(type, to, 1), 'flag', *reach(type, to, 0, S.MSG_DONTROUTE), 'neither', *reach(type, to))
for more in {'device': 'va'}, {'source': '10.9.0.1'}, {'late': True}:
    for type in S.SOCK_DGRAM, S.SOCK_STREAM:
        print(more, int(type), *[reach(type, to, 1, **more) for to in ('10.9.0.2', '10.10.0.5', '1.1.1.1')])

NONE = b'\0' * 4


def scatter(type, to, **by):
    out = []
    for how in 'connect', 'sendmsg':
        s = S.socket(S.AF_INET, type, 200 if type == S.SOCK_RAW else 0)
        s.setsockopt(S.SOL_SOCKET, S.SO_BROADCAST, 1)
        if 'multicast' in by:
            s.setsockopt(S.SOL_IP, S.IP_MULTICAST_IF, ip(by['multicast']))
        if 'unicast' in by:
            s.setsockopt(S.SOL_IP, 50, struct.pack('>I', by['unicast']))
        if 'device' in by:
            s.setsockopt(S.SOL_SOCKET, S.SO_BINDTODEVICE, by['device'].encode())
        if 'source' in by:
            s.bind((by['source'], 0))
        if 'direct' in by:
            s.setsockopt(S.SOL_SOCKET, S.SO_DONTROUTE, 1)
        if how == 'connect':
            out.append(tried(s.connect, (to, PORT)) or s.getsockname()[0])
        else:
            news = [(S.SOL_IP, S.IP_PKTINFO, struct.pack('I', by['news']) + NONE + NONE)] if 'news' in by else []
            out.append(tried(s.sendmsg, [b'x'], news, 0, (to, PORT)))
        s.close()
    return out


CHOICES = [{}, {'multicast': '10.9.0.1'}, {'unicast': VA}, {'device': 'va'}, {'source': '10.9.0.1'}, {'news': VA}, {'direct': 1},
           {'multicast': '10.9.0.1', 'source': '10.9.0.1'}, {'source': '127.0.0.1'}, {'device': 'lo'}]


def everywhere(title):
    print('# to many,', title)
    for type in S.SOCK_DGRAM, S.SOCK_RAW:
        for to in '255.255.255.255', '224.1.2.3', '10.9.0.255', '0.0.0.0':
            for by in CHOICES:
                print(int(type), to, *by, *scatter(type, to, **by))


everywhere('no route')
for title, more in (
    ('default route', dict(to='0.0.0.0', prefix=0, via='10.9.0.2')), ('broadcast route', dict(to='255.255.255.255', prefix=32, kind=3, scope=LINK)),
    ('unicast route', dict(to='240.0.0.0', prefix=4, scope=LINK)), ('multicast route', dict(to='224.0.0.0', prefix=4, kind=5)),
):
    way(**more)
    everywhere(title)
    print(tried(lambda: way(what=25, **more)))
    way(what=25, flags=0, **more)
