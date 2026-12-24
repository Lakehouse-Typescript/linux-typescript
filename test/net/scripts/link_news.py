"""What others hear when the settings of a device change, which depends on whether it is up and the port of a bridge."""
import errno
import socket as S
import struct
import time

from calls import title
from netlink_messages import attribute, kind, link, mac

NEW, NEW_NAME, DELETE_NAME = 16, 108, 109
UP, DEBUG, NO_ARP, PROMISCUOUS, ALL_MULTICAST, MULTICAST, DYNAMIC = 1, 4, 0x80, 0x100, 0x200, 0x1000, 0x8000
asking = S.socket(S.AF_NETLINK, S.SOCK_RAW, 0)
listening = S.socket(S.AF_NETLINK, S.SOCK_RAW, 0)
listening.bind((0, 1))
listening.setblocking(False)


def ask(body, what=NEW, flags=5):
    asking.send(struct.pack('IHHII', 16 + len(body), what, flags, 1, 0) + body)
    e, = struct.unpack_from('i', asking.recv(4096), 16)
    return errno.errorcode[-e] if e else 'ok'


def news():
    out = []
    try:
        while True:
            b = listening.recv(9999)
            index, flags, changed = struct.unpack_from('iII', b, 20)
            gone = 'gone ' if b[4] == 17 else ''
            out.append('%s%s%s %x/%x' % (gone, NAMES[index], ' as port' if b[16] == 7 else '', flags, changed))
    except BlockingIOError:
        return ', '.join(out) or '-'


def change(name, *a, **k):
    print('%-24s' % name, ask(*a, **k), news())


def about(name=None, data=None, port=None, port_data=None):
    return attribute(18, b''.join(attribute(n, v) for n, v in ((1, name), (2, data), (4, port), (5, port_data)) if v is not None))


ask(link() + attribute(3, 'br0') + kind('bridge'), flags=0x605)
for a, b in ('v0', 'v1'), ('v2', 'v3'):
    ask(link() + attribute(3, a) + kind('veth', attribute(1, link() + attribute(3, b))), flags=0x605)
INDEX = {name: S.if_nametoindex(name) for name in ('br0', 'v0', 'v1', 'v2', 'v3')}
NAMES = {i: name for name, i in INDEX.items()}
COST = attribute(3, struct.pack('I', 40))
DELAY = attribute(1, struct.pack('I', 400))


def everything(name):
    i = INDEX[name]
    me = link(i)
    title(name)
    for words, type, values in (
        ('MTU', 4, (1500, 1450, 1500)), ('group', 27, (3, 3, 0)), ('queue', 13, (77, 77)), ('GSO size', 41, (30000, 65536)),
        ('link mode', 17, (b'\1', b'\0')), ('alias', 20, ('x', 'x')), ('broadcast', 2, (b'\xff' * 5 + b'\1', b'\xff' * 6)),
    ):
        for v in values:
            change('%s %s' % (words, v.hex() if isinstance(v, bytes) else v), me + attribute(type, v))
    change('address', me + mac(0x55))
    change('same address', me + mac(0x55))
    change('alias, queue', me + attribute(20, 'y') + attribute(13, 78))
    change('alias, MTU', me + attribute(20, 'y') + attribute(4, 1400))
    change('another name', me + attribute(0x8034, attribute(53, 'other')), NEW_NAME, 0x605)
    change('without it', me + attribute(0x8034, attribute(53, 'other')), DELETE_NAME)
    for words, flag in ('promiscuous', PROMISCUOUS), ('all multicast', ALL_MULTICAST), ('no ARP', NO_ARP), ('debug', DEBUG), ('dynamic', DYNAMIC):
        change(words, link(i, flag, flag))
        change('the same', link(i, flag, flag))
        change('no longer', link(i, 0, flag))
    change('no multicast', link(i, 0, MULTICAST))
    change('multicast', link(i, MULTICAST, MULTICAST))
    this, other = ('bridge', 'dummy') if name == 'br0' else ('veth', 'bridge')
    for words, more in (
        ('unknown kind', about('nothing')), ('with data', about('nothing', DELAY)), ('other kind', about(other)), ('with data', about(other, DELAY)),
        ('its kind', about(this)), ('without data', about(this, b'')), ('data only', about(None, DELAY)), ('port data only', about(None, None, None, COST)),
        ('empty port data', about(None, None, None, b'')), ('kind of port', about(None, None, 'bridge')),
        ('with data', about(None, None, 'bridge', COST)), ('unknown kind of port', about(None, None, 'nothing')),
        ('with data', about(None, None, 'nothing', COST)), ('as ip does it', about('bridge_slave', None, None, COST)),
        ('impossible cost', about('bridge_slave', None, None, attribute(3, struct.pack('I', 0)))),
    ):
        change(words, me + more)
    if name == 'br0':
        change('forward delay', me + about(this, DELAY))
    for words, type, address in ('multicast', 0, b'\1\0\0\0\0\7'), ('promiscuous', 1, b''), ('all multicast', 2, b''), ('unicast', 3, b'\2\0\0\0\0\7'):
        s = S.socket(S.AF_PACKET, S.SOCK_RAW)
        wish = struct.pack('iHH8s', i, type, len(address), address)
        print('a socket wants', words)
        for option in 1, 1, 2, 2:
            s.setsockopt(263, option, wish)
            print(' ', news())


try:
    while listening.recv(9999):
        pass
except BlockingIOError:
    pass
everything('v2')
everything('br0')
change('to a bridge', link(INDEX['v0']) + attribute(10, INDEX['br0']))
change('again', link(INDEX['v0']) + attribute(10, INDEX['br0']))
everything('v0')
for i in INDEX.values():
    ask(link(i, UP, UP))
# The carrier takes its time.
time.sleep(1.5)
news()
for name in 'v2', 'br0', 'v0':
    everything(name)
ask(link(INDEX['br0']), 17)
time.sleep(1.1)
news()
title('alone')
for words, body in (
    ('down, no ARP', link(INDEX['v3'], NO_ARP, UP | NO_ARP)), ('up, ARP', link(INDEX['v3'], UP, UP | NO_ARP)),
):
    ask(body)
    time.sleep(1.1)
    print(words, news())
