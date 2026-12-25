"""The old calls on devices: which of them each kind of socket knows, ARP entries, routes, bridges and time stamps."""
import ctypes
import errno
import fcntl
import os
import socket as S
import struct

from calls import title
from netlink_messages import attribute, kind, link, mac

SET_ARP, GET_ARP, DELETE_ARP, ADD_ROUTE, DELETE_ROUTE = 0x8955, 0x8954, 0x8953, 0x890b, 0x890c
FLAGS, ADDRESS, PEER, BROADCAST, MASK = 0x8914, 0x8916, 0x8918, 0x891a, 0x891c
GET_BRIDGE, SET_BRIDGE, ADD_BRIDGE, DELETE_BRIDGE = 0x8940, 0x8941, 0x89a0, 0x89a1
SET_STAMPS = 0x89b0
COMPLETE, PERMANENT, PUBLISH, TRAILERS, WITH_MASK, DONT_PUBLISH, MAGIC = 2, 4, 8, 0x10, 0x20, 0x40, 0x80


def call(s, request, data):
    b = bytearray(data)
    try:
        return fcntl.ioctl(s, request, b, True), b
    except OSError as e:
        return errno.errorcode[e.errno], b


def answer(s, request, data):
    return call(s, request, data)[0]


def ip(text, family=2):
    return struct.pack('HH4s8x', family, 0, S.inet_aton(text))


def device(name, data=b''):
    return name.encode().ljust(16, b'\0') + data.ljust(24, b'\0')


def entry(where, name='', hardware=b'\2\0\0\0\0\3', flags=COMPLETE | PERMANENT, mask='0.0.0.0', family=2, type=1, mask_family=0):
    return ip(where, family) + struct.pack('H6s8xi', type, hardware, flags) + ip(mask, mask_family) + name.encode().ljust(16, b'\0')


def table():
    with open('/proc/net/arp') as f:
        return sorted(' '.join(l.split()) for l in f.read().splitlines()[1:])


def proxies():
    out = []
    for name in 'all', 'default', 'lo', 'v0', 'v1':
        with open('/proc/sys/net/ipv4/conf/%s/proxy_arp' % name) as f:
            if f.read().strip() != '0':
                out.append(name)
    return out


def some(names):
    return ' '.join('%x=%s' % (r, a) for r, a in names)


udp, tcp, raw = S.socket(S.AF_INET, S.SOCK_DGRAM), S.socket(S.AF_INET), S.socket(S.AF_INET, S.SOCK_RAW, 1)
packet, unix, netlink = S.socket(S.AF_PACKET, S.SOCK_RAW, 0), S.socket(S.AF_UNIX, S.SOCK_DGRAM), S.socket(S.AF_NETLINK, S.SOCK_RAW, 0)

UP = struct.pack('H', 1)
call(udp, FLAGS, device('lo', UP))
title('who knows what')
arguments = {'nothing': bytes(200), 'lo': device('lo', ip('127.0.0.1')) + bytes(200), 'an entry': entry('127.0.0.9', 'lo'), 'an entry without a device': entry('0.0.0.0')}
# These change something, open files, need a machine with more modules, or are tried below.
LEFT_OUT = {FLAGS, 0x894c, 0x8922, 0x8923, 0x8982, 0x8983, ADD_BRIDGE, DELETE_BRIDGE, 0x89a2, 0x89a3, 0x89e0}
for name, s in ('packet', packet), ('udp', udp), ('unix', unix), ('netlink', netlink):
    for words, data in arguments.items():
        seen = {}
        for r in [*range(0x8905, 0x890d), *range(0x8910, 0x89c0)]:
            if r not in LEFT_OUT:
                seen.setdefault(str(answer(s, r, data)), []).append('%x' % (r & 255))
        for a in sorted(seen):
            if a != 'ENOTTY':
                print('  %s, %s, %s: %s' % (name, words, a, ' '.join(seen[a])))
some_calls = 0x8905, 0x8906, 0x8907, 0x8934, 0x8935, 0x8915, ADD_ROUTE, GET_ARP, 0x89e1, 0x89ef
for name, s in ('tcp', tcp), ('raw', raw), ('unix stream', S.socket(S.AF_UNIX)):
    print('  %s: %s' % (name, some((r, answer(s, r, bytes(200))) for r in some_calls)))

title('addresses')
body = link() + attribute(3, 'v0') + mac(1) + kind('veth', attribute(1, link() + attribute(3, 'v1') + mac(2)))
netlink.send(struct.pack('IHHII', 16 + len(body), 16, 0x605, 1, 0) + body)
print('  made', struct.unpack_from('i', netlink.recv(4096), 16)[0])
for name in 'v0', 'v1', 'lo':
    print('  up', name, answer(udp, FLAGS, device(name, UP)))
for words, s, r, address in (
    ('address', packet, ADDRESS, ip('10.0.0.1')), ('mask', packet, MASK, ip('255.255.255.0')), ('mask without a family', udp, MASK, ip('255.255.0.0', 0)),
    ('other end', packet, PEER, ip('10.0.0.2')), ('broadcast', packet, BROADCAST, ip('10.0.0.255')),
):
    print(' ', words, answer(s, r, device('v0', address)))
for r in ADDRESS, PEER, BROADCAST, MASK:
    a, b = call(packet, r - 1, device('v0'))
    print('  %x' % (r - 1), a, S.inet_ntoa(b[20:24]))
call(packet, PEER, device('v0', ip('10.0.0.1')))

title('ARP entries')
OWN = bytes([2, 0, 0, 0, 0, 1])


def steps(words, *list):
    names = {SET_ARP: 'set', GET_ARP: 'get', DELETE_ARP: 'delete'}
    print('  %s: %s | %s | %s' % (words, ' '.join('%s %s' % (names[r], answer(packet, r, data)) for r, data in list), table(), proxies()))


for words, e in {
    'plain': entry('10.0.0.3', 'v0'), 'without a device': entry('10.0.0.4'), 'far away': entry('8.8.8.8'), 'our own': entry('10.0.0.1'), 'loopback': entry('127.0.0.5'),
    'other family': entry('10.0.0.3', 'v0', family=10), 'type 0': entry('10.0.0.5', 'v0', type=0), 'type 772': entry('10.0.0.5', 'v0', type=772), 'no such device': entry('10.0.0.5', 'nope'),
    'no flags': entry('10.0.0.6', 'v0', flags=0), 'complete': entry('10.0.0.6', 'v0', flags=COMPLETE), 'permanent': entry('10.0.0.7', 'v0', flags=PERMANENT),
    'mask, not published': entry('10.0.0.8', 'v0', flags=WITH_MASK | COMPLETE | PERMANENT), 'do not publish': entry('10.0.0.8', 'v0', flags=DONT_PUBLISH | COMPLETE),
    'magic': entry('10.0.0.8', 'v0', flags=MAGIC | COMPLETE), 'trailers': entry('10.0.0.8', 'v0', flags=TRAILERS | COMPLETE),
    'group': entry('224.0.0.1', 'v0'), 'everybody': entry('255.255.255.255', 'v0'), 'nobody': entry('0.0.0.0', 'v0'),
}.items():
    a = answer(packet, SET_ARP, e)
    t = table()
    got, b = call(udp, GET_ARP, e)
    told = '%s %s flags %x on %s' % (S.inet_ntoa(b[4:8]), b[18:24].hex(), struct.unpack_from('i', b, 32)[0], b[52:68].split(b'\0')[0].decode()) if got == 0 else ''
    print('  %s: set %s, get %s %s, delete %s, again %s | %s' % (words, a, got, told, answer(packet, DELETE_ARP, e), answer(udp, DELETE_ARP, e), t))
for words, more in {
    'published': dict(name='v0', flags=PUBLISH | COMPLETE | PERMANENT), 'published everywhere': dict(flags=PUBLISH), 'published for an address of ours': dict(flags=PUBLISH | COMPLETE, hardware=OWN),
    'published, type 0': dict(flags=PUBLISH, type=0), 'published for an address of ours, type 0': dict(flags=PUBLISH | COMPLETE, hardware=OWN, type=0),
    'published for loopback': dict(flags=PUBLISH | COMPLETE, hardware=bytes(6), type=772), 'one address': dict(flags=PUBLISH | WITH_MASK, mask='255.255.255.255'),
    'one address, with a family': dict(name='v0', flags=PUBLISH | WITH_MASK | COMPLETE, mask='255.255.255.255', mask_family=2),
    'a network': dict(where='10.0.0.0', name='v0', flags=PUBLISH | WITH_MASK | COMPLETE, mask='255.255.255.0', mask_family=2),
    'all addresses': dict(where='0.0.0.0', flags=PUBLISH | WITH_MASK), 'all addresses on v0': dict(where='0.0.0.0', name='v0', flags=PUBLISH | WITH_MASK),
    'all addresses for ours': dict(where='0.0.0.0', flags=PUBLISH | WITH_MASK | COMPLETE, hardware=OWN), 'an address, but mask 0': dict(flags=PUBLISH | WITH_MASK),
    'far away': dict(where='8.8.8.8', name='v0', flags=PUBLISH), 'nobody': dict(where='0.0.0.0', name='v0', flags=PUBLISH), 'nobody anywhere': dict(where='0.0.0.0', flags=PUBLISH),
    'a mask without the flag': dict(name='v0', flags=PUBLISH, mask='255.0.0.0'),
}.items():
    e = entry(**{'where': '10.0.0.20', **more})
    steps(words, (SET_ARP, e))
    steps('  again', (SET_ARP, e), (GET_ARP, e))
    steps('  gone', (DELETE_ARP, e), (DELETE_ARP, e))
first, second = entry('10.0.0.30', 'v0'), entry('10.0.0.30', 'v0', bytes([2, 0, 0, 0, 0, 4]), COMPLETE)
steps('another address', (SET_ARP, first), (SET_ARP, second))
steps('and back', (SET_ARP, first), (DELETE_ARP, second))
e = entry('127.0.0.5', 'lo', type=772)
steps('on loopback', (SET_ARP, e), (GET_ARP, e), (DELETE_ARP, e))
steps('type 0 by the route', (SET_ARP, entry('10.0.0.20', type=0)), (DELETE_ARP, entry('10.0.0.20', type=5)))
call(udp, FLAGS, device('v1', bytes(2)))
steps('a device that is down', (SET_ARP, entry('10.0.0.3', 'v1')))
print('  with a label:', some((r, answer(packet, r, d)) for r, d in (
    (ADDRESS, device('v0:1', ip('10.0.1.1'))), (SET_ARP, entry('10.0.1.3', 'v0:1')), (0x8930, device('v0:1')), (0x8921, device('v0:1')), (0x8933, device('v0:9')), (0x8915, device('v0:9')), (0x8915, device('v0:1')))))

title('routes')


def way(to, mask, by='0.0.0.0', flags=1, families=(2, 2, 2), name=None):
    keep = ctypes.create_string_buffer(name.encode()) if name else None
    b = bytes(8) + ip(to, families[0]) + ip(by, families[1]) + ip(mask, families[2])
    return b + struct.pack('Hh4xQBB6xh6xQQQH6x', flags, 0, 0, 0, 0, 0, ctypes.addressof(keep) if keep else 0, 0, 0, 0), keep


for words, more in {
    'plain': dict(name='v0'), 'no family': dict(name='v0', families=(0, 2, 2)), 'router without a family': dict(by='10.0.0.2', flags=3, families=(2, 0, 2)), 'mask without a family': dict(name='v0', families=(2, 2, 0)),
    'mask of another family': dict(name='v0', families=(2, 2, 10)), 'mask with a hole': dict(name='v0', mask='255.0.255.0'), 'more than the mask': dict(name='v0', to='10.7.0.1'), 'without a device': {},
    'no such device': dict(name='nope'), 'router': dict(by='10.0.0.2', flags=3), 'router far away': dict(by='9.0.0.2', flags=3), 'not up': dict(name='v0', flags=0), 'refuse': dict(flags=0x200),
}.items():
    b, keep = way(**{'to': '10.7.0.0', 'mask': '255.255.0.0', **more})
    print('  %s: %s' % (words, some((r, answer(s, r, b)) for s, r in ((packet, ADD_ROUTE), (udp, ADD_ROUTE), (packet, DELETE_ROUTE), (udp, DELETE_ROUTE), (unix, ADD_ROUTE)))))

title('bridges')
kept = []


def text(b, size=40):
    kept.append(ctypes.create_string_buffer(b, size))
    return ctypes.addressof(kept[-1])


def bridge(request, *words, s=udp):
    return answer(s, request, struct.pack('3Q', *(w & 0xffffffffffffffff for w in words), *[0] * (3 - len(words))))


print('  version', bridge(GET_BRIDGE, 0), bridge(SET_BRIDGE, 0), 'no such call', bridge(GET_BRIDGE, 9), bridge(SET_BRIDGE, 9))
print('  add', bridge(SET_BRIDGE, 2, text(b'br7')), 'again', bridge(SET_BRIDGE, 2, text(b'br7')), bridge(GET_BRIDGE, 2, text(b'br7')))
many = ctypes.create_string_buffer(1 << 20)
numbers = ctypes.cast(many, ctypes.POINTER(ctypes.c_int))
print('  list', bridge(GET_BRIDGE, 1, ctypes.addressof(many), 8), numbers[0] == S.if_nametoindex('br7'), numbers[1])
print('  add another way', answer(udp, ADD_BRIDGE, device('br8')))
print('  list of', [(n, bridge(GET_BRIDGE, 1, ctypes.addressof(many), n)) for n in (0, 1, 8, 1024, 2047, 2048, 2049, 4096, 5000, -1, 1 << 32, (1 << 32) + 5)], bridge(GET_BRIDGE, 1, 8, 4))
print('  names', [(n, bridge(GET_BRIDGE, 2, text(n))) for n in (b'v0', b'', b'a/b', b'abcdefghijklmnopqrstu', b'x%d')], [(n, answer(udp, ADD_BRIDGE, device(n))) for n in ('a/b', '', 'y%d')])
print('  now', sorted(n for _, n in S.if_nameindex() if n not in ('lo', 'v0', 'v1')))
print('  remove', bridge(SET_BRIDGE, 3, text(b'br7')), 'again', bridge(SET_BRIDGE, 3, text(b'br7')), 'no bridge', answer(udp, DELETE_BRIDGE, device('v0')), 'another way', answer(udp, DELETE_BRIDGE, device('br8')))
for name in 'abcdefghijklmno', 'x0', 'y0':
    print(' ', name, 'up', answer(udp, FLAGS, device(name, UP)), 'remove', answer(udp, DELETE_BRIDGE, device(name)), 'down', answer(udp, FLAGS, device(name, bytes(2))), 'remove', answer(udp, DELETE_BRIDGE, device(name)))

title('drivers')
DRIVER = 0x8930, 0x8937, 0x8946, 0x8947, 0x8948, 0x8949, 0x894a, 0x8970, 0x8971, 0x8990, 0x8994, SET_STAMPS, 0x89b1, 0x89f0, 0x89ff
buffer = ctypes.create_string_buffer(64)
good, bad = struct.pack('Q', ctypes.addressof(buffer)), struct.pack('Q', 8)
for name in 'lo', 'v0', 'nope':
    print('  %s: %s' % (name, some((r, answer(udp, r, device(name, good))) for r in DRIVER)))
    print('  %s with a bad pointer: %s' % (name, some((r, answer(udp, r, device(name, bad))) for r in DRIVER)))


def stamps(flags, out, into):
    struct.pack_into('3i', buffer, 0, flags, out, into)
    return answer(udp, SET_STAMPS, device('v0', good))


print('  stamps out', [stamps(0, n, 0) for n in range(-1, 6)], 'in', [stamps(0, 0, n) for n in range(-1, 18)], 'flags', [stamps(n, 0, 0) for n in (0, 1, 2, 3, -1)], stamps(2, 99, 0), stamps(1, 99, 0))
libc = ctypes.CDLL(None, use_errno=True)
print('  no argument:', some((r, libc.ioctl(udp.fileno(), r, None) and errno.errorcode[ctypes.get_errno()]) for r in (0x8910, 0x8912, 0x8913, 0x8915, GET_BRIDGE, 0x8946, GET_ARP, ADD_ROUTE, ADD_BRIDGE, 0x89f0)))

title('without privileges')
os.setgroups([])
os.setresuid(1000, 1000, 1000)
udp = S.socket(S.AF_INET, S.SOCK_DGRAM)
for words, e in ('plain', entry('10.0.0.3', 'v0')), ('other family', entry('10.0.0.3', 'v0', family=10)), ('no such device', entry('10.0.0.5', 'nope')):
    print('  %s: %s' % (words, some((r, answer(udp, r, e)) for r in (SET_ARP, GET_ARP, DELETE_ARP))))
for name in 'lo', 'nope':
    for family in 0, 2:
        print('  %s, family %d: %s' % (name, family, some((r, answer(udp, r, device(name, ip('1.2.3.4', family)))) for r in (
            FLAGS, ADDRESS, PEER, BROADCAST, MASK, 0x891e, 0x8922, 0x8923, 0x8924, 0x8929, 0x8930, 0x8931, 0x8937, 0x8943, 0x8946, 0x8947, 0x8948, 0x8949, 0x894a, 0x894b, 0x894c, 0x8971,
            0x8990, 0x8991, 0x8992, 0x8993, 0x8994, 0x8995, ADD_BRIDGE, DELETE_BRIDGE, 0x89a2, SET_STAMPS, 0x89b1, 0x89f0))))
print('  bridges', [bridge(r, n) for r in (GET_BRIDGE, SET_BRIDGE) for n in (0, 1, 2, 3, 9)])
print('  route', answer(udp, ADD_ROUTE, way('0.0.0.0', '0.0.0.0', families=(0, 0, 0))[0]))
