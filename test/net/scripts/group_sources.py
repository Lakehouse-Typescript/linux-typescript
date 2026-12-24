"""Multicast groups with lists of wanted and unwanted sources, RFC 3678, and who hears our own multicasts."""
import ctypes
import errno
import socket as S
import struct

from calls import title
from raw_packets import icmp, setting

libc = ctypes.CDLL(None, use_errno=True)
IX = S.if_nametoindex('tun0')
JOIN, BLOCK, UNBLOCK, LEAVE, JOIN_SOURCE, LEAVE_SOURCE, FILTER = range(42, 49)
OLD_FILTER = 41
GROUP = '232.1.1.1'
SOURCES = ['1.1.1.%d' % i for i in range(1, 13)]


def result(call, *arguments):
    try:
        return call(*arguments)
    except OSError as e:
        return errno.errorcode[e.errno]


def name(ip, family=2):
    return struct.pack('=HH', family, 0) + S.inet_aton(ip) + b'\0' * 120


def request(*ips, device=IX):
    return struct.pack('I4x', device) + b''.join(map(name, ips))


def wishes(mode, *sources, group=GROUP, device=IX, count=None, family=2):
    return request(group, device=device) + struct.pack('II', mode, len(sources) if count is None else count) + b''.join(name(x, family) for x in sources)


def set(option, value):
    return result(s.setsockopt, 0, option, value)


def show(count, size=None, **more):
    ask = wishes(1, count=count, **more)
    b, n = ctypes.create_string_buffer(ask, 4096), ctypes.c_int(144 + 128 * count if size is None else size)
    if libc.getsockopt(s.fileno(), 0, FILTER, b, ctypes.byref(n)):
        return errno.errorcode[ctypes.get_errno()]
    b = b.raw[:n.value]
    mode, known = struct.unpack_from('II', b, 136)
    return n.value, ('exclude', 'include')[mode], known, [S.inet_ntoa(b[i + 4:i + 8]) for i in range(144, len(b), 128)]


title('a filter for the whole group')
s = S.socket(S.AF_INET, S.SOCK_DGRAM)
print('no member', set(FILTER, wishes(1, *SOURCES[:1])), show(9))
print('join', set(JOIN, request(GROUP)), show(0), show(3), show(1, device=0), show(1, device=99))
for mode in 1, 0, 2:
    print('mode', mode, set(FILTER, wishes(mode, *SOURCES[:2])), show(0), show(1), show(2), show(3), show(1, 900), show(1, 143))
for n in 9, 10, 11, 12:
    print(n, 'sources', set(FILTER, wishes(1, *SOURCES[:n])))
print('more said than there', set(FILTER, wishes(1, SOURCES[0], count=2)))
print('fewer said than there', set(FILTER, wishes(1, *SOURCES[:2], count=1)), show(4))
print('short', set(FILTER, wishes(1)[:143]))
print('other family', set(FILTER, wishes(1, SOURCES[0], family=10)))
print('no group', set(FILTER, wishes(1, group='10.0.0.1')), show(1, group='10.0.0.1'))
print('no device', set(FILTER, wishes(1, device=99)))
print('nothing wanted', set(FILTER, wishes(1)), show(2), set(FILTER, wishes(0)), set(LEAVE, request(GROUP)))

title('one source after the other')
for words, first, then in ('blocked', JOIN, BLOCK), ('wanted', 0, JOIN_SOURCE):
    if first:
        set(first, request(GROUP))
    print(words, *(set(then, request(GROUP, x)) for x in SOURCES), show(12))
    print('again', set(then, request(GROUP, SOURCES[0])))
    setting('igmp_max_msf', 2)
    print('fewer allowed', set(then, request(GROUP, SOURCES[0])), set(FILTER, wishes(1, *SOURCES[:3])), set(FILTER, wishes(1, *SOURCES[:2])), show(3))
    setting('igmp_max_msf', 10)
    set(LEAVE, request(GROUP))

title('the group of all hosts')


def groups():
    lines = [x.split() for x in open('/proc/net/igmp')][1:]
    at = next(i for i, x in enumerate(lines) if x[1] == 'tun0')
    print(' ', lines[at][3], *(x[:2] for x in lines[at + 1:at + 1 + int(lines[at][3])]))


groups()
for option in JOIN, JOIN, LEAVE, LEAVE:
    print('join' if option == JOIN else 'leave', set(option, request('224.0.0.1')))
    groups()
raw = S.socket(S.AF_INET, S.SOCK_RAW, 1)
raw.settimeout(0.05)
for how in 'loop', 'no loop':
    raw.setsockopt(0, S.IP_MULTICAST_LOOP, how == 'loop')
    raw.setsockopt(0, S.IP_MULTICAST_IF, S.inet_aton('10.7.0.1'))
    for ignored in 1, 0:
        setting('icmp_echo_ignore_broadcasts', ignored)
        raw.sendto(icmp(8), ('224.0.0.1', 0))
        heard = []
        try:
            while True:
                heard.append(raw.recv(99)[20])
        except TimeoutError:
            print(how, 'ignored' if ignored else 'answered', heard)
