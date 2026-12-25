"""How often a neighbour that does not answer is asked, directly and through a broadcast, and whom the settings belong to."""
import errno
import os
import select
import socket as S
import struct
import time

from netlink_messages import address, attribute, ip, kind, link, neighbour

STATES = {1: 'INCOMPLETE', 2: 'REACHABLE', 4: 'STALE', 8: 'DELAY', 16: 'PROBE', 32: 'FAILED'}
SILENT = '10.1.0.9'
requests = S.socket(S.AF_NETLINK, S.SOCK_RAW, 0)


def ask(what, body, flags=0x600):
    requests.send(struct.pack('IHHII', 16 + len(body), what, flags | 5, 1, 0) + body)
    e, = struct.unpack_from('i', requests.recv(9999), 16)
    return errno.errorcode.get(-e, 0)


ask(16, link() + attribute(3, 'va') + kind('veth', attribute(1, link() + attribute(3, 'vb'))))
VA, VB = S.if_nametoindex('va'), S.if_nametoindex('vb')
# Errors come back through the loopback device.
for i in S.if_nametoindex('lo'), VA, VB:
    ask(16, link(i, 1, 1), 0)
ask(20, address(index=VA) + attribute(2, ip('10.1.0.1')))


def setting(name, v=None, device='va'):
    # These files belong to a device, and the device to this network namespace.
    with open('/proc/sys/net/ipv4/neigh/%s/%s' % (device, name), 'r' if v is None else 'w') as f:
        return f.read().strip() if v is None else f.write(str(v))


setting('retrans_time_ms', 100)
setting('delay_first_probe_time', 1)
news = S.socket(S.AF_NETLINK, S.SOCK_RAW, 0)
news.bind((0, 4))
wire = S.socket(S.AF_PACKET, S.SOCK_RAW)
wire.bind(('vb', 0x806))
sender = S.socket(S.AF_INET, S.SOCK_DGRAM)
sender.setsockopt(S.SOL_IP, 11, 1)  # IP_RECVERR


def watch(enough):
    """What happens until the state `enough`, or for some time when there is none."""
    out = []
    end = time.monotonic() + (0.35 if enough is None else 3)
    while time.monotonic() < end and (enough is None or 'becomes ' + enough not in out):
        for s in select.select([news, wire], [], [], 0.02)[0]:
            b = s.recv(9999)
            if s is news:
                out.append('becomes ' + STATES[struct.unpack_from('H', b, 24)[0]])
            elif S.inet_ntoa(b[38:42]) == SILENT:
                out.append('is asked' if b[0] == 2 else 'all are asked')
    # Announcements and requests come through two sockets, so their order is not certain.
    return sorted(out, key=lambda x: x.startswith('becomes ') and not x.endswith('PROBE') and not x.endswith('STALE') and not x.endswith('DELAY'))


def send():
    try:
        sender.sendto(b'x', (SILENT, 9))
    except OSError as e:
        return errno.errorcode[e.errno]


for unicast, multicast, again in (3, 3, 0), (1, 2, 0), (0, 3, 0), (3, 1, 2), (2, 0, 0), (0, 0, 2):
    setting('ucast_solicit', unicast)
    setting('mcast_solicit', multicast)
    setting('mcast_resolicit', again)
    for state in 4, 16, 0:
        if state == 16 and unicast + again == 0:
            continue  # Over before anything can be sent.
        ask(29, neighbour(VA, 0) + attribute(1, ip(SILENT)), 0)
        while select.select([news], [], [], 0.02)[0]:
            news.recv(9999)
        if state:
            ask(28, neighbour(VA, state) + attribute(1, ip(SILENT)) + attribute(2, b'\2\0\0\0\0\t'), 0x500)
        print(unicast, multicast, again, STATES.get(state, 'unknown'))
        for i in 0, 1:
            sent = send()
            seen = watch('FAILED' if state and i == 0 or multicast else None)
            time.sleep(0.02)
            print('  ', sent, *seen, errno.errorcode.get(sender.getsockopt(S.SOL_SOCKET, S.SO_ERROR), 'no error'))

print('# settings of one device')
NAMES = ['ucast_solicit', 'unres_qlen', 'unres_qlen_bytes', 'locktime', 'proxy_qlen', 'app_solicit', 'gc_stale_time']


def owners():
    """Which devices have settings here."""
    out = []
    for device in 'default', 'lo', 'va', 'vb':
        try:
            setting('locktime', device=device)
            out.append(device)
        except FileNotFoundError:
            pass
    return out


print(*owners())
for i, name in enumerate(NAMES):
    setting(name, 5 + i)
for device in 'va', 'vb', 'lo':
    print(device, *['%s %s' % (name, setting(name, device=device)) for name in NAMES])
with open('/proc/sys/net/ipv4/conf/va/arp_filter', 'w') as f:
    f.write('1')
me = os.open('/proc/self/ns/net', os.O_RDONLY)
os.unshare(os.CLONE_NEWNET)
print('elsewhere', *owners())
other = os.open('/proc/self/ns/net', os.O_RDONLY)
os.setns(me)
print('moved', ask(16, link(VA) + attribute(28, struct.pack('i', other)), 0))
os.setns(other)
print(*['%s %s' % (name, setting(name)) for name in NAMES], open('/proc/sys/net/ipv4/conf/va/arp_filter').read().strip())
