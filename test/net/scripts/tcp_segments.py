"""TCP segment by segment. The script is the other end of each connection, and prints all that comes back."""
import os
import select
import socket as S
import struct
import time

from calls import Sock, inet, title
from tun_network import checksum, tun

FIN, SYN, RST, PSH, ACK, URG, ECE, CWR = 1, 2, 4, 8, 16, 32, 64, 128
MSS, WSCALE, SACK_OK, SACK, STAMP = 2, 3, 4, 5, 8
PEER = S.inet_aton('10.7.0.9')
OURS = S.inet_aton('10.7.0.1')


def setting(name, v):
    with open('/proc/sys/net/ipv4/' + name, 'w') as f:
        f.write(str(v))


# Otherwise answers to strange segments come only twice a second.
setting('tcp_invalid_ratelimit', 0)
setting('tcp_rmem', '4096 131072 6291456')
setting('tcp_wmem', '4096 16384 4194304')
# The script does not answer fast enough for tail loss probes.
setting('tcp_early_retrans', 0)


class Segment(bytes):
    tos = 0


def arrived(wait=0.0):
    """TCP packets that our side sent."""
    out = []
    until = time.monotonic() + wait
    while select.select([tun], [], [], max(0, until - time.monotonic()))[0]:
        b = os.read(tun, 70000)
        if b[0] == 0x45 and b[9] == 6:
            out.append(Segment(b[20:]))
            out[-1].tos = b[1]
    return out


def options(b):
    out = []
    at = 20
    while at < (b[12] >> 4) * 4:
        kind = b[at]
        if kind < 2:
            at += 1
            continue
        out.append((kind, b[at + 2:at + b[at + 1]]))
        at += b[at + 1]
    return out


def syn_options(mss=1460, sack=True, stamp=None, scale=None):
    o = b''
    if mss is not None:
        o += struct.pack('!BBH', MSS, 4, mss)
    if sack:
        o += bytes([1, 1, SACK_OK, 2])
    if stamp is not None:
        o += struct.pack('!BBBBII', 1, 1, STAMP, 10, stamp, 0)
    if scale is not None:
        o += bytes([1, WSCALE, 3, scale])
    return o


class Peer:
    """The far end of one connection. Numbers are counted from the SYN of each side."""

    def __init__(self, port, sport, seq=1000000, window=60000):
        self.port, self.sport = port, sport
        self.start = seq
        self.window = window
        self.theirs = None
        self.stamp = None
        self.echo = 0
        # Where PSH goes in a longer piece of data depends on the pace, and when to report the fourth hole as well.
        self.vague = False

    def put(self, flags, seq=0, ack=None, data=b'', o=b'', window=None, urgent=0, tos=0):
        """Send a segment. `ack` counts from their SYN."""
        if self.stamp is not None and not o:
            o = struct.pack('!BBBBII', 1, 1, STAMP, 10, self.stamp, self.echo)
        o += b'\0' * (-len(o) % 4)
        number = 0 if ack is None else (ack + (self.theirs or 0)) & 0xffffffff
        t = struct.pack('!HHIIBBHHH', self.sport, self.port, (self.start + seq) & 0xffffffff, number, 5 + len(o) // 4 << 4,
                        flags | (ACK if ack is not None else 0), self.window if window is None else window, 0, urgent) + o + data
        t = t[:16] + checksum(PEER + OURS + struct.pack('!HH', 6, len(t)) + t) + t[18:]
        h = struct.pack('!BBHHHBBH', 0x45, tos, 20 + len(t), 1, 0x4000, 64, 6, 0) + PEER + OURS
        os.write(tun, h[:10] + checksum(h) + h[12:] + t)

    def tell(self, b, window=False):
        sport, dport, seq, ack, _, flags, win, _, urgent = struct.unpack_from('!HHIIBBHHH', b)
        if self.theirs is None and flags & SYN:
            self.theirs = seq
        if self.vague:
            flags &= ~PSH
        words = [''.join(c for i, c in enumerate('FSRPAUEC') if flags & 1 << i)]
        words.append('seq %s' % ('zero' if seq == 0 else '?' if self.theirs is None else (seq - self.theirs) & 0xffffffff))
        if flags & ACK:
            words.append('ack %d' % ((ack - self.start) & 0xffffffff))
        size = len(b) - (b[12] >> 4) * 4
        if size:
            words.append('+%d' % size)
        if flags & SYN or window:
            words.append('win %d' % win)
        elif win == 0 and not flags & RST:
            words.append('closed')
        if flags & URG:
            words.append('urgent %d' % urgent)
        if b.tos:
            words.append('tos %d' % b.tos)
        for kind, v in options(b):
            if kind == MSS:
                words.append('mss %d' % struct.unpack('!H', v))
            elif kind == WSCALE:
                words.append('scale %d' % v[0])
            elif kind == SACK_OK:
                words.append('sack ok')
            elif kind == SACK:
                edges = struct.unpack('!%dI' % (len(v) // 4), v)
                words.append('sack ' + ' '.join('%d-%d' % ((x - self.start) & 0xffffffff, (y - self.start) & 0xffffffff) for x, y in zip(edges[::2], edges[1::2])))
            elif kind == STAMP:
                value, echo = struct.unpack('!II', v)
                self.echo = value
                words.append('echo %d' % echo)
        return ' '.join(words)

    def hear(self, window=False, all=False):
        """Print what comes back. If nothing comes at once, or if there may be more, wait a little."""
        if all:
            time.sleep(0.06)
        for words, wait in ('>', 0), ('> later', 0.06):
            mine = [b for b in arrived(wait) if struct.unpack_from('!HH', b) == (self.port, self.sport)]
            for b in mine:
                print('   ', '>' if self.vague else words, self.tell(b, window))
            if mine:
                return
        print('    > nothing')

    def say(self, words, flags, seq=0, ack=None, show=False, all=False, **more):
        print('   ', words)
        self.put(flags, seq, ack, **more)
        self.hear(show, all)


port = 3000
source = 5000


def listener(**more):
    global port
    port += 1
    l = Sock('l')
    for level, name, v in more.get('options', ()):
        l.option(level, name, v)
    l.s.bind(('10.7.0.1', port))
    l.s.listen()
    return l


def accepted(l, o=None, window=60000, stamp=None):
    """A connection from the script to a listener."""
    global source
    source += 1
    p = Peer(l.port(), source, window=window)
    p.put(SYN, o=syn_options(stamp=stamp) if o is None else o)
    p.tell([b for b in arrived() if struct.unpack_from('!HH', b) == (p.port, p.sport)][-1])
    p.stamp = stamp
    p.put(0, 1, 1)
    c = Sock('c', real=l.s.accept()[0])
    c.option(S.IPPROTO_TCP, S.TCP_NODELAY, 1)
    # Acknowledge at once, as long as nothing else is asked for.
    c.option(S.IPPROTO_TCP, S.TCP_QUICKACK, 1)
    return p, c


l = listener()
title('SYNs and what they are answered with')
SYNS = {
    'nothing': b'', 'usual': syn_options(1460, True, 77, 7), 'without SACK': syn_options(1460, False, 77, 7), 'without stamps': syn_options(1460, True, None, 7),
    'only stamps': syn_options(None, False, 5), 'only scale': syn_options(None, False, None, 3), 'mss 0': syn_options(0), 'mss 1': syn_options(1), 'mss 100': syn_options(100),
    'mss 9000': syn_options(9000), 'mss 65535': syn_options(65535), 'scale 14': syn_options(scale=14), 'scale 15': syn_options(scale=15), 'scale 255': syn_options(scale=255),
    'stamp 0': syn_options(stamp=0), 'unknown': b'\xfd\x04ab', 'length 0': b'\xfd\x00ab\x02\x04\x05\xb4', 'length 1': b'\xfd\x01ab\x02\x04\x05\xb4', 'too long': b'\x02\x04\x05\xb4\xfd\x30ab',
    'short mss': b'\x02\x03\x05\x01', 'long mss': b'\x02\x06\x05\xb4\x00\x00', 'end first': b'\0\0\0\0\x02\x04\x05\xb4', 'mss twice': b'\x02\x04\x01\x00\x02\x04\x02\x00',
}
for name, o in SYNS.items():
    source += 1
    p = Peer(l.port(), source)
    p.say(name, SYN, o=o)
    p.put(RST, 1)
for name, flags in ('SYN FIN', SYN | FIN), ('SYN RST', SYN | RST), ('SYN PSH URG', SYN | PSH | URG), ('SYN ECE CWR', SYN | 64 | 128), ('SYN ACK', SYN | ACK), ('FIN', FIN), ('ACK', ACK), ('nothing', 0), ('RST', RST), ('FIN ACK', FIN | ACK), ('all', 63):
    source += 1
    p = Peer(l.port(), source)
    p.say(name, flags, ack=5 if flags & ACK else None)
    p.put(RST, 1)
source += 1
p = Peer(l.port(), source)
p.say('SYN with data', SYN, data=b'hello')
p.say('all data', 0, 1, 1, data=b'hello')

title('a port where nobody listens')
for name, flags, data in ('SYN', SYN, b''), ('SYN data', SYN, b'abc'), ('SYN FIN', SYN | FIN, b''), ('ACK', ACK, b''), ('ACK data', ACK, b'abc'), ('FIN', FIN, b''), ('FIN ACK', FIN | ACK, b''), ('nothing', 0, b''), ('RST', RST, b''), ('RST ACK', RST | ACK, b''):
    source += 1
    p = Peer(9, source)
    p.say(name, flags, ack=5 if flags & ACK else None, data=data)

title('while we wait for the third segment')
for name, moves in {
    'SYN again': [(SYN, 0, None, b'')],
    'another SYN': [(SYN, 50, None, b''), (SYN, 0, None, b''), (0, 1, 1, b'')],
    'wrong ACK': [(0, 1, 2, b'')],
    'ACK of nothing': [(0, 1, 0, b'')],
    'RST': [(RST, 1, None, b''), (0, 1, 1, b'')],
    'RST elsewhere': [(RST, 9, None, b''), (0, 1, 1, b'')],
    'RST outside': [(RST, 0, None, b''), (RST, 100000, None, b''), (0, 1, 1, b'')],
    'data': [(0, 1, 1, b'hello')],
    'data and FIN': [(FIN, 1, 1, b'hello')],
    'data ahead': [(0, 6, 1, b'world'), (0, 1, 1, b'hello')],
    'FIN': [(FIN, 1, 1, b'')],
    'no ACK': [(0, 1, None, b'')],
    'outside': [(0, 100000, 1, b'')],
}.items():
    print(' ', name)
    source += 1
    p = Peer(l.port(), source)
    p.put(SYN, o=syn_options())
    p.hear()
    for flags, seq, ack, data in moves:
        if name == 'another SYN':
            # Our side forgets the first one, and takes a new number.
            p.theirs = p.theirs if ack else None
        p.say('%s seq %d ack %s +%d' % (''.join(c for i, c in enumerate('FSRPAU') if flags & 1 << i), seq, ack, len(data)), flags, seq, ack, data=data)
    p.put(RST, 1)
l.close()

title('while we connect')
for name, moves in {
    'usual': [(SYN, 0, 1, b'')],
    'wrong ACK': [(SYN, 0, 5, b''), (SYN, 0, 0, b''), (SYN, 0, 1, b'')],
    'refused': [(RST, 0, 1, b'')],
    'refused wrongly': [(RST, 0, 5, b''), (RST, 0, None, b''), (SYN, 0, 1, b'')],
    'only ACK': [(0, 0, 1, b''), (0, 0, 7, b''), (SYN, 0, 1, b'')],
    'both': [(SYN, 0, None, b''), (0, 1, 1, b'')],
    'both, then SYN ACK': [(SYN, 0, None, b''), (SYN, 0, 1, b'')],
    'both, then RST': [(SYN, 0, None, b''), (RST, 1, None, b'')],
    'with data': [(SYN, 0, 1, b'hello')],
    'with FIN': [(SYN | FIN, 0, 1, b'')],
    'FIN': [(FIN, 0, None, b''), (FIN, 0, 1, b'')],
}.items():
    print(' ', name)
    c = Sock('c')
    c.connect(inet(80, '10.7.0.9'))
    b = arrived()[-1]
    p = Peer(c.port(), 80)
    print('    >', p.tell(b))
    for flags, seq, ack, data in moves:
        if 'both' in name:
            p.stamp = 77
        print('    %s seq %d ack %s +%d' % (''.join(x for i, x in enumerate('FSRPAU') if flags & 1 << i), seq, ack, len(data)))
        p.put(flags, seq, ack, data=data, o=syn_options(1000, stamp=p.stamp, scale=0 if p.stamp else None) if flags & SYN else b'')
        # After a wrong answer the next SYN comes soon.
        p.hear(all=True)
        c.look()
    c.error()
    c.recv()
    c.close()
    p.hear()
    p.put(RST, 1, 1)
    p.put(RST, 6, 1)

l = listener()
title('strange segments on a connection')
for name, flags, seq, ack, data in (
        ('before the window', 0, -5, 1, b'abc'), ('part of it before', 0, -2, 1, b'abcdef'), ('old and empty', 0, 0, 1, b''), ('behind the window', 0, 100000, 1, b'abc'), ('empty, behind the window', 0, 100000, 1, b''),
        ('ACK of the future', 0, 1, 99, b''), ('data with an ACK of the future', 0, 1, 99, b'abc'), ('old ACK', 0, 1, 0, b'abc'), ('very old ACK', 0, 1, -100000, b'abc'), ('no ACK', 0, 1, None, b'abc'),
        ('SYN', SYN, 1, None, b''), ('SYN before', SYN, 0, None, b''), ('SYN ACK', SYN, 0, 1, b''), ('SYN outside', SYN, 100000, None, b''),
        ('RST', RST, 1, None, b''), ('RST inside', RST, 2, None, b''), ('RST before', RST, 0, None, b''), ('RST outside', RST, 100000, None, b''), ('RST with ACK of the future', RST, 1, 99, b''),
        ('FIN', FIN, 1, 1, b''), ('FIN inside', FIN, 3, 1, b''), ('FIN with data', FIN, 1, 1, b'abc'), ('FIN without ACK', FIN, 1, None, b''), ('nothing set', 0, 1, None, b'')):
    p, c = accepted(l)
    p.say(name, flags, seq, ack, data=data)
    c.recv()
    c.look()
    c.reset()
    p.hear()

title('out of order')
p, c = accepted(l)
p.vague = True
p.say('second', 0, 6, 1, data=b'world')
p.say('fourth', 0, 16, 1, data=b'!!!!!')
p.say('sixth', 0, 26, 1, data=b'?????')
p.say('third', 0, 11, 1, data=b'-----')
p.say('second again', 0, 6, 1, data=b'world')
p.say('eighth', 0, 36, 1, data=b'.....')
p.say('tenth', 0, 46, 1, data=b',,,,,')
c.recv()
p.say('first', 0, 1, 1, data=b'hello')
c.recv(99)
p.say('first again', 0, 1, 1, data=b'hello')
p.say('from first to fifth', 0, 1, 1, data=b'helloworld-----!!!!!12345')
c.recv(99)
p.say('FIN behind a hole', FIN, 51, 1)
c.look()
p.say('last hole', 0, 31, 1, data=b'0123456789')
c.recv(99)
p.say('last hole but one', 0, 41, 1, data=b'abcde')
c.recv(99), c.recv(99)
c.close()
p.hear()
p.say('ACK of the FIN', 0, 52, 2)
p.say('too late', 0, 52, 2, data=b'x')

title('without SACK')
p, c = accepted(l, syn_options(sack=False))
p.say('second', 0, 6, 1, data=b'world')
p.say('first', 0, 1, 1, data=b'hello')
p.say('first again', 0, 1, 1, data=b'hello')
c.recv()
c.reset()
p.hear()

title('time stamps')
p, c = accepted(l, stamp=1000)
p.stamp = 1010
p.say('newer', 0, 1, 1, data=b'a')
p.stamp = 1005
p.say('older', 0, 2, 1, data=b'b')
p.stamp = 1010
p.say('same', 0, 2, 1, data=b'b')
p.stamp = 1020
p.say('ahead', 0, 4, 1, data=b'd')
p.stamp = 1015
p.say('fills the hole', 0, 3, 1, data=b'c')
p.say('without stamp', 0, 5, 1, data=b'e', o=b'\1\1\1\1')
p.stamp = 900
p.say('old RST', RST, 6)
p.say('old FIN', FIN, 6, 1)
c.recv()
c.reset()
p.hear()
p, c = accepted(l, stamp=0xfffffff0)
p.stamp = 5
p.say('around zero', 0, 1, 1, data=b'a')
c.reset()
p.hear()

title('urgent data')
p, c = accepted(l)
p.say('in the middle', URG, 1, 1, data=b'abcde', urgent=3)
c.look()
c.recv(), c.recv(9, S.MSG_OOB), c.recv(), c.recv()
p.say('announced', URG, 6, 1, urgent=2)
c.look()
c.recv(9, S.MSG_OOB)
p.say('arrives', 0, 6, 1, data=b'xy')
c.recv(9, S.MSG_OOB), c.recv(), c.recv()
p.say('pointer 0', URG, 8, 1, data=b'z', urgent=0)
c.recv(9, S.MSG_OOB), c.recv()
c.send(b'123', S.MSG_OOB)
p.hear()
c.send(b'45')
p.hear()
c.reset()
p.hear()

title('what we send')
p, c = accepted(l, syn_options(1000))
c.send(b'x' * 500)
p.hear()
p.put(0, 1, 501)
c.send(b'x' * 3500)
p.hear()
p.put(0, 1, 4001)
c.send(b'x' * 4500)
p.hear()
p.say('ACK of all but the half', 0, 1, 8001)
p.put(0, 1, 8501)
c.option(S.IPPROTO_TCP, S.TCP_NODELAY, 0)
c.send(b'a'), p.hear()
c.send(b'b'), p.hear()
c.send(b'c' * 1500), p.hear()
p.say('ACK of the first', 0, 1, 8502)
p.say('ACK of all', 0, 1, 10003)
c.option(S.IPPROTO_TCP, S.TCP_CORK, 1)
c.send(b'd' * 1200), p.hear()
c.option(S.IPPROTO_TCP, S.TCP_CORK, 0), p.hear()
p.put(0, 1, 11203)
c.send(b'e' * 100, S.MSG_MORE), p.hear()
c.send(b'f' * 100), p.hear()
p.put(0, 1, 11403)
c.shutdown(1), p.hear()
p.say('ACK of the FIN', 0, 1, 11404)
p.say('their FIN', FIN, 1, 11404)
c.recv()
c.close()
p.hear()
p.say('their FIN again', FIN, 1, 11404)
p.say('SYN in TIME-WAIT', SYN, 1)
p.say('RST in TIME-WAIT', RST, 2)
p.say('gone', 0, 2, 11404)

title('their window')
p, c = accepted(l, syn_options(1000), window=1500)
c.send(b'x' * 5000)
p.hear()
p.say('ACK, less left', 0, 1, 1001, window=500)
p.say('ACK, closed', 0, 1, 1501, window=0)
p.say('open by a little', 0, 1, 1501, window=10)
p.say('open by half a segment', 0, 1, 1501, window=600)
p.say('open by two', 0, 1, 1501, window=2000)
p.say('shrunk', 0, 1, 1501, window=100)
p.say('ACK of all sent', 0, 1, 3501, window=9000)
p.put(0, 1, 5001)
c.reset()
p.hear()

title('three duplicates')
p, c = accepted(l, syn_options(1000, sack=False))
p.vague = True
c.send(b'x' * 6000)
p.hear()
for n in 1, 2, 3, 4, 5:
    p.say('duplicate %d' % n, 0, 1, 1)
p.say('partial', 0, 1, 2001)
p.say('all', 0, 1, 6001)
c.reset()
p.hear()
p, c = accepted(l, syn_options(1000))
p.vague = True
c.send(b'x' * 8000)
p.hear()
sack = lambda *r: bytes([1, 1, SACK, 2 + 8 * len(r)]) + b''.join(struct.pack('!II', p.theirs + a, p.theirs + b) for a, b in r)
# What comes after this depends on how long the copy has been under way.
p.say('all but the first and fifth arrived', 0, 1, 1, o=sack((5001, 8001), (1001, 4001)), all=True)
p.say('all', 0, 1, 8001)
c.reset()
p.hear()

title('congestion marks')
source += 1
p = Peer(l.port(), source)
p.say('SYN', SYN | ECE | CWR, o=syn_options(1000))
p.put(0, 1, 1)
c = Sock('c', real=l.s.accept()[0])
c.option(S.IPPROTO_TCP, S.TCP_NODELAY, 1)
p.say('data', 0, 1, 1, data=b'data', tos=2)
p.say('marked data', 0, 5, 1, data=b'data', tos=3)
p.say('more', 0, 9, 1, data=b'data', tos=2)
c.send(b'x' * 100), p.hear()
p.say('they slowed down', CWR, 13, 101, data=b'data', tos=2)
c.send(b'x' * 100), p.hear()
p.say('ours was marked', ECE, 17, 201)
c.send(b'x' * 100), p.hear()
c.send(b'x' * 100), p.hear()
p.say('ours was marked again', ECE, 17, 401)
c.send(b'x' * 100), p.hear()
p.say('ours was marked long ago', ECE, 17, 401)
c.send(b'x' * 100), p.hear()
c.reset(), p.hear()
for first, answer in (0, 0), (1, 0), (1, ECE):
    setting('tcp_ecn', first or 2)
    c = Sock('c')
    c.connect(inet(80, '10.7.0.9'))
    b = arrived()[-1]
    p = Peer(c.port(), 80)
    print('    >', p.tell(b))
    p.say('answer %d' % answer, SYN | answer, 0, 1, o=syn_options())
    c.send(b'x' * 100), p.hear()
    c.reset(), p.hear()
setting('tcp_ecn', 2)

title('how it ends')
p, c = accepted(l)
p.put(0, 1, 1, data=b'unread')
c.look()
c.close()
p.hear()
p, c = accepted(l)
c.close()
p.hear()
p.say('data after close', 0, 1, 2, data=b'late')
p.say('more', 0, 5, 2)
p, c = accepted(l)
c.shutdown(1)
p.hear()
p.say('both at once', FIN, 1, 1)
p.say('ACK', 0, 2, 2)
c.recv()
c.close()
p.say('again', 0, 2, 2)
p, c = accepted(l)
p.say('FIN', FIN, 1, 1)
c.recv()
p.say('data after FIN', 0, 2, 1, data=b'more')
c.look()
c.close()
p.hear()
p.say('RST in LAST-ACK', RST, 2)
p.say('gone', 0, 2, 2)
p, c = accepted(l)
c.reset()
p.hear()
p, c = accepted(l)
c.shutdown(2)
p.hear()
p.say('data after shutdown', 0, 1, 2, data=b'x')
c.look()
c.close()
p.hear()
