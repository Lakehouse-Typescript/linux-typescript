"""Building IPv4 packets byte by byte, and describing them."""
import socket as S
import struct
import time

from tun_network import checksum

UDP, ICMP, IGMP, OTHER = 17, 1, 2, 253
OURS, PEER = '10.7.0.1', '10.7.0.9'
MORE, DONT = 0x2000, 0x4000


def setting(name, v):
    with open('/proc/sys/net/ipv4/' + name, 'w') as f:
        f.write(str(v))


def ip(proto=UDP, body=b'', src=PEER, dst=OURS, ttl=64, tos=0, id=7, frag=0, options=b'', version=4, size=None, total=None, bad=False):
    options += b'\0' * (-len(options) % 4)
    size = 5 + len(options) // 4 if size is None else size
    h = struct.pack('!BBHHHBBH', version << 4 | size, tos, 20 + len(options) + len(body) if total is None else total, id, frag, ttl, proto, 0) + S.inet_aton(src) + S.inet_aton(dst) + options
    sum = checksum(h)
    if bad:
        sum = bytes([sum[0] ^ 1, sum[1]])
    return h[:10] + sum + h[12:] + body


def udp(data=b'data', port=4000, length=None, bad=False, none=False, src=PEER, dst=OURS):
    h = struct.pack('!HHHH', 5000, port, 8 + len(data) if length is None else length, 0)
    sum = checksum(S.inet_aton(src) + S.inet_aton(dst) + struct.pack('!HH', UDP, len(h) + len(data)) + h + data)
    if bad:
        sum = bytes([sum[0] ^ 1, sum[1]])
    return h[:6] + (b'\0\0' if none else sum) + data


def icmp(type, code=0, rest=b'\0\1\0\2abcd', bad=False):
    m = struct.pack('!BBH', type, code, 0) + rest
    sum = checksum(m)
    return m[:2] + (bytes([sum[0] ^ 1, sum[1]]) if bad else sum) + m[4:]


def timeless(b):
    """Clocks differ, so a time of about now becomes a word."""
    now = int(time.time() * 1000) % 86400000
    b = bytearray(b)
    for i in range(0, len(b) - 3, 4):
        if abs(int.from_bytes(b[i:i + 4], 'big') - now) < 10000:
            b[i:i + 4] = b'TIME'
    return bytes(b)


def describe(b):
    size = (b[0] & 15) * 4
    tos, total, id, frag, ttl, proto = struct.unpack_from('!xBHHHBB', b)
    words = ['%s to %s' % (S.inet_ntoa(b[12:16]), S.inet_ntoa(b[16:20])), 'ttl %d' % ttl, 'protocol %d' % proto, 'length %d' % total]
    if tos:
        words.append('tos %x' % tos)
    if frag:
        words.append('frag %x' % frag)
    if size > 20:
        words.append('options ' + timeless(b[20:size]).hex())
    body = b[size:]
    if proto == ICMP and not frag & 0x1fff:
        words.append('type %d code %d' % (body[0], body[1]))
        words.append(body[4:8].hex())
        if body[0] in (3, 5, 11, 12):
            words.append('about %d bytes' % (len(body) - 8))
        else:
            words.append(timeless(body[8:28]).hex())
    elif proto != UDP:
        words.append(body[:40].hex())
    if checksum(b[:size]) != b'\0\0' or (proto == ICMP and not frag and checksum(body) != b'\0\0'):
        words.append('BAD CHECKSUM')
    return ', '.join(words)
