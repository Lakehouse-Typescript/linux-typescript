"""What of an address counts when a program sends its own frames."""
import ctypes
import os
import socket as S
import struct

libc = ctypes.CDLL(None, use_errno=True)


def said(n):
    return n if n >= 0 else os.strerror(ctypes.get_errno())


frame = bytes(12) + b'\x08\x00' + bytes(46)
for kind in (S.SOCK_RAW, S.SOCK_DGRAM):
    s = S.socket(S.AF_PACKET, kind)
    for family in (0, S.AF_INET, S.AF_PACKET, 99):
        address = struct.pack('=HHiHBB8s', family, S.htons(0x800), 1, 0, 0, 6, bytes(8))
        print(kind, family, *(said(libc.sendto(s.fileno(), frame, len(frame), 0, address, n)) for n in (0, 2, 12, 18, 19, 20)),
              'bind', said(libc.bind(s.fileno(), address, 20)))
