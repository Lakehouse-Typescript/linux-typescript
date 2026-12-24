"""Builders for rtnetlink messages."""
import socket
import struct


def attribute(kind, data=b''):
    if isinstance(data, int):
        data = struct.pack('I', data)
    if isinstance(data, str):
        data = data.encode() + b'\0'
    return struct.pack('HH', 4 + len(data), kind) + data + b'\0' * (-len(data) % 4)


def ip(text):
    return socket.inet_aton(text)


def link(index=0, flags=0, change=0, family=0):
    return struct.pack('BxHiII', family, 0, index, flags, change)


def address(family=2, prefix=24, flags=0, scope=0, index=0):
    return struct.pack('4Bi', family, prefix, flags, scope, index)


def route(prefix=0, table=254, protocol=4, scope=0, kind=1, family=2, tos=0, source=0, flags=0):
    return struct.pack('8BI', family, prefix, source, tos, table, protocol, scope, kind, flags)


def neighbour(index, state, flags=0, family=2, kind=0):
    return struct.pack('BxxxiHBB', family, index, state, flags, kind)


def rule(action=1, table=0, prefix=0, source=0, family=2, flags=0):
    return struct.pack('8BI', family, prefix, source, 0, table, 0, 0, action, flags)


def kind(name, data=b''):
    return attribute(18, attribute(1, name.encode()) + (attribute(2, data) if data else b''))


def mac(n):
    return attribute(1, bytes([2, 0, 0, 0, 0, n]))
