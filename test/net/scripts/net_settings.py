"""What files in /proc/sys/net make of a text that is written to them."""
import errno
import os


def write(path, text):
    try:
        f = os.open(path, os.O_WRONLY)
    except OSError as e:
        return 'open ' + errno.errorcode[e.errno]
    try:
        n = os.write(f, text)
        return 'all' if n == len(text) else n
    except OSError as e:
        return errno.errorcode[e.errno]
    finally:
        os.close(f)


def read(path):
    with open(path) as f:
        return f.read().rstrip('\n').replace('\t', ' ')


def settle(name, initial, texts):
    path = '/proc/sys/net/ipv4/' + name
    before = read(path)
    print(name)
    for text in texts:
        write(path, initial.encode())
        print('   ', ascii(text), '->', write(path, text.encode()), '->', read(path))
    write(path, before.encode())


SHAPES = ['5', '5\n', ' 5', '5 7', '5 7\n', '5\n\0', '5 \0 7', '5\0', '5x', '5,', '\n', ' ', '\0', 'x', '040', '0x20', '08', '+33', '-', '']
BIG = [str(n) for n in (-2147483649, -2147483648, -8589935, -8589934, -1, 0, 1, 2, 3, 255, 256, 65535, 65536, 8589934, 8589935, 2147483647, 2147483648, 4294967295, 4294967296)]
for name, initial in (
    ('conf/lo/forwarding', '0'), ('ip_forward', '0'), ('ip_default_ttl', '64'), ('tcp_sack', '1'), ('icmp_echo_ignore_all', '0'), ('tcp_tw_reuse', '2'),
    ('tcp_keepalive_time', '7200'), ('tcp_keepalive_probes', '9'), ('tcp_syn_retries', '6'), ('tcp_reordering', '3'), ('tcp_min_snd_mss', '48'),
    ('tcp_rto_max_ms', '120000'), ('tcp_notsent_lowat', '100'), ('tcp_tw_reuse_delay', '1000'), ('fib_multipath_hash_fields', '7'), ('udp_rmem_min', '4096'),
    ('route/min_pmtu', '552'), ('route/mtu_expires', '600'), ('tcp_adv_win_scale', '1'), ('neigh/lo/ucast_solicit', '3'), ('neigh/lo/base_reachable_time', '30'),
):
    settle(name, initial, SHAPES + BIG)
settle('ip_local_port_range', '32768 60999', [
    '1000 5000', '1023 5000', '1024 5000', '5000 4000', '5000 5000', '5000 5001', '5000 65535', '5000 65536', '5000', '5000 \n', '-1 5000', '0x2000 0x3000',
    '5000\t6000\n', '\n5000 6000', '5000 6000x', '5000 6000 x', '5000 6000\0', '5000 x',
])
settle('ip_unprivileged_port_start', '1024', ['0', '80', '32767', '32768', '32769', '65536'])
settle('ping_group_range', '1 0', ['0 5', '5 0', '5', '0', '0 2147483647', '0 4294967294', '-1 5', '0 5 7', '0 x', '7 7'])
settle('ping_group_range', '0 100', ['5', '200', '-1', '101'])
for name, initial in ('tcp_rmem', '4096 131072 33554432'), ('tcp_wmem', '4096 16384 4194304'):
    settle(name, initial, [
        '0', '1', '4095', '4096', '5000 6000', '5000 4000 3000', '5000 6000 7000 8000', '5000 -1', '5000 0', '5000 1 2', '5000 x', '5000 6000x', '5000 2147483648',
    ])
settle('ip_local_reserved_ports', '9', [
    '1,2,3', '3,1', '1-5,3-9', '1 - 5', '1, 2', '1 ,2', '1\n2', '5-1', ',1', '1,,2', '1-', '-5', '1,', '1,\n', '1\0,2', '1,2\0', '70000', '\n', ' ', '\0',
    '010-0x10', '1-1', '1,3-4,6,65535', '1-2-3', '0', '+1', '1x', ' 1', '1\t', '1\n', '1\n\n', '1,70000', '0-65535',
])
settle('tcp_congestion_control', 'reno', ['reno\0x', 'reno\nx', ' reno', 'reno ', 'RENO', 'ren', 'renox', '\n', '\0', 'nope'])
settle('tcp_fastopen_key', '1-2-3-4', ['5-6-7-8', '5-6-7', '5-6-7-8,1-2-3-4', '5-6-7-8, 1-2-3-4', '5-6-7-8,', 'aabbccdd-0-0-1\n', 'aabbccddee-0-0-1', ' 5-6-7-8 ', '5-6-7-8-9'])
