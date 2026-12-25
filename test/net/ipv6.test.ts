/** How IPv6 packets with unusual headers are treated, RFC 8200, RFC 4443 and RFC 8201. */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { formatIp, ipBytes, parseIp, readIp6, writeIp } from '../../src/net/addr.ts';
import { checksum, get16, get32, put16, put32 } from '../../src/net/checksum.ts';
import { Ethernet } from '../../src/net/device.ts';
import { NetNamespace } from '../../src/net/namespace.ts';
import { PacketFilter } from '../../src/net/nf/filter.ts';
import { Packet } from '../../src/net/packet.ts';
import { inet, nameOf, World } from './support/program.ts';
import type { Program } from './support/program.ts';
import { plug, wire } from './support/topology.ts';

const [HOP, FRAGMENT, UDP, ICMP, OPTIONS] = [0, 44, 17, 58, 60];
const [OURS, PEER] = ['fd00::1', 'fd00::9'];
const SO_ERROR = 4;
const PERMANENT = 0x80;

function sum(b: Uint8Array, from: number, protocol: number): number {
  const size = b.length - from;
  return checksum(new Uint8Array([...b.subarray(22, 54), 0, 0, size >> 8, size & 255, 0, 0, 0, protocol, ...b.subarray(from)]), 0, 40 + size);
}

class Host {
  readonly world = new World();
  readonly program = this.world.program();
  readonly dev = new Ethernet(this.world.ns, 'eth0', new Uint8Array([2, 0, 0, 0, 0, 1]));
  private heard: string[] = [];

  constructor() {
    this.dev.onFrame = (b) => this.hear(b);
    plug(this.dev, `${OURS}/64`);
    this.world.ns.ip6.neighbours.get(this.dev, parseIp(PEER)!).learn(new Uint8Array([2, 0, 0, 0, 0, 9]), PERMANENT);
    this.world.pass(3);
    this.heard = [];
  }
  private hear(b: Uint8Array): void {
    const protocol = b[20]!;
    if (get16(b, 12) !== 0x86dd || protocol !== ICMP || b[54]! >= 130) return;
    assert.equal(sum(b, 54, ICMP), 0);
    this.heard.push(`${formatIp(readIp6(b, 38))} type ${b[54]} code ${b[55]} info ${get32(b, 58)}`);
  }
  /** Bring in a packet and return the ICMPv6 messages that it causes. */
  give(next: number, body: Uint8Array | number[], to = OURS): string[] {
    const b = new Uint8Array(54 + body.length);
    b.set([2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 9, 0x86, 0xdd, 0x60]);
    if (to.startsWith('ff')) b.set([0x33, 0x33, 0, 0, 0, 1]);
    put16(b, 18, body.length);
    b.set([next, 64], 20);
    writeIp(b, 22, parseIp(PEER)!);
    writeIp(b, 38, parseIp(to)!);
    b.set(body, 54);
    if (next === ICMP) put16(b, 56, sum(b, 54, ICMP));
    this.dev.deliver(new Packet(b));
    this.world.settle();
    return this.heard.splice(0);
  }
}
/** A header with one option, or with padding alone. */
const options = (next: number, type = 1): number[] => [next, 0, type, 4, 0, 0, 0, 0];
const fragment = (next: number, offset: number, more: boolean, data: Uint8Array): Uint8Array => {
  const b = new Uint8Array(8 + data.length);
  b[0] = next;
  put16(b, 2, offset + (more ? 1 : 0));
  put32(b, 4, 77);
  b.set(data, 8);
  return b;
};
const datagram = (text: string, port = 7): number[] => {
  const b = new Uint8Array(54 + 8 + text.length);
  writeIp(b, 22, parseIp(PEER)!);
  writeIp(b, 38, parseIp(OURS)!);
  put16(b, 54, 5000);
  put16(b, 56, port);
  put16(b, 58, 8 + text.length);
  for (let i = 0; i < text.length; i++) b[62 + i] = text.charCodeAt(i);
  put16(b, 60, sum(b, 54, UDP));
  return [...b.subarray(54)];
};

test('extension headers in front of a datagram', () => {
  const h = new Host();
  const s = h.program.socket(10, 2);
  h.program.bind(s, inet('::', 7));
  const got = (): string => h.program.recv(s, 100, 0x40);
  assert.deepEqual(h.give(UDP, datagram('plain')), []);
  assert.equal(got(), 'plain');
  assert.deepEqual(h.give(HOP, [...options(OPTIONS), ...options(UDP), ...datagram('padded')]), []);
  assert.equal(got(), 'padded');
  assert.deepEqual(h.give(OPTIONS, [...options(UDP, 0x1e), ...datagram('may be skipped')]), []);
  assert.equal(got(), 'may be skipped');
  assert.deepEqual(h.give(OPTIONS, [...options(UDP, 0x5e), ...datagram('dropped')]), []);
  assert.deepEqual(h.give(OPTIONS, [...options(UDP, 0x9e), ...datagram('refused')]), ['fd00::9 type 4 code 2 info 42']);
  h.world.pass(2);
  assert.deepEqual(h.give(HOP, [...options(OPTIONS), ...options(UDP, 0xde), ...datagram('refused')]), ['fd00::9 type 4 code 2 info 50']);
  h.world.pass(2);
  // An unknown protocol is reported with the place where it is named.
  assert.deepEqual(h.give(OPTIONS, [...options(200), 1, 2, 3, 4]), ['fd00::9 type 4 code 1 info 40']);
  h.world.pass(2);
  assert.equal(got(), 'EAGAIN');
});

test('fragments', () => {
  const h = new Host();
  const s = h.program.socket(10, 2);
  h.program.bind(s, inet('::', 7));
  const got = (): string => h.program.recv(s, 100, 0x40);
  const whole = new Uint8Array(datagram('0123456789abcdefghijklmn'));
  assert.deepEqual(h.give(FRAGMENT, fragment(UDP, 0, false, whole)), []);
  assert.equal(got(), '0123456789abcdefghijklmn');
  h.give(FRAGMENT, fragment(UDP, 16, false, whole.subarray(16)));
  h.give(FRAGMENT, fragment(UDP, 0, true, whole.subarray(0, 16)));
  assert.equal(got(), '0123456789abcdefghijklmn');
  // Overlaps are never honest, RFC 5722.
  h.give(FRAGMENT, fragment(UDP, 0, true, whole.subarray(0, 16)));
  h.give(FRAGMENT, fragment(UDP, 8, false, whole.subarray(8)));
  assert.equal(got(), 'EAGAIN');
  assert.deepEqual(h.give(FRAGMENT, fragment(UDP, 0, true, whole.subarray(0, 15))), ['fd00::9 type 4 code 0 info 4']);
  h.world.pass(2);
  assert.deepEqual(h.give(FRAGMENT, fragment(UDP, 65528, false, whole)), ['fd00::9 type 4 code 0 info 42']);
});

test('only who sent something believes a "packet too big"', () => {
  const h = new Host();
  const quoted = new Uint8Array(48);
  quoted.set([0x60, 0, 0, 0, 0, 8, UDP, 64]);
  writeIp(quoted, 8, parseIp(OURS)!);
  writeIp(quoted, 24, parseIp(PEER)!);
  put16(quoted, 40, 5000);
  put16(quoted, 42, 7);
  const news = (mtu: number): void => {
    h.give(ICMP, [2, 0, 0, 0, 0, 0, mtu >> 8, mtu & 255, ...quoted]);
  };
  const s = h.program.socket(10, 2);
  h.program.connect(s, inet(PEER, 7));
  const mtu = (): number | string => h.program.optionInt(s, 41, 24);
  news(1300);
  assert.equal(mtu(), 1500);
  const t = h.program.socket(10, 2);
  h.program.bind(t, inet(OURS, 5000));
  h.program.connect(t, inet(PEER, 7));
  assert.equal(mtu(), 1500);
  news(1300);
  assert.equal(mtu(), 1300);
  assert.equal(h.program.optionInt(t, 1, SO_ERROR), 90);
  news(600);
  assert.equal(mtu(), 1280);
  h.world.pass(601);
  assert.equal(mtu(), 1500);
});

// ---- RFC 3542

const IPV6 = 41;
const [HOPOPTS, RTHDRDSTOPTS, RTHDR, DSTOPTS, PKTINFO] = [54, 55, 57, 59, 50];
const [RECVPKTINFO, RECVHOPLIMIT, RECVHOPOPTS, RECVRTHDR, RECVDSTOPTS, RECVTCLASS, RECVFRAGSIZE] = [49, 51, 53, 56, 58, 66, 77];
/** One option: padding, or something for experiments where more than seven bytes of padding would be suspicious. */
const padding = (size: number): Uint8Array => {
  const b = new Uint8Array(size);
  b.set([0, size / 8 - 1, size > 8 ? 0x1e : 1, size - 4]);
  return b;
};
const seen = (p: Program, fd: number): string => {
  const m = p.recvmsg(fd, 65536, 0x40);
  if (typeof m === 'string') return m;
  return [m.n, ...m.controls.map((c) => `${c.level === IPV6 ? '' : `${c.level}/`}${c.type}:${Buffer.from(c.data).toString('hex')}`)].join(' ');
};

test('extension headers of programs', () => {
  const w = new World();
  const far = new NetNamespace(9, w.kernel, w.ns.owner);
  const [a, b] = wire(w.ns, 'a', far, 'b');
  plug(a, 'fd00::1/64');
  plug(b, 'fd00::2/64');
  w.pass(3);
  const [p, q] = [w.program(), w.program({ netns: far })];
  const r = q.socket(10, 2);
  q.bind(r, inet('::', 7));
  for (const name of [RECVHOPOPTS, RECVDSTOPTS, RECVRTHDR, RECVHOPLIMIT]) {
    assert.equal(q.optionInt(r, IPV6, name), 0);
    assert.equal(q.setsockopt(r, IPV6, name, 1), 0);
    assert.equal(q.optionInt(r, IPV6, name), 1);
  }
  const s = p.socket(10, 2);
  const to = inet('fd00::2', 7);
  p.connect(s, to);
  p.send(s, 'plain');
  assert.equal(seen(q, r), '5 52:40000000');

  // For one message.
  const [hop, destination] = [{ level: IPV6, type: HOPOPTS, data: padding(8) }, { level: IPV6, type: DSTOPTS, data: padding(16) }];
  assert.equal(p.sendmsg(s, 'both', [destination, hop]), 4);
  // The next header is filled in on the way.
  assert.equal(seen(q, r), '4 52:40000000 54:3c00010400000000 59:11011e0c000000000000000000000000');
  p.send(s, 'plain');
  assert.equal(seen(q, r), '5 52:40000000');

  // For all of them.
  assert.equal(p.setsockopt(s, IPV6, DSTOPTS, padding(8)), 0);
  assert.equal(p.setsockopt(s, IPV6, RTHDRDSTOPTS, padding(8)), 0);
  assert.deepEqual(p.getsockopt(s, IPV6, DSTOPTS, 100), padding(8));
  p.send(s, 'one');
  assert.equal(seen(q, r), '3 52:40000000 59:1100010400000000');
  p.sendmsg(s, 'other', [destination]);
  assert.equal(seen(q, r), '5 52:40000000 59:11011e0c000000000000000000000000');
  p.sendmsg(s, 'none', [{ ...destination, data: new Uint8Array(0) }]);
  assert.equal(seen(q, r), '4 52:40000000');
  // They count for the size of packets, and only the first kind is in every fragment.
  p.setsockopt(s, IPV6, HOPOPTS, padding(8));
  assert.equal(q.setsockopt(r, IPV6, RECVFRAGSIZE, 1), 0);
  p.send(s, new Uint8Array(1500 - 48 - 16));
  assert.equal(seen(q, r), '1436 52:40000000 54:3c00010400000000 59:1100010400000000');
  p.send(s, new Uint8Array(1500 - 48 - 15));
  assert.equal(seen(q, r), '1437 52:40000000 54:3c00010400000000 59:1100010400000000 77:d8050000');

  // What cannot be sent.
  assert.equal(nameOf(p.setsockopt(s, IPV6, DSTOPTS, padding(8).subarray(0, 6))), 'EINVAL');
  assert.equal(nameOf(p.setsockopt(s, IPV6, DSTOPTS, padding(16).subarray(0, 8))), 'EINVAL');
  assert.equal(nameOf(p.setsockopt(s, IPV6, RTHDR, Uint8Array.of(0, 2, 0, 1, ...new Array<number>(20).fill(0)))), 'EINVAL');
  assert.equal(p.setsockopt(s, IPV6, RTHDR, new Uint8Array(0)), 0);
  assert.equal(nameOf(p.sendmsg(s, 'x', [{ level: IPV6, type: RTHDR, data: padding(8) }])), 'EINVAL');

  // Connections carry them too.
  const l = q.listen(inet('::', 80));
  const c = p.socket(10, 1);
  p.setsockopt(c, IPV6, DSTOPTS, padding(8));
  const job = p.start('connect', c, inet('fd00::2', 80), 28);
  w.settle();
  assert.equal(job.value, 0);
  assert.equal(p.optionInt(c, 6, 2), 1440 - 12 - 8);
  const d = q.call('accept', l, 0, 0);
  const data = new Uint8Array(100000).map((_, i) => i * 7);
  p.start('sendto', c, data, data.length, 0, 0, 0);
  const got: number[] = [];
  while (got.length < data.length) {
    w.pass(0.1);
    got.push(...q.recvBytes(d, 65536, 0x40));
  }
  assert.deepEqual(Uint8Array.from(got), data);
});

test('control messages of RFC 2292, and who may send what', () => {
  const w = new World();
  const p = w.program();
  const r = p.socket(10, 2);
  p.bind(r, inet('::1', 7));
  const s = p.socket(10, 2);
  p.connect(s, inet('::1', 7));
  for (const [name, answer] of [[2, `2:${'0'.repeat(31)}101000000`], [3, '3:1100010400000000'], [4, ''], [5, ''], [8, '8:40000000']] as const) {
    assert.equal(p.setsockopt(r, IPV6, name, 1), 0);
    assert.equal(p.optionInt(r, IPV6, name), 1);
    p.sendmsg(s, 'x', [{ level: IPV6, type: 3, data: padding(8) }]);
    assert.equal(seen(p, r), ['1', answer].filter(Boolean).join(' '));
    p.setsockopt(r, IPV6, name, 0);
  }
  for (const name of [RECVPKTINFO, RECVTCLASS]) p.setsockopt(r, IPV6, name, 1);
  p.sendmsg(s, 'x', [{ level: IPV6, type: 67, data: Uint8Array.of(0x2e, 0, 0, 0) }]);
  assert.equal(seen(p, r), `1 50:${'0'.repeat(31)}101000000 67:2e000000`);

  const other = w.program({ uid: 1000 });
  const t = other.socket(10, 2);
  for (const name of [HOPOPTS, RTHDRDSTOPTS, DSTOPTS]) assert.equal(nameOf(other.setsockopt(t, IPV6, name, padding(8))), 'EPERM');
  assert.equal(nameOf(other.sendmsg(t, 'x', [{ level: IPV6, type: HOPOPTS, data: padding(8) }], 0, inet('::1', 7))), 'EPERM');
  assert.equal(other.setsockopt(t, IPV6, RTHDR, new Uint8Array(0)), 0);
});

test('a source address for one message, a device for all', () => {
  const w = new World();
  plug(w.ns.lo, 'fd00::1/128', 'fd00::2/128');
  const p = w.program();
  const r = p.socket(10, 2);
  p.bind(r, inet('fd00::1', 7));
  const s = p.socket(10, 2);
  const info = (ip: string, device = 0): Uint8Array => {
    const b = new Uint8Array(20);
    writeIp(b, 0, parseIp(ip)!);
    b[16] = device;
    return b;
  };
  const from = (): string => {
    const m = p.recvmsg(r, 10, 0x40);
    return typeof m === 'string' ? m : m.from.replace(/:\d+$/, '');
  };
  p.send(s, 'x', 0, inet('fd00::1', 7));
  assert.equal(from(), 'fd00::1');
  p.sendmsg(s, 'x', [{ level: IPV6, type: PKTINFO, data: info('fd00::2') }], 0, inet('fd00::1', 7));
  assert.equal(from(), 'fd00::2');
  // Of the option only the device counts.
  assert.equal(p.setsockopt(s, IPV6, PKTINFO, info('fd00::2', 1)), 0);
  p.send(s, 'x', 0, inet('fd00::1', 7));
  assert.equal(from(), 'fd00::1');
  // And that one only has to exist when something is sent.
  assert.equal(p.setsockopt(s, IPV6, PKTINFO, info('fd00::3')), 0);
  assert.equal(p.setsockopt(s, IPV6, PKTINFO, info('::', 9)), 0);
  assert.equal(nameOf(p.send(s, 'x', 0, inet('fd00::1', 7))), 'ENETUNREACH');
  assert.equal(p.setsockopt(s, IPV6, PKTINFO, info('::')), 0);
  p.send(s, 'x', 0, inet('fd00::1', 7));
  assert.equal(from(), 'fd00::1');
});

test('datagrams without a checksum, or with a checksum for a part of them', () => {
  const w = new World();
  const p = w.program();
  const [SOL_UDP, SEND_NONE, TAKE_NONE] = [17, 101, 102];
  const [LITE, SEND_COVERAGE, RECEIVE_COVERAGE] = [136, 10, 11];
  const r = p.socket(10, 2);
  p.bind(r, inet('::1', 7));
  const s = p.socket(10, 2);
  p.connect(s, inet('::1', 7));
  assert.equal(p.setsockopt(s, SOL_UDP, SEND_NONE, 1), 0);
  p.send(s, 'lost');
  assert.equal(p.recv(r, 9, 0x40), 'EAGAIN');
  assert.equal(p.setsockopt(r, SOL_UDP, TAKE_NONE, 1), 0);
  p.send(s, 'taken');
  assert.equal(p.recv(r, 9, 0x40), 'taken');

  const lite = p.socket(10, 2, LITE);
  p.bind(lite, inet('::1', 7));
  const t = p.socket(10, 2, LITE);
  p.connect(t, inet('::1', 7));
  p.setsockopt(t, LITE, SEND_COVERAGE, 9);
  p.send(t, 'one');
  assert.equal(p.recv(lite, 9, 0x40), 'one');
  p.setsockopt(lite, LITE, RECEIVE_COVERAGE, 10);
  p.send(t, 'two');
  assert.equal(p.recv(lite, 9, 0x40), 'EAGAIN');
  assert.equal(w.ns.mib.udplite6.InErrors, 1);
});

test('sources that a member of a group wants to hear', () => {
  const w = new World();
  const p = w.program();
  const [JOIN, FILTER] = [42, 48];
  const [EXCLUDE, INCLUDE] = [0, 1];
  const address = (ip: string): Uint8Array => {
    const b = new Uint8Array(128);
    b[0] = 10;
    writeIp(b, 8, parseIp(ip)!);
    return b;
  };
  const filter = (mode: number, count: number, ...sources: string[]): Uint8Array => {
    const b = new Uint8Array(144 + 128 * count);
    b[0] = w.ns.lo.index;
    b.set(address('ff0e::1111'), 8);
    b[136] = mode;
    b[140] = sources.length || count;
    sources.forEach((ip, i) => b.set(address(ip), 144 + 128 * i));
    return b;
  };
  const s = p.socket(10, 2);
  const seen = (): string => {
    const b = p.getsockopt(s, IPV6, FILTER, 400, filter(0, 2));
    if (typeof b === 'string') return b;
    const sources = [];
    for (let at = 144; at < b.length; at += 128) sources.push(formatIp(readIp6(b, at + 8)));
    return `${b[136]} ${b[140]} ${sources.join(' ')}`;
  };
  assert.equal(seen(), 'EADDRNOTAVAIL');
  assert.equal(p.setsockopt(s, IPV6, JOIN, filter(0, 0).slice(0, 136)), 0);
  assert.equal(seen(), '0 0 ');
  assert.equal(p.setsockopt(s, IPV6, FILTER, filter(INCLUDE, 1, 'fd00::9')), 0);
  assert.equal(seen(), '1 1 fd00::9');
  assert.equal(p.setsockopt(s, IPV6, FILTER, filter(EXCLUDE, 3, 'fd00::7', 'fd00::8', 'fd00::9')), 0);
  assert.equal(seen(), '0 3 fd00::7 fd00::8');
  const many = Array.from({ length: 65 }, (_, i) => `fd00::${i + 1}`);
  assert.equal(nameOf(p.setsockopt(s, IPV6, FILTER, filter(INCLUDE, 65, ...many))), 'ENOBUFS');
});

test('neighbours and group members are no connections', () => {
  const w = new World();
  const other = w.namespace();
  const [a, b] = wire(w.ns, 'eth0', other, 'eth0');
  const { conntrack } = PacketFilter.of(w.ns);
  PacketFilter.of(w.ns).useTracking(1);
  plug(a, 'fd00::1/64');
  plug(b, 'fd00::2/64');
  const p = w.program();
  const s = p.socket(10, 2);
  p.setsockopt(s, IPV6, 20, new Uint8Array([...ipBytes(parseIp('ff05::7')!), a.index, 0, 0, 0]));
  w.pass(3);
  assert.equal(conntrack.flows.size, 0);
  p.send(s, 'x', 0, inet('fd00::2', 9));
  w.settle();
  assert.deepEqual([...conntrack.flows].map((f) => f.original.proto), [UDP]);
});
