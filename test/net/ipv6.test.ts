/** How IPv6 packets with unusual headers are treated, RFC 8200, RFC 4443 and RFC 8201. */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { formatIp, parseIp, readIp6, writeIp } from '../../src/net/addr.ts';
import { checksum, get16, get32, put16, put32 } from '../../src/net/checksum.ts';
import { Ethernet } from '../../src/net/device.ts';
import { Packet } from '../../src/net/packet.ts';
import { inet, World } from './support/program.ts';
import { plug } from './support/topology.ts';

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
