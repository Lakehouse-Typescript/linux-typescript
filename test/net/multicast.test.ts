/** What routers and switches hear about the groups that programs join. The IPv4 half was measured on Linux. */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { StructWriter } from '../../src/lib/struct.ts';
import { formatIp, parseIp, readIp4, readIp6, writeIp } from '../../src/net/addr.ts';
import type { Ip } from '../../src/net/addr.ts';
import { checksum, get16, put16 } from '../../src/net/checksum.ts';
import { Ethernet } from '../../src/net/device.ts';
import { Packet } from '../../src/net/packet.ts';
import { procNetFiles } from '../../src/net/procfs.ts';
import { inet, World } from './support/program.ts';
import type { Program } from './support/program.ts';
import { plug } from './support/topology.ts';

const [V4, V6] = [2, 10];
const [ADD, DROP, ADD_SOURCE, DROP_SOURCE, BLOCK, UNBLOCK] = [35, 36, 39, 40, 38, 37];
const NAMES = ['', 'is', 'is not', 'only', 'all but', 'allow', 'block'];

/** The checksum of an ICMPv6 message, which covers the addresses too. */
function sum6(b: Uint8Array, header: number, message: number): number {
  const size = b.length - message;
  return checksum(new Uint8Array([...b.subarray(header + 8, header + 40), 0, 0, size >> 8, size & 255, 0, 0, 0, 58, ...b.subarray(message)]), 0, 40 + size);
}

/** One machine on a cable, whose other end writes down what it hears about groups. */
class Listener {
  readonly world = new World();
  readonly program: Program;
  readonly dev: Ethernet;
  private heard: { at: number; text: string }[] = [];
  private since = 0;

  constructor() {
    this.dev = new Ethernet(this.world.ns, 'eth0', new Uint8Array([2, 0, 0, 0, 0, 1]));
    this.dev.onFrame = (frame) => this.hear(frame);
    plug(this.dev, '10.7.0.1/24', 'fe80::1/64');
    this.program = this.world.program();
    this.after(5);
  }
  private hear(b: Uint8Array): void {
    const type = get16(b, 12);
    const at = 14;
    let text: string | null = null;
    if (type === 0x800 && b[at + 9] === 2) text = `${formatIp(readIp4(b, at + 16))} ${this.message(b, at + 24, b.length)}`;
    else if (type === 0x86dd && b[at + 6] === 0) {
      assert.deepEqual([...b.subarray(at + 40, at + 48)], [58, 0, 5, 2, 0, 0, 1, 0]);
      assert.equal(sum6(b, at, at + 48), 0);
      text = `${formatIp(readIp6(b, at + 24))} ${this.message(b, at + 48, b.length)}`;
    }
    if (text !== null) this.heard.push({ at: (this.world.kernel.now() - this.since) / 1e9, text });
  }
  private message(b: Uint8Array, at: number, end: number): string {
    const v4 = b[at]! < 100;
    const type = b[at]!;
    const size = v4 ? 4 : 16;
    const ip = (where: number): string => formatIp(v4 ? readIp4(b, where) : readIp6(b, where));
    if (v4) assert.equal(checksum(b, at, end), 0);
    if (type !== 0x22 && type !== 143) return `${{ 0x12: 'report 1', 0x16: 'report 2', 0x17: 'leave', 131: 'report 1', 132: 'leave' }[type]} ${ip(at + (v4 ? 4 : 8))}`;
    const out: string[] = [];
    let r = at + 8;
    for (let n = get16(b, at + 6); n > 0; n--) {
      const count = get16(b, r + 2);
      const sources = Array.from({ length: count }, (_, i) => ip(r + 4 + size * (i + 1)));
      out.push([NAMES[b[r]!], ip(r + 4), ...sources].join(' '));
      r += 4 + size * (count + 1);
    }
    return out.join(', ');
  }
  /** What was heard within some seconds, and when. */
  after(seconds: number): { at: number; text: string }[] {
    this.world.pass(seconds);
    const { heard } = this;
    this.heard = [];
    this.since = this.world.kernel.now();
    return heard;
  }
  /** The same report twice: at once and within a second. */
  twice(text: string, what: string): void {
    const heard = this.after(1.1);
    assert.deepEqual(heard.map((h) => h.text), [text, text], what);
    assert.ok(heard[0]!.at < 0.02, what);
  }
  /** Give a packet from the router to the machine. */
  query(v4: boolean, body: Uint8Array, to: Ip): void {
    // What routers ask about groups for IPv6 comes with a router alert.
    const head = v4 ? 20 : 48;
    const w = new Uint8Array(14 + head + body.length);
    w.set([1, 0, 0x5e, 0, 0, 1, 2, 0, 0, 0, 0, 9, v4 ? 8 : 0x86, v4 ? 0 : 0xdd]);
    if (!v4) w.set([0x33, 0x33]);
    w.set(v4 ? [0x45, 0, 0, w.length - 14, 0, 0, 0, 0, 1, 2] : [0x60, 0, 0, 0, 0, 8 + body.length, 0, 1], 14);
    if (!v4) w.set([58, 0, 5, 2, 0, 0, 1, 0], 14 + 40);
    writeIp(w, 14 + (v4 ? 12 : 8), parseIp(v4 ? '10.7.0.9' : 'fe80::9')!);
    writeIp(w, 14 + (v4 ? 16 : 24), to);
    if (v4) put16(w, 24, checksum(w, 14, 34));
    w.set(body, 14 + head);
    put16(w, 14 + head + 2, v4 ? checksum(w, 14 + head, w.length) : sum6(w, 14, 14 + head));
    this.dev.deliver(new Packet(w));
  }
  /** `time`: in units of the protocol. */
  ask(version: number, group: string | null, time: number, sources: string[] = []): void {
    const newest = version === 3 ? [...sources].flatMap((s) => s.split('.').map(Number)) : [];
    const b = new Uint8Array((version === 3 ? 12 : 8) + newest.length);
    b.set([0x11, version === 1 ? 0 : time]);
    if (group) writeIp(b, 4, parseIp(group)!);
    if (version === 3) {
      b[11] = sources.length;
      b.set(newest, 12);
    }
    this.query(true, b, parseIp(group ?? '224.0.0.1')!);
  }
  ask6(version: number, group: string | null, time: number): void {
    const b = new Uint8Array(version === 2 ? 28 : 24);
    b[0] = 130;
    put16(b, 4, time);
    if (group) writeIp(b, 8, parseIp(group)!);
    // Says everything twice, and asks every two minutes.
    if (version === 2) b.set([2, 125], 24);
    this.query(false, b, parseIp(group ?? 'ff02::1')!);
  }

  change(s: number, what: number, group: string, source?: string): void {
    const w = new StructWriter(source ? 12 : 8);
    const v = new Uint8Array(w.bytes.length);
    writeIp(v, 0, parseIp(group)!);
    writeIp(v, 4, parseIp('10.7.0.1')!);
    if (source) writeIp(v, 8, parseIp(source)!);
    assert.equal(this.program.setsockopt(s, 0, what, v), 0, `${what} ${group} ${source}`);
  }
}

test('IGMPv3 reports follow the wishes of all sockets', () => {
  const l = new Listener();
  const [s, t] = [l.program.socket(V4, 2), l.program.socket(V4, 2)];
  l.change(s, ADD, '239.1.0.1');
  l.twice('224.0.0.22 all but 239.1.0.1', 'join');
  l.change(t, ADD, '239.1.0.1');
  l.change(s, DROP, '239.1.0.1');
  assert.deepEqual(l.after(2), [], 'somebody still wants it');
  l.program.close(t);
  l.twice('224.0.0.22 only 239.1.0.1', 'the last one left');

  l.change(s, ADD, '239.1.0.1');
  l.change(s, ADD, '239.1.0.2');
  l.twice('224.0.0.22 all but 239.1.0.2, all but 239.1.0.1', 'together');
  l.change(s, ADD, '239.1.0.3');
  l.change(s, DROP, '239.1.0.3');
  l.twice('224.0.0.22 only 239.1.0.3', 'there and gone');
  l.change(s, BLOCK, '239.1.0.1', '10.7.0.8');
  l.twice('224.0.0.22 block 239.1.0.1 10.7.0.8', 'block');
  const u = l.program.socket(V4, 2);
  l.change(u, ADD, '239.1.0.1');
  l.twice('224.0.0.22 allow 239.1.0.1 10.7.0.8', 'the other one wants everything');
  l.program.close(u);
  l.twice('224.0.0.22 block 239.1.0.1 10.7.0.8', 'and leaves');
  l.change(s, UNBLOCK, '239.1.0.1', '10.7.0.8');
  l.twice('224.0.0.22 allow 239.1.0.1 10.7.0.8', 'unblock');

  l.change(s, ADD_SOURCE, '239.1.0.9', '10.7.0.5');
  l.twice('224.0.0.22 allow 239.1.0.9 10.7.0.5', 'a source');
  l.change(s, ADD_SOURCE, '239.1.0.9', '10.7.0.6');
  l.twice('224.0.0.22 allow 239.1.0.9 10.7.0.6', 'one more');
  assert.match(procNetFiles(l.world.ns).mcfilter!(), /eth0 0xef010009 0x0a070005 +1 +0\n/);
  l.change(s, DROP_SOURCE, '239.1.0.9', '10.7.0.5');
  l.twice('224.0.0.22 block 239.1.0.9 10.7.0.5', 'one less');

  // The machine speaks again when the cable was pulled out.
  l.world.ns.setUp(l.dev, false);
  l.after(3);
  l.world.ns.setUp(l.dev, true);
  const again = l.after(1.1).filter((h) => h.text.startsWith('224.')).map((h) => h.text);
  assert.equal(again.length, 2);
  for (const g of ['all but 239.1.0.1', 'all but 239.1.0.2', 'only 239.1.0.9 10.7.0.6']) assert.ok(again[0]!.includes(g), g);
});

test('answers to IGMP queries of all versions', () => {
  const l = new Listener();
  const s = l.program.socket(V4, 2);
  for (const g of ['239.1.0.1', '239.1.0.2']) l.change(s, ADD, g);
  l.after(2);
  const answers = (seconds: number): string[] => l.after(seconds).map((h) => h.text);
  l.ask(3, null, 10);
  assert.deepEqual(answers(1), ['224.0.0.22 is not 239.1.0.2, is not 239.1.0.1']);
  l.ask(3, '239.1.0.1', 10);
  assert.deepEqual(answers(1), ['224.0.0.22 is not 239.1.0.1']);
  l.ask(3, '239.9.9.9', 10);
  assert.deepEqual(answers(1), []);
  l.change(s, ADD_SOURCE, '239.1.0.3', '10.7.0.5');
  l.after(2);
  l.ask(3, '239.1.0.3', 10, ['10.7.0.5', '10.7.0.6']);
  assert.deepEqual(answers(1), ['224.0.0.22 is 239.1.0.3 10.7.0.5']);
  l.ask(3, '239.1.0.3', 10, ['10.7.0.6']);
  assert.deepEqual(answers(1), []);
  l.change(s, DROP, '239.1.0.3');
  l.after(2);

  l.ask(2, null, 10);
  assert.deepEqual(answers(1).sort(), ['239.1.0.1 report 2 239.1.0.1', '239.1.0.2 report 2 239.1.0.2']);
  // Another host is faster, so nothing has to be said.
  l.ask(2, '239.1.0.1', 100);
  l.query(true, new Uint8Array([0x16, 0, 0, 0, 239, 1, 0, 1]), parseIp('239.1.0.1')!);
  assert.deepEqual(answers(12), []);
  l.change(s, DROP, '239.1.0.2');
  assert.deepEqual(answers(12), ['224.0.0.2 leave 239.1.0.2']);
  l.ask(1, null, 0);
  assert.deepEqual(answers(10), ['239.1.0.1 report 1 239.1.0.1']);
  l.change(s, DROP, '239.1.0.1');
  assert.deepEqual(answers(12), []);
  // Old routers are forgotten after a while.
  l.after(300);
  l.change(s, ADD, '239.1.0.1');
  l.twice('224.0.0.22 all but 239.1.0.1', 'back to the newest');
});

test('MLD does the same for IPv6', () => {
  const l = new Listener();
  const s = l.program.socket(V6, 2);
  const group = (name: string): Uint8Array => {
    const v = new Uint8Array(20);
    writeIp(v, 0, parseIp(name)!);
    v[16] = l.dev.index;
    return v;
  };
  const answers = (seconds: number): string[] => l.after(seconds).map((h) => h.text);
  assert.equal(l.program.setsockopt(s, 41, 20, group('ff05::7')), 0);
  l.twice('ff02::16 all but ff05::7', 'join');
  assert.equal(l.program.setsockopt(s, 41, 20, group('ff01::7')), 0);
  assert.deepEqual(answers(2), [], 'does not leave the machine');
  l.ask6(2, null, 1000);
  assert.deepEqual(answers(1), ['ff02::16 is not ff05::7, is not ff02::1:ff00:1']);
  l.ask6(1, 'ff05::7', 1000);
  assert.deepEqual(answers(1), ['ff05::7 report 1 ff05::7']);
  assert.equal(l.program.setsockopt(s, 41, 21, group('ff05::7')), 0);
  assert.deepEqual(answers(12), ['ff02::2 leave ff05::7']);
  // A datagram to the group still needs a member.
  assert.equal(l.program.bind(s, inet('::', 7)), 0);
});
