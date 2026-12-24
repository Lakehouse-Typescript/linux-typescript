import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { PacketSocket } from '../../src/net/packet-socket.ts';
import { toBytes } from '../../src/lib/bytes.ts';
import { StructWriter } from '../../src/lib/struct.ts';
import { inet, World } from './support/program.ts';
import type { Program } from './support/program.ts';

const SOL_PACKET = 263;
const PACKET = 17;
const RAW = 3;
const DGRAM = 2;
const port = (protocol: number): number => ((protocol & 0xff) << 8) | (protocol >> 8);
const address = (protocol: number, ifindex = 1): Uint8Array => new StructWriter(20).u16(PACKET).u16(port(protocol)).u32(ifindex).bytes;
const words = (...v: number[]): Uint8Array => {
  const w = new StructWriter(v.length * 4);
  for (const x of v) w.u32(x >>> 0);
  return w.bytes;
};
const EINVAL = -22;
const EBUSY = -16;
const EALREADY = -114;

function open(p: Program, protocol: number, type = RAW): number {
  const fd = p.socket(PACKET, type, port(protocol));
  assert.equal(p.bind(fd, address(protocol)), 0);
  return fd;
}
/** What mmap(2) would show of a socket. */
function memoryOf(p: Program, fd: number, size: number): { u32: (at: number) => number; put: (at: number, v: number) => void; write: (at: number, b: Uint8Array) => void } {
  const { pages } = (p.task.files.get(fd) as PacketSocket).mappable(p.task, true, true, 0, size);
  const { view, u8 } = p.world.kernel.phys;
  const at = (offset: number): number => pages!.load(offset >> 12) * 4096 + (offset & 4095);
  return {
    u32: (o) => view.getUint32(at(o), true),
    put: (o, v) => view.setUint32(at(o), v, true),
    write: (o, b) => b.forEach((x, i) => (u8[at(o + i)] = x)),
  };
}

test('a packet socket sees both directions', () => {
  const p = new World().program();
  const s = open(p, 3, DGRAM);
  p.send(p.socket(2, 2), 'hello', 0, inet('127.0.0.1', 9));
  const kinds = [0, 1].map(() => {
    const m = p.recvmsg(s);
    assert.ok(typeof m !== 'string');
    assert.equal(m.n, 33);
    return m.data[0];
  });
  assert.deepEqual(kinds, [0x45, 0x45]);
});

test('receive ring with a slot per packet', () => {
  const p = new World().program();
  const s = open(p, 0x800);
  const ring = (...v: number[]): number => p.setsockopt(s, SOL_PACKET, 5, words(...v));
  assert.equal(ring(4096, 2, 2048, 3), EINVAL);
  assert.equal(ring(4097, 2, 2048, 4), EINVAL);
  assert.equal(ring(4096, 2, 2040, 4), EINVAL);
  assert.equal(ring(4096, 2, 48, 170), EINVAL);
  assert.equal(ring(4096, 0, 2048, 4), EINVAL);
  assert.equal(p.setsockopt(s, SOL_PACKET, 10, 1), 0);
  assert.equal(ring(4096, 2, 2048, 4), 0);
  assert.equal(ring(4096, 2, 2048, 4), EBUSY);
  assert.equal(p.setsockopt(s, SOL_PACKET, 10, 0), EBUSY);
  assert.throws(() => memoryOf(p, s, 4096));
  const m = memoryOf(p, s, 8192);
  assert.equal(p.poll(s) & 1, 0);
  const u = p.socket(2, 2);
  const sink = p.socket(2, 2);
  p.bind(sink, inet('127.0.0.1', 9));
  for (let i = 0; i < 6; i++) p.send(u, 'hello', 0, inet('127.0.0.1', 9));
  p.world.settle();
  assert.equal(p.poll(s) & 1, 1);
  assert.equal(m.u32(0) & 1, 1);
  assert.equal(m.u32(4), 47);
  assert.equal(m.u32(12), (80 << 16) | 66);
  assert.deepEqual(p.getsockopt(s, SOL_PACKET, 6, 8), words(6, 2));
  for (let i = 0; i < 4; i++) m.put(i * 2048, 0);
  assert.equal(p.poll(s) & 1, 0);
  p.send(u, 'again', 0, inet('127.0.0.1', 9));
  p.world.settle();
  assert.equal(m.u32(0) & 1, 1);
  p.close(s);
});

test('receive ring with blocks', () => {
  const w = new World();
  const p = w.program();
  const s = open(p, 0x800);
  p.setsockopt(s, SOL_PACKET, 10, 2);
  assert.equal(p.setsockopt(s, SOL_PACKET, 5, words(4096, 2, 2048, 4)), EINVAL);
  assert.equal(p.setsockopt(s, SOL_PACKET, 5, words(4096, 2, 2048, 4, 60, 4096, 0)), EINVAL);
  assert.equal(p.setsockopt(s, SOL_PACKET, 5, words(4096, 2, 2048, 4, 60, 0, 0)), 0);
  const m = memoryOf(p, s, 8192);
  const u = p.socket(2, 2);
  for (let i = 0; i < 2; i++) p.send(u, 'hello', 0, inet('127.0.0.1', 9));
  w.settle();
  assert.equal(m.u32(8), 0);
  assert.equal(p.poll(s) & 1, 0);
  w.pass(0.1);
  assert.equal(m.u32(8), 0x21);
  assert.equal(p.poll(s) & 1, 1);
  // Two datagrams and two port unreachable messages.
  assert.equal(m.u32(12), 4);
  let at = m.u32(16);
  let count = 1;
  for (; m.u32(at) !== 0; count++) at += m.u32(at);
  assert.equal(count, 4);
  for (let i = 0; i < 100; i++) p.send(u, new Uint8Array(500), 0, inet('127.0.0.1', 9));
  w.settle();
  const stats = p.getsockopt(s, SOL_PACKET, 6, 12) as Uint8Array;
  assert.equal(stats.length, 12);
  assert.equal(new DataView(stats.buffer).getUint32(8, true), 1);
});

test('send ring', () => {
  const p = new World().program();
  const out = open(p, 0x88b5);
  const seen = open(p, 0x88b5);
  assert.equal(p.setsockopt(out, SOL_PACKET, 10, 1), 0);
  assert.equal(p.setsockopt(out, SOL_PACKET, 13, words(4096, 1, 1024, 4)), 0);
  const m = memoryOf(p, out, 4096);
  const put = (slot: number, text: string): void => {
    const frame = new StructWriter(14 + text.length).skip(12).u16(0xb588).raw(toBytes(text)).bytes;
    m.write(slot * 1024 + 32, frame);
    m.put(slot * 1024 + 4, frame.length);
    m.put(slot * 1024, 1);
  };
  put(0, 'one');
  put(1, 'two');
  put(3, 'late');
  assert.equal(p.send(out, ''), 34);
  assert.equal(p.recv(seen).slice(14), 'one');
  assert.equal(p.recv(seen).slice(14), 'two');
  assert.equal(p.send(out, ''), 0);
  put(2, 'mid');
  assert.equal(p.send(out, ''), 35);
  assert.equal(p.recv(seen).slice(14), 'mid');
  assert.equal(m.u32(3 * 1024), 0);
});

test('fanout groups share the traffic', () => {
  const p = new World().program();
  const join = (fd: number, id: number, mode: number): number => p.setsockopt(fd, SOL_PACKET, 18, (id | (mode << 16)) >>> 0);
  const members = [0, 1, 2].map(() => open(p, 0x800));
  for (const s of members) assert.equal(join(s, 7, 1), 0);
  assert.equal(join(members[0]!, 8, 1), EALREADY);
  assert.equal(join(open(p, 0x800), 7, 0), EINVAL);
  assert.equal(join(open(p, 0x806), 7, 1), EINVAL);
  assert.equal(p.bind(members[0]!, address(3)), EINVAL);
  assert.equal(p.optionInt(members[0]!, SOL_PACKET, 18), 0x10007);
  const u = p.socket(2, 2);
  p.bind(p.socket(2, 2), inet('127.0.0.1', 9));
  for (let i = 0; i < 9; i++) p.send(u, 'x', 0, inet('127.0.0.1', 9));
  for (const s of members) {
    for (let i = 0; i < 3; i++) assert.equal(p.recv(s, 100, 0x40).length, 43);
    assert.equal(p.recv(s, 100, 0x40), 'EAGAIN');
  }
});
