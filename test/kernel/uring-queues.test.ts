import assert from 'node:assert/strict';
import { test } from 'node:test';
import { nodeHost } from '../../src/host/node.ts';
import { createKernel } from '../../src/kernel/boot.ts';
import { ENOBUFS } from '../../src/kernel/errno.ts';
import { CQE_F_32, CQE_F_BUFFER, CQE_F_BUF_MORE, CQE_F_SKIP, SETUP_CQE_MIXED, SQ_CQ_OVERFLOW } from '../../src/kernel/uring/abi.ts';
import { BufferList, BufferRing } from '../../src/kernel/uring/buffers.ts';
import { ringMemory, shapeOf } from '../../src/kernel/uring/calls.ts';
import { UringFile } from '../../src/kernel/uring/file.ts';
import { Ring } from '../../src/kernel/uring/ring.ts';
import { KernelPages } from '../../src/kernel/uring/rings.ts';
import { POLLIN } from '../../src/kernel/wait.ts';
import { StructReader } from '../../src/lib/struct.ts';

function setup(flags = 0) {
  const kernel = createKernel({ host: nodeHost(), memoryMB: 64, interpretOnly: true });
  const rings = ringMemory(kernel, shapeOf(2, 0, flags));
  const ring = new Ring(kernel, flags, rings);
  const file = new UringFile(kernel, ring);
  const offsets = new StructReader(rings.offsets());
  const sqFlags = offsets.at(16).u32();
  const cqHead = offsets.at(40).u32();
  const overflow = () => Boolean(rings.head.get(sqFlags) & SQ_CQ_OVERFLOW);
  const consume = (n: number) => rings.head.set(cqHead, rings.cqHead + n);
  const entry = (i: number) => new StructReader(rings.peek(rings.cqHead + i));
  return { ring, rings, file, overflow, consume, entry };
}

test('provided buffers stay in order across removals, bundles and refills', () => {
  const group = new BufferList();
  group.add(4096, 4, 4096, 0);
  assert.equal(group.remove(2049), 2049);
  group.add(32768, 8, 1, 65535);
  for (let i = 2049; i < 4095; i += 2) {
    const pair = group.choose(0, true);
    assert.equal(pair.vecs.length, 2);
    assert.equal(pair.used(5) >>> 16, i);
  }
  const last = group.choose(6, true);
  assert.deepEqual(last.vecs, [{ addr: 20476, length: 4 }, { addr: 32768, length: 2 }]);
  assert.equal(last.used(4) >>> 16, 4095);
  assert.equal(group.choose(0, false).used(8) >>> 16, 65535);
  assert.throws(() => group.choose(0, false), { errno: ENOBUFS });
  group.add(4096, 4, 2, 0);
  assert.equal(group.remove(10), 2);
  assert.equal(group.count, 0);
});

test('a late completion cannot consume a replacement buffer with the same ID', () => {
  const group = new BufferList();
  group.add(4096, 4, 1, 0);
  const pending = group.choose(0, false);
  group.remove(1);
  group.add(8192, 4, 1, 0);
  pending.used(4);
  assert.equal(group.count, 1);
  assert.equal(group.choose(0, false).vecs[0]!.addr, 8192);
});

test('a truncated datagram only advances an incremental buffer by the selected length', () => {
  const kernel = createKernel({ host: nodeHost(), memoryMB: 64, interpretOnly: true });
  const pages = new KernelPages(kernel, 4096, (i) => i);
  const group = new BufferRing(pages, pages, 2, true, 1);
  pages.set(0, 4096);
  pages.set(8, 8);
  pages.set(12, 1 << 16);
  const part = group.choose(3, false);
  assert.equal(part.used(10), CQE_F_BUFFER | CQE_F_BUF_MORE);
  const rest = group.choose(0, false);
  assert.deepEqual(rest.vecs, [{ addr: 4099, length: 5 }]);
  assert.equal(rest.used(5), CQE_F_BUFFER);
  assert.equal(group.count, 0);
  pages.free();
});

test('io_uring keeps older overflow entries first when more results arrive during a partial drain', () => {
  const { ring, rings, file, overflow, consume, entry } = setup();
  for (let i = 0; i < 7; i++) ring.post(BigInt(i), i);
  assert.ok(overflow());
  consume(2);
  ring.flush();
  assert.equal(rings.ready, 4);
  assert.equal(entry(2).big(), 4n);
  assert.equal(entry(3).big(), 5n);
  consume(4);
  assert.ok(file.poll() & POLLIN);
  ring.post(7n, 7);
  assert.equal(rings.ready, 0);
  assert.deepEqual(file.fdInfo().split('CqOverflowList:\n')[1]!.match(/user_data=\d+/g), ['user_data=6', 'user_data=7']);
  ring.flush();
  assert.equal(overflow(), false);
  assert.equal(entry(0).big(), 6n);
  assert.equal(entry(1).big(), 7n);
  consume(2);
  assert.equal(file.poll() & POLLIN, 0);
  file.drop();
});

test('io_uring retains a wide overflow entry when only the wrap padding fits', () => {
  const { ring, rings, file, overflow, consume, entry } = setup(SETUP_CQE_MIXED);
  for (let i = 0; i < 7; i++) ring.post(BigInt(i), i);
  ring.post(7n, 7, 0, [8n, 9n]);
  consume(4);
  ring.flush();
  assert.equal(rings.ready, 4);
  assert.equal(entry(3).at(12).u32(), CQE_F_SKIP);
  assert.ok(overflow());
  consume(1);
  ring.flush();
  assert.ok(overflow());
  assert.equal(rings.ready, 3);
  consume(1);
  ring.flush();
  assert.equal(overflow(), false);
  assert.equal(entry(2).big(), 7n);
  assert.equal(entry(2).at(12).u32(), CQE_F_32);
  assert.equal(entry(3).big(), 8n);
  assert.equal(entry(3).at(8).big(), 9n);
  file.drop();
});

test('io_uring drains a burst across queue compactions and reuses the empty queue', () => {
  const { ring, rings, file, overflow, consume, entry } = setup();
  for (const count of [4097, 6]) {
    for (let i = 0; i < count; i++) ring.post(BigInt(i), i);
    for (let i = 0; i < count; i++) {
      ring.flush();
      assert.equal(overflow(), count - i > 4);
      assert.equal(entry(0).big(), BigInt(i));
      consume(1);
    }
    assert.equal(rings.ready, 0);
  }
  file.drop();
});

test('io_uring runs nested callbacks in order and resumes after a throw without replaying it', () => {
  const { ring, file } = setup();
  let next = 0;
  const check = (i: number) => () => assert.equal(next++, i);
  assert.throws(() => ring.later(() => {
    ring.later(() => {
      ring.later(check(4096));
      throw new Error('stop');
    });
    for (let i = 0; i < 4096; i++) ring.later(check(i));
  }), /stop/);
  assert.equal(next, 0);
  ring.later(check(4097));
  assert.equal(next, 4098);
  file.drop();
});
