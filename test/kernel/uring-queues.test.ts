import assert from 'node:assert/strict';
import { test } from 'node:test';
import { nodeHost } from '../../src/host/node.ts';
import { createKernel } from '../../src/kernel/boot.ts';
import { CQE_F_32, CQE_F_SKIP, SETUP_CQE_MIXED, SQ_CQ_OVERFLOW } from '../../src/kernel/uring/abi.ts';
import { ringMemory, shapeOf } from '../../src/kernel/uring/calls.ts';
import { UringFile } from '../../src/kernel/uring/file.ts';
import { Ring } from '../../src/kernel/uring/ring.ts';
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
