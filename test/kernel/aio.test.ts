import assert from 'node:assert/strict';
import { test } from 'node:test';
import { PAGE_SIZE } from '../../src/cpu/layout.ts';
import { O_RDWR } from '../../src/fs/vfs.ts';
import { nodeHost } from '../../src/host/node.ts';
import { aioCalls } from '../../src/kernel/aio.ts';
import { createKernel, memoryRoot, startInit } from '../../src/kernel/boot.ts';
import { EAGAIN, EFAULT, EINVAL } from '../../src/kernel/errno.ts';
import { EventFile } from '../../src/kernel/eventfd.ts';
import { POLLIN, settle } from '../../src/kernel/wait.ts';
import { StructWriter } from '../../src/lib/struct.ts';
import { PROT_READ, PROT_WRITE } from '../../src/mm/vma.ts';

const addr = 0x10000;
const list = addr + 8;
const controls = addr + 512;
const out = addr + 3072;
const end = addr + PAGE_SIZE;
const tag = 0xfedcba9876543200n;

function setup(size: number) {
  const kernel = createKernel({ host: nodeHost(), memoryMB: 64, interpretOnly: true });
  const t = startInit(kernel, memoryRoot(kernel), { mounts: false });
  t.space!.map({ start: addr, length: PAGE_SIZE, prot: PROT_READ | PROT_WRITE });
  const fd = t.files.install(new EventFile(kernel, 1, false, O_RDWR), false);
  assert.equal(aioCalls.io_setup!(t, size, addr, 0, 0, 0, 0), 0);
  const id = t.mem.readU64(addr);

  function submit(first: number, n: number, op = 5): number {
    for (let i = 0; i < n; i++) {
      const index = first + i;
      const at = controls + index * 64;
      t.mem.writeU64(list + i * 8, at);
      // Poll a readable eventfd, or request fsync to get a negative result.
      t.mem.write(at, new StructWriter(64).u64(tag + BigInt(index)).at(16).u16(op).at(20).u32(fd).u64(op === 5 ? POLLIN : 0).bytes);
    }
    const r = settle(aioCalls.io_submit!(t, id, n, list, 0, 0, 0)).next();
    assert.ok(r.done);
    return r.value;
  }
  function read(n: number, at = out, least = 0, masked = false) {
    const get = masked ? aioCalls.io_pgetevents! : aioCalls.io_getevents!;
    return settle(get(t, id, least, n, at, 0, 0));
  }
  function check(first: number, n: number, result = POLLIN, at = out): void {
    for (let i = 0; i < n; i++) {
      const p = at + i * 32;
      assert.equal(t.mem.readBig(p), tag + BigInt(first + i));
      assert.equal(t.mem.readU64(p + 8), controls + (first + i) * 64);
      assert.equal(t.mem.readI64(p + 16), result);
      assert.equal(t.mem.readBig(p + 24), 0n);
    }
  }
  return { submit, read, check };
}

for (const masked of [false, true]) {
  test(`${masked ? 'io_pgetevents' : 'io_getevents'} keeps the whole batch on a copy fault`, () => {
    const { submit, read, check } = setup(3);
    assert.equal(submit(0, 3), 3);
    assert.throws(() => read(3, end - 32, 0, masked).next(), { errno: EFAULT });
    assert.throws(() => submit(3, 1), { errno: EAGAIN });
    assert.equal(read(3, out, 0, masked).next().value, 3);
    check(0, 3);
    assert.equal(read(1, end).next().value, 0);
  });
}

test('a copy fault after sleeping returns the count from before the wait', () => {
  const { submit, read, check } = setup(3);
  assert.equal(submit(0, 1), 1);
  const waiting = read(3, end - 32, 3);
  assert.equal(waiting.next().done, false);
  assert.equal(submit(1, 2), 2);
  assert.deepEqual(waiting.next(), { done: true, value: 1 });
  check(0, 1, POLLIN, end - 32);
  assert.equal(read(3).next().value, 2);
  check(1, 2);
});

test('a wait appends new events after the ones already copied', () => {
  const { submit, read, check } = setup(3);
  assert.equal(submit(0, 2), 2);
  const waiting = read(3, out, 3);
  assert.equal(waiting.next().done, false);
  assert.equal(submit(2, 3), 3);
  assert.deepEqual(waiting.next(), { done: true, value: 3 });
  check(0, 3);
  assert.equal(read(3).next().value, 2);
  check(3, 2);
});

test('small reads and refills can wrap repeatedly without changing the order', () => {
  const { submit, read, check } = setup(7);
  assert.equal(submit(0, 7), 7);
  for (let first = 0; first < 24; first += 3) {
    assert.equal(read(3).next().value, 3);
    check(first, 3);
    assert.equal(submit(first + 7, 3), 3);
  }
  assert.equal(read(7).next().value, 7);
  check(24, 7);
});

test('partial reads, refills and retries keep full event records in order', () => {
  const { submit, read, check } = setup(17);
  assert.equal(submit(0, 8), 8);
  assert.equal(read(6).next().value, 6);
  check(0, 6);
  assert.equal(submit(8, 6), 6);
  assert.throws(() => read(8, end - 64).next(), { errno: EFAULT });
  assert.equal(submit(14, 10), 9);
  assert.equal(read(17).next().value, 17);
  check(6, 17);
  assert.equal(submit(23, 3, 2), 3);
  assert.equal(read(0, end).next().value, 0);
  assert.equal(read(17).next().value, 3);
  check(23, 3, -EINVAL);
});
