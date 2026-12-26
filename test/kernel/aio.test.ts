import assert from 'node:assert/strict';
import { test } from 'node:test';
import { PAGE_SIZE } from '../../src/cpu/layout.ts';
import { O_RDWR } from '../../src/fs/vfs.ts';
import { nodeHost } from '../../src/host/node.ts';
import { aioCalls } from '../../src/kernel/aio.ts';
import { createKernel, memoryRoot, startInit } from '../../src/kernel/boot.ts';
import { EAGAIN, EFAULT, EINPROGRESS, EINVAL } from '../../src/kernel/errno.ts';
import { EventFile } from '../../src/kernel/eventfd.ts';
import { POLLIN, settle } from '../../src/kernel/wait.ts';
import { StructWriter } from '../../src/lib/struct.ts';
import { PROT_READ, PROT_WRITE } from '../../src/mm/vma.ts';

const base = 0x10000;
const list = base + 8;
const control = base + 64;
const output = base + PAGE_SIZE;
const end = output + 2 * PAGE_SIZE;
const tag = 0xfedcba9800000000n;

function setup(size: number) {
  const kernel = createKernel({ host: nodeHost(), memoryMB: 64, interpretOnly: true });
  const task = startInit(kernel, memoryRoot(kernel), { mounts: false });
  task.space!.map({ start: base, length: end - base, prot: PROT_READ | PROT_WRITE });
  const mem = task.mem;
  const file = new EventFile(kernel, 0, false, O_RDWR);
  const fd = task.files.install(file, false);
  assert.equal(aioCalls.io_setup!(task, size, base, 0, 0, 0, 0), 0);
  const id = mem.readU64(base);
  mem.writeU64(list, control);

  // FSYNC on eventfd completes with a negative result. PREAD waits for a signal.
  function submit(i: number, read = false) {
    const request = new StructWriter(64).u64(tag + BigInt(i)).at(16).u16(read ? 0 : 2).at(20).u32(fd);
    if (read) request.u64(base + 32).u64(8);
    mem.write(control, request.bytes);
    return settle(aioCalls.io_submit!(task, id, 1, list, 0, 0, 0));
  }
  function add(i: number): void {
    assert.equal(submit(i).next().value, 1);
  }
  function check(first: number, count: number): void {
    for (let i = 0; i < count; i++) {
      const at = output + 32 * i;
      assert.equal(mem.readBig(at), tag + BigInt(first + i));
      assert.equal(mem.readU64(at + 8), control);
      assert.equal(mem.readI64(at + 16), -EINVAL);
      assert.equal(mem.readU64(at + 24), 0);
    }
  }
  const get = (count: number, at = output) => settle(aioCalls.io_getevents!(task, id, 0, count, at, 0, 0)).next().value;
  return { task, id, add, get, check, file, fd, submit };
}

for (const call of ['io_getevents', 'io_pgetevents'] as const) {
  test(call + ' keeps the whole batch if the second copy faults', () => {
    const { task, id, add, get, check } = setup(2);
    add(1);
    add(2);
    assert.throws(() => settle(aioCalls[call]!(task, id, 0, 2, end - 32, 0, 0)).next(), { errno: EFAULT });
    assert.equal(get(2), 2);
    check(1, 2);
    assert.equal(get(1), 0);
  });

  test(call + ' counts earlier batches if a copy faults after a wait', () => {
    const { task, id, add, get, check } = setup(3);
    add(1);
    const read = settle(aioCalls[call]!(task, id, 3, 3, end - 64, 0, 0));
    assert.equal(read.next().done, false);
    add(2);
    add(3);
    assert.equal(read.next().value, 1);
    assert.equal(get(2), 2);
    check(2, 2);
  });
}

test('a failed copy across the end of the queue preserves order and capacity', () => {
  const { add, get, check } = setup(131);
  for (let i = 0; i < 131; i++) add(i);
  assert.equal(get(127), 127);
  check(0, 127);
  for (let i = 131; i < 258; i++) add(i);
  assert.throws(() => get(131, end - 128), { errno: EFAULT });
  assert.throws(() => add(258), { errno: EAGAIN });
  assert.equal(get(131), 131);
  check(127, 131);
  assert.equal(get(1), 0);
});

test('a blocked read reserves its completion slot until the result is collected', () => {
  const { add, submit, file, task, get } = setup(1);
  const read = submit(1, true);
  assert.equal(read.next().done, false);
  assert.throws(() => add(2), { errno: EAGAIN });
  file.signal();
  assert.equal(read.next().value, 1);
  assert.equal(get(1), 1);
  assert.equal(task.mem.readI64(output + 16), 8);
  add(2);
  assert.equal(get(1), 1);
});

test('a pending poll shares capacity with completed requests and keeps its own address', () => {
  const { task, id, fd, get, add, check } = setup(2);
  const poll = control + 64;
  const mem = task.mem;
  mem.write(poll, new StructWriter(64).u64(tag).at(16).u16(5).at(20).u32(fd).u64(POLLIN).bytes);
  mem.write(control, new StructWriter(64).u64(tag + 1n).at(16).u16(2).at(20).u32(fd).bytes);
  mem.writeU64(list, poll);
  mem.writeU64(list + 8, control);
  assert.equal(settle(aioCalls.io_submit!(task, id, 2, list, 0, 0, 0)).next().value, 2);
  mem.writeU64(list, control);
  assert.throws(() => add(2), { errno: EAGAIN });
  assert.equal(aioCalls.io_cancel!(task, id, poll, 0, 0, 0, 0), -EINPROGRESS);
  assert.equal(get(2), 2);
  check(1, 1);
  assert.equal(mem.readBig(output + 32), tag);
  assert.equal(mem.readU64(output + 40), poll);
  assert.equal(mem.readI64(output + 48), 0);
  assert.equal(get(1), 0);
});
