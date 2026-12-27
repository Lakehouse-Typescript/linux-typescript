import assert from 'node:assert/strict';
import { test } from 'node:test';
import { PAGE_SIZE } from '../../src/cpu/layout.ts';
import { RegularFile } from '../../src/fs/regular.ts';
import { O_RDWR } from '../../src/fs/vfs.ts';
import { nodeHost } from '../../src/host/node.ts';
import { createKernel, memoryRoot, startInit } from '../../src/kernel/boot.ts';
import { EBADF, EBUSY, EINVAL, EMFILE } from '../../src/kernel/errno.ts';
import { EventFile } from '../../src/kernel/eventfd.ts';
import { FdTable } from '../../src/kernel/files.ts';
import { KernelBuf } from '../../src/kernel/iobuf.ts';
import { readWhole, writeWhole } from '../../src/kernel/outside.ts';
import { fdCalls } from '../../src/kernel/sys/fd.ts';
import { settle } from '../../src/kernel/wait.ts';
import { PROT_READ, PROT_WRITE } from '../../src/mm/vma.ts';

const kernel = createKernel({ host: nodeHost(), memoryMB: 64, interpretOnly: true });
const high = (1 << 20) - 1;

function numbers(files: FdTable): number[] {
  return [...files].map(([fd]) => fd);
}

test('sparse descriptors stay in order through replacement, fork, unshare and last close', () => {
  const files = new FdTable();
  const file = new EventFile(kernel, 1, false, O_RDWR);
  const closed: number[] = [];
  files.onClose = (_, fd) => closed.push(fd);
  for (const fd of [high, 256, 1, 4096, 255, 0, 257]) files.place(fd, file.hold(), fd !== 0);
  files.place(256, file.hold(), false);
  assert.deepEqual(closed.splice(0), [256]);
  assert.deepEqual(numbers(files), [0, 1, 255, 256, 257, 4096, high]);
  assert.equal(files.size, high + 1);
  assert.equal(files.peek(2 ** 32 + 1), undefined);
  assert.throws(() => files.get(-1), { errno: EBADF });
  assert.throws(() => files.close(-256), { errno: EBADF });
  assert.equal(file.useCount, 8);

  const child = files.copy(255, 4096);
  assert.deepEqual(numbers(child), [0, 1, high]);
  assert.deepEqual(child.closing, [1, high]);
  assert.equal(file.useCount, 11);
  child.execClose();
  assert.equal(child.size, 1);
  assert.equal(child.capacity, high + 1);
  child.hold().drop();
  assert.equal(child.get(0), file);
  child.drop();
  assert.deepEqual(closed.splice(0), [1, high, 0]);
  assert.equal(file.useCount, 8);

  const small = files.copy(256, 0xffffffff);
  assert.equal(small.capacity, 256);
  assert.deepEqual(numbers(small), [0, 1, 255]);
  small.drop();
  assert.deepEqual(closed.splice(0), [0, 1, 255]);
  files.closeRange(255, 256, true);
  assert.deepEqual(files.closing, [1, 255, 256, 257, 4096, high]);
  files.closeRange(256, high - 1, false);
  assert.deepEqual(closed.splice(0), [256, 257, 4096]);
  assert.deepEqual(files.closing, [1, 255, high]);
  files.closeRange(high + 1, 0xffffffff, false);
  assert.throws(() => files.closeRange(3, 2, false), { errno: EINVAL });
  files.drop();
  assert.deepEqual(closed, [0, 1, 255, high]);
  assert.equal(file.useCount, 1);
  file.drop();
});

test('a pending install holds its number across a gap and is private to the original table', () => {
  const files = new FdTable();
  const file = new EventFile(kernel, 0, false, O_RDWR);
  files.limit = () => 258;
  for (let fd = 0; fd < 256; fd++) assert.equal(files.install(file.hold(), false), fd);
  const pending = files.installLater((function* () {
    yield;
    return file.hold();
  })(), true);
  assert.equal(pending.next().done, false);
  assert.throws(() => files.place(256, file, false), { errno: EBUSY });
  assert.equal(files.install(file.hold(), false), 257);
  assert.throws(() => files.install(file.hold(), false), { errno: EMFILE });
  const copy = files.copy();
  assert.equal(copy.reserve(), 256);
  assert.deepEqual(pending.next(), { value: 256, done: true });
  assert.equal(files.getCloseOnExec(256), true);
  assert.equal(copy.peek(256), undefined);
  files.close(255);
  assert.equal(files.reserve(), 255);
  assert.throws(() => files.reserve(256), { errno: EMFILE });
  files.closeRange(0, 0xffffffff, false);
  assert.equal(files.size, 0);
  assert.equal(files.capacity, 512);
  assert.equal(files.install(file.hold(), false, 256), 256);
  assert.equal(files.reserve(), 0);
  files.drop();
  copy.drop();
  assert.equal(file.useCount, 1);
  file.drop();
});

test('pselect6 checks closed descriptors up to FDSize, even after the highest one closes', () => {
  const task = startInit(kernel, memoryRoot(kernel), { mounts: false });
  const addr = 0x10000;
  task.space!.map({ start: addr, length: PAGE_SIZE, prot: PROT_READ | PROT_WRITE });
  const select = (n: number, read: number, write = 0, error = 0) =>
    settle(fdCalls.pselect6!(task, n, read, write, error, addr + 2048, 0)).next().value;
  const { files, mem } = task;
  mem.writeU8(addr + 511, 1);
  assert.equal(select(4089, addr), 0);
  assert.equal(mem.readU8(addr + 511), 1);
  const file = new EventFile(kernel, 1, false, O_RDWR);
  files.place(4095, file, false);
  assert.throws(() => select(4089, addr), { errno: EBADF });
  files.place(4088, file.hold(), false);
  mem.writeU8(addr + 511, 129);
  mem.writeU8(addr + 1023, 128);
  mem.writeU8(addr + 1535, 128);
  assert.equal(select(4096, addr, addr + 512, addr + 1024), 3);
  assert.equal(mem.readU8(addr + 511), 129);
  assert.equal(mem.readU8(addr + 1023), 128);
  assert.equal(mem.readU8(addr + 1535), 0);
  files.closeRange(4088, 4095, false);
  assert.ok(files.size < 64);
  assert.equal(files.capacity, 4096);
  assert.throws(() => select(4096, addr), { errno: EBADF });
  mem.writeU8(addr + 511, 128);
  assert.equal(select(4095, addr), 0);
  assert.equal(mem.readU8(addr + 511), 0);
  const child = files.copy();
  assert.equal(child.capacity, 64);
  child.drop();
});

test('a whole regular file uses its own buffer and a small EOF probe', async (t) => {
  const k = createKernel({ host: nodeHost(), memoryMB: 64, interpretOnly: true });
  startInit(k, memoryRoot(k));
  const data = Uint8Array.of(1, 2, 3, 4);
  await k.outside.run('write', (task) => writeWhole(task, '/sample', data));
  const reads = t.mock.method(RegularFile.prototype, 'read');
  const read = (offset = 0, length = Infinity) => k.outside.run('read', (task) => readWhole(task, '/sample', offset, length));
  const result = await read();
  assert.deepEqual(result, data);
  const buffers = reads.mock.calls.map((call) => (call.arguments[1] as KernelBuf).bytes);
  assert.equal(result, buffers[0]);
  assert.equal(buffers[1]!.length, 1);
  result.fill(0);
  assert.deepEqual(await read(1, 2), Uint8Array.of(2, 3));
  assert.deepEqual(await read(4), new Uint8Array());
  assert.deepEqual(await read(5), new Uint8Array());
  assert.ok((await k.outside.run('proc', (task) => readWhole(task, '/proc/meminfo'))).length > 1);
});
