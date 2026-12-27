import assert from 'node:assert/strict';
import { test } from 'node:test';
import { PAGE_SIZE } from '../../src/cpu/layout.ts';
import { nodeHost } from '../../src/host/node.ts';
import { createKernel, memoryRoot, startInit } from '../../src/kernel/boot.ts';
import { EFAULT, EINVAL } from '../../src/kernel/errno.ts';
import { NR } from '../../src/kernel/nr.ts';
import { PROT_READ, PROT_WRITE } from '../../src/mm/vma.ts';

const base = 0x10000;
const end = base + 32 * PAGE_SIZE;

function directory(names: string[]) {
  const kernel = createKernel({ host: nodeHost(), memoryMB: 64, interpretOnly: true });
  const fs = memoryRoot(kernel);
  const task = startInit(kernel, fs, { mounts: false });
  task.space!.map({ start: base, length: end - base, prot: PROT_READ | PROT_WRITE });
  for (const name of names) fs.root.create(name, 0o100644, { uid: 0, gid: 0 }, 0);
  const { mem } = task;
  mem.write(base, Uint8Array.of(47, 0));
  const fd = kernel.syscalls[NR.openat]!(task, -100, base, 0, 0, 0, 0);
  assert.ok(typeof fd === 'number' && fd >= 0);
  const file = task.files.get(fd);
  const read = (addr: number, room: number) => kernel.syscalls[NR.getdents64]!(task, fd, addr, room, 0, 0, 0);
  return { file, mem, read };
}

test('getdents64 counts through the terminating NUL and resumes at the first incomplete name', () => {
  const names = ['a'.repeat(255), '12345', 'four', '\xff'];
  const { file, mem, read } = directory(names);
  const entries = ['.', '..', ...names.reverse()];
  const size = (name: string) => Math.ceil((20 + name.length) / 8) * 8;
  const total = entries.reduce((n, name) => n + size(name), 0);
  assert.equal(read(base, total), total);
  const full = mem.read(base, total);
  const offsets = new Map([[0, 0]]);
  let at = 0;
  for (const name of entries) {
    assert.equal(mem.readString(base + at + 19), name);
    assert.equal(mem.readU16(base + at + 16), size(name));
    offsets.set(at + size(name), mem.readU64(base + at + 8));
    at += size(name);
  }
  for (let writable = 0; writable <= total; writable++) {
    file.pos = 0;
    let done = 0;
    for (const name of entries) {
      if (done + 20 + name.length > writable) break;
      done += size(name);
    }
    if (done === 0) assert.throws(() => read(end - writable, total), { errno: EFAULT });
    else assert.equal(read(end - writable, total), done, 'writable bytes: ' + writable);
    assert.equal(file.pos, offsets.get(done));
    const copied = Math.min(writable, done);
    assert.deepEqual(mem.read(end - writable, copied), full.subarray(0, copied));
    assert.equal(read(base, total), total - done);
    assert.deepEqual(mem.read(base, total - done), full.subarray(done));
  }
});

test('getdents64 distinguishes a short count, a bad address and the end of the directory', () => {
  const { file, mem, read } = directory(['hello']);
  assert.throws(() => read(end, 23), { errno: EINVAL });
  assert.equal(file.pos, 0);
  assert.equal(read(base, 79), 48);
  assert.throws(() => read(end, 32), { errno: EFAULT });
  assert.equal(file.pos, 2);
  assert.throws(() => read(base, 31), { errno: EINVAL });
  assert.equal(read(base, 32), 32);
  assert.equal(mem.readString(base + 19), 'hello');
  assert.equal(read(end, 0), 0);
  assert.equal(read(end, 1 << 20), 0);
});

test('getdents64 keeps whole batches and an exact resume position after a later page fails', () => {
  const names = Array.from({ length: 3000 }, (_, i) => 'file-' + i);
  const { file, mem, read } = directory(names);
  const room = 1 << 20;
  const total = 48 + names.length * 32;
  assert.equal(read(base, room), total);
  const full = mem.read(base, total);
  for (const writable of [4096, 32752, 32768, 65520, 65536, 65552, 65575]) {
    file.pos = 0;
    const done = 48 + Math.floor((writable - 48) / 32) * 32;
    assert.equal(read(end - writable, room), done);
    assert.deepEqual(mem.read(end - writable, done), full.subarray(0, done));
    assert.equal(file.pos, mem.readU64(end - writable + done - 24));
    assert.equal(read(base, room), total - done);
    assert.deepEqual(mem.read(base, total - done), full.subarray(done));
  }
});
