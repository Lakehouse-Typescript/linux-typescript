import assert from 'node:assert/strict';
import { test } from 'node:test';
import { PAGE_SIZE } from '../../src/cpu/layout.ts';
import { O_RDWR } from '../../src/fs/vfs.ts';
import { nodeHost } from '../../src/host/node.ts';
import { createKernel, memoryRoot, startInit } from '../../src/kernel/boot.ts';
import { EAGAIN, EFAULT, EINVAL, EOPNOTSUPP } from '../../src/kernel/errno.ts';
import { EventFile } from '../../src/kernel/eventfd.ts';
import { KernelBuf, UserBuf } from '../../src/kernel/iobuf.ts';
import { rwCalls } from '../../src/kernel/sys/rw.ts';
import { POLLIN, POLLOUT } from '../../src/kernel/wait.ts';
import { PROT_READ, PROT_WRITE } from '../../src/mm/vma.ts';
import { FakeKernel, FakeTask } from '../support/fake.ts';

const kernel = createKernel({ host: nodeHost(), memoryMB: 64, interpretOnly: true });
const task = new FakeTask(new FakeKernel());

function word(value: bigint): KernelBuf {
  const bytes = new Uint8Array(8);
  new DataView(bytes.buffer).setBigUint64(0, value, true);
  return new KernelBuf(bytes);
}

function read(file: EventFile): bigint {
  const buf = new KernelBuf(new Uint8Array(16));
  assert.equal(file.read(task, buf, 0, true), 8);
  return new DataView(buf.bytes.buffer).getBigUint64(0, true);
}

test('eventfd requires an exact write and leaves the count alone on invalid input', () => {
  const file = new EventFile(kernel, 1, false, O_RDWR);
  try {
    for (const n of [0, 7, 9, 16]) {
      const buf = new KernelBuf(new Uint8Array(n));
      assert.throws(() => file.write(task, buf, 0, true), { errno: EINVAL });
      assert.equal(buf.pos, 0);
    }
    assert.throws(() => file.write(task, word(0xffffffffffffffffn), 0, true), { errno: EINVAL });
    const short = UserBuf.of(task.mem, task.mem.bytes.length - 4, 8);
    assert.throws(() => file.write(task, short, 0, true), { errno: EFAULT });
    assert.equal(read(file), 1n);
  } finally {
    file.drop();
  }
});

test('eventfd consumes the counter on a partial read fault, one unit in semaphore mode', () => {
  for (const semaphore of [false, true]) {
    const file = new EventFile(kernel, 2, semaphore, O_RDWR);
    try {
      const buf = new UserBuf(task.mem, [{ addr: 16, length: 4 }, { addr: 0, length: 4 }]);
      assert.throws(() => file.read(task, buf, 0, true), { errno: EFAULT });
      assert.equal(task.mem.readU32(16), semaphore ? 1 : 2);
      if (semaphore) assert.equal(read(file), 1n);
      assert.equal(file.poll(), POLLOUT);
      assert.throws(() => read(file), { errno: EAGAIN });
    } finally {
      file.drop();
    }
  }
});

test('eventfd writev counts complete words before a bad or inaccessible vector', () => {
  const file = new EventFile(kernel, 0, false, O_RDWR);
  try {
    task.mem.writeU64(8, 0x1000000000000001n);
    task.mem.writeU64(16, 2n);
    const write = (a: number, b: number, addr = 16): number => {
      const buf = new UserBuf(task.mem, [{ addr: 8, length: a }, { addr, length: b }]);
      return task.kernel.complete(file.write(task, buf, 0, true));
    };
    assert.throws(() => write(4, 4), { errno: EINVAL });
    assert.equal(write(8, 8), 16);
    assert.equal(read(file), 0x1000000000000003n);
    assert.equal(write(8, 4), 8);
    assert.equal(write(8, 8, 0), 8);
    assert.equal(read(file), 0x2000000000000002n);
  } finally {
    file.drop();
  }
});

test('empty vectors bypass eventfd, but a leading empty write before data is invalid', () => {
  const t = startInit(kernel, memoryRoot(kernel), { mounts: false });
  const addr = 0x10000;
  t.space!.map({ start: addr, length: PAGE_SIZE, prot: PROT_READ | PROT_WRITE });
  const file = new EventFile(kernel, 1, false, O_RDWR);
  const fd = t.files.install(file, false);
  try {
    const writev = () => rwCalls.writev!(t, fd, addr, 2, 0, 0, 0);
    assert.equal(writev(), 0);
    assert.equal(rwCalls.readv!(t, fd, addr, 2, 0, 0, 0), 0);
    t.mem.writeU64(addr + 16, addr + 32);
    t.mem.writeU64(addr + 24, 8);
    assert.throws(writev, { errno: EINVAL });
    t.mem.writeU64(addr, addr + 40);
    t.mem.writeU64(addr + 8, 8);
    const nowait = 8;
    assert.throws(() => rwCalls.pwritev2!(t, fd, addr, 2, -1, 0, nowait), { errno: EOPNOTSUPP });
    assert.equal(read(file), 1n);
  } finally {
    t.files.close(fd);
  }
});

test('a blocked eventfd writer retains its value across other reads and writes', () => {
  const file = new EventFile(kernel, 0, false, O_RDWR);
  try {
    const max = 0xfffffffffffffffen;
    assert.equal(file.write(task, word(max), 0, true), 8);
    assert.equal(file.poll(), POLLIN);
    const job = task.kernel.spawn(file.write(task, word(37n), 0, false));
    task.kernel.run();
    assert.equal(job.done, false);
    assert.throws(() => file.write(task, word(42n), 0, true), { errno: EAGAIN });
    assert.equal(read(file), max);
    task.kernel.run();
    assert.equal(job.value, 8);
    assert.equal(read(file), 37n);
  } finally {
    file.drop();
  }
});
