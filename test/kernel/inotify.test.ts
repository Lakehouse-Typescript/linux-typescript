import assert from 'node:assert/strict';
import { test } from 'node:test';
import { InotifyFile, IN_CREATE, IN_IGNORED, IN_MOVED_TO, IN_Q_OVERFLOW } from '../../src/fs/inotify.ts';
import { FIONREAD } from '../../src/fs/pipe.ts';
import { nodeHost } from '../../src/host/node.ts';
import { createKernel } from '../../src/kernel/boot.ts';
import { EAGAIN, EFAULT, EINVAL } from '../../src/kernel/errno.ts';
import { KernelBuf, UserBuf } from '../../src/kernel/iobuf.ts';
import { POLLIN, POLLRDNORM } from '../../src/kernel/wait.ts';
import { FakeKernel, FakeTask } from '../support/fake.ts';

const kernel = createKernel({ host: nodeHost(), memoryMB: 64, interpretOnly: true });
const task = new FakeTask(new FakeKernel());

function available(file: InotifyFile, n: number): void {
  assert.equal(file.ioctl(task, FIONREAD, 8), 0);
  assert.equal(task.mem.readU32(8), n);
  assert.equal(file.poll(), n ? POLLIN | POLLRDNORM : 0);
}

function withLimit(max: number): InotifyFile {
  const limit = kernel.settings.maxQueuedEvents;
  try {
    kernel.settings.maxQueuedEvents = max;
    return new InotifyFile(kernel, 0, 0);
  } finally {
    kernel.settings.maxQueuedEvents = limit;
  }
}

test('inotify counts only queued records through coalescing, overflow and a partial drain', () => {
  const file = withLimit(2);
  try {
    file.queue(3, IN_CREATE, 0, 'one');
    file.queue(3, IN_CREATE, 0, 'one');
    available(file, 32);
    file.queue(4, IN_MOVED_TO, 42, '0123456789abcdef');
    file.queue(5, IN_CREATE, 0, 'lost');
    file.queue(6, IN_CREATE, 0, 'lost too');
    available(file, 32 + 48 + 16);
    assert.throws(() => file.read(task, new KernelBuf(new Uint8Array(31)), 0, true), { errno: EINVAL });
    available(file, 96);
    const buf = new KernelBuf(new Uint8Array(79));
    assert.equal(file.read(task, buf, 0, true), 32);
    available(file, 64);
    file.queue(6, IN_CREATE, 0, 'still full');
    available(file, 64);
    buf.pos = 0;
    assert.equal(file.read(task, buf, 0, true), 64);
    const view = new DataView(buf.bytes.buffer);
    assert.equal(view.getInt32(0, true), 4);
    assert.equal(view.getUint32(4, true), IN_MOVED_TO);
    assert.equal(view.getUint32(8, true), 42);
    assert.equal(view.getUint32(12, true), 32);
    assert.equal(view.getInt32(48, true), -1);
    assert.equal(view.getUint32(52, true), IN_Q_OVERFLOW);
    assert.equal(view.getUint32(60, true), 0);
    available(file, 0);
    assert.throws(() => file.read(task, buf, 0, true), { errno: EAGAIN });
    file.queue(7, IN_IGNORED, 0, '');
    file.queue(7, IN_IGNORED, 0, '');
    available(file, 32);
  } finally {
    file.drop();
  }
});

test('inotify checks the limit before merging and resets overflow when the marker leaves', () => {
  const file = withLimit(2);
  try {
    file.queue(1, IN_MOVED_TO, 42, 'a');
    file.queue(1, IN_MOVED_TO, 43, 'a');
    available(file, 32);
    file.queue(1, IN_CREATE, 0, 'b');
    file.queue(1, IN_CREATE, 0, 'b');
    available(file, 80);
    const buf = new KernelBuf(new Uint8Array(64));
    assert.equal(file.read(task, buf, 0, true), 64);
    assert.equal(new DataView(buf.bytes.buffer).getUint32(8, true), 42);
    file.queue(1, IN_CREATE, 0, 'c');
    file.queue(1, IN_CREATE, 0, 'd');
    available(file, 48); // Overflow, then c. The queue is full again.
    assert.throws(() => file.read(task, UserBuf.of(task.mem, 0, 16), 0, true), { errno: EFAULT });
    available(file, 32);
    file.queue(1, IN_CREATE, 0, 'e');
    file.queue(1, IN_CREATE, 0, 'f');
    available(file, 80);
  } finally {
    file.drop();
  }
});

test('a partial copy of a later inotify record fails the read and leaves the next record queued', () => {
  const file = new InotifyFile(kernel, 0, 0);
  try {
    for (const name of ['a', 'b', 'c']) file.queue(1, IN_CREATE, 0, name);
    const buf = UserBuf.of(task.mem, task.mem.bytes.length - 36, 96);
    assert.throws(() => file.read(task, buf, 0, true), { errno: EFAULT });
    available(file, 32);
    const out = new KernelBuf(new Uint8Array(32));
    assert.equal(file.read(task, out, 0, true), 32);
    assert.equal(out.bytes[16], 'c'.charCodeAt(0));
  } finally {
    file.drop();
  }
});

test('inotify reuses a record without leaking bytes from longer names', () => {
  const file = new InotifyFile(kernel, 0, 0);
  const names = ['x'.repeat(255), 'y'.repeat(15), '\xff', '', 'z'.repeat(16)];
  for (const name of names) file.queue(1, IN_CREATE, 0, name);
  const buf = new KernelBuf(new Uint8Array(400).fill(0xaa));
  assert.equal(file.read(task, buf, 0, true), 400);
  const view = new DataView(buf.bytes.buffer);
  let at = 0;
  for (const name of names) {
    const length = view.getUint32(at + 12, true);
    at += 16;
    assert.equal(length, name ? Math.ceil((name.length + 1) / 16) * 16 : 0);
    for (let i = 0; i < length; i++) assert.equal(buf.bytes[at + i], i < name.length ? name.charCodeAt(i) : 0);
    at += length;
  }
  available(file, 0);
  file.drop();
});

test('inotify consumes a faulting record and wakes a reader after the queue empties', () => {
  const file = new InotifyFile(kernel, 0, 0);
  file.queue(1, IN_CREATE, 0, 'a');
  file.queue(1, IN_CREATE, 0, 'b');
  assert.throws(() => file.read(task, UserBuf.of(task.mem, 0, 32), 0, true), { errno: EFAULT });
  available(file, 32);
  const buf = new KernelBuf(new Uint8Array(64));
  assert.equal(file.read(task, buf, 0, true), 32);
  assert.equal(buf.bytes[16], 98);
  available(file, 0);
  const job = task.kernel.spawn(file.read(task, buf, 0, false));
  task.kernel.run();
  assert.equal(job.done, false);
  file.queue(1, IN_CREATE, 0, 'b');
  task.kernel.run();
  assert.equal(job.value, 32);
  assert.equal(buf.bytes[48], 98);
  available(file, 0);
  file.drop();
});
