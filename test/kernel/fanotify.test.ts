import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  FAN_CLASS_PRE_CONTENT, FAN_CREATE, FAN_DELETE, FAN_MNT_ATTACH, FAN_MNT_DETACH, FAN_PRE_ACCESS, FAN_Q_OVERFLOW, FAN_RENAME,
  FAN_REPORT_DIR_FID, FAN_REPORT_FID, FAN_REPORT_MNT, FAN_REPORT_NAME, FAN_REPORT_PIDFD, FAN_REPORT_TARGET_FID, FanotifyGroup,
} from '../../src/fs/fanotify.ts';
import { FIONREAD } from '../../src/fs/pipe.ts';
import { walk } from '../../src/fs/walk.ts';
import { nodeHost } from '../../src/host/node.ts';
import { createKernel, memoryRoot, startInit } from '../../src/kernel/boot.ts';
import { EAGAIN, EFAULT, EINTR, EINVAL, EIO } from '../../src/kernel/errno.ts';
import { KernelBuf, UserBuf } from '../../src/kernel/iobuf.ts';
import { type Blocking, POLLIN, POLLRDNORM } from '../../src/kernel/wait.ts';
import { FakeKernel, FakeTask } from '../support/fake.ts';

const kernel = createKernel({ host: nodeHost(), memoryMB: 64, interpretOnly: true });
const fs = memoryRoot(kernel);
const task = startInit(kernel, fs, { mounts: false });
const reader = new FakeTask(new FakeKernel());
const dir = fs.root;
const inode = dir.create('file', 0o100644, { uid: 0, gid: 0 }, 0);
const named = FAN_REPORT_DIR_FID | FAN_REPORT_NAME;

function add(group: FanotifyGroup, name: string, mask = FAN_CREATE): void {
  group.add({ dir, inode, name, mask, path: null }, mask, 0, null);
}

function available(group: FanotifyGroup, count: number): void {
  assert.equal(group.ioctl(reader, FIONREAD, 8), 0);
  assert.equal(reader.mem.readU32(8), count * 24);
  assert.equal(group.poll(), count ? POLLIN | POLLRDNORM : 0);
}

function read(group: FanotifyGroup, size: number, room = size): DataView {
  const buf = new KernelBuf(new Uint8Array(room).fill(0xaa));
  assert.equal(group.read(task, buf, 0, true), size);
  assert.equal(buf.pos, size);
  return new DataView(buf.bytes.buffer);
}

test('fanotify merges at capacity and reports overflow once until the marker is read', () => {
  const limit = kernel.settings.fanotifyQueuedEvents;
  kernel.settings.fanotifyQueuedEvents = 2;
  const group = new FanotifyGroup(kernel, 0, named, 0, false);
  kernel.settings.fanotifyQueuedEvents = limit;
  for (let pass = 0; pass < 2; pass++) {
    add(group, 'abc');
    add(group, 'x');
    add(group, 'abc', FAN_DELETE);
    add(group, 'lost');
    add(group, 'also lost');
    available(group, 3);
    assert.throws(() => read(group, 59), { errno: EINVAL });
    available(group, 3);
    const first = read(group, 60, 119);
    assert.equal(first.getUint32(8, true), FAN_CREATE | FAN_DELETE);
    assert.equal(first.getUint32(56, true), 0x636261);
    available(group, 2);
    const tail = read(group, 84);
    assert.equal(tail.getUint32(56, true), 120); // x with three zero bytes
    assert.equal(tail.getUint32(68, true), FAN_Q_OVERFLOW);
    available(group, 0);
    assert.throws(() => read(group, 60), { errno: EAGAIN });
  }
  group.drop();
});

test('fanotify searches only the last 128 queued events for a match', () => {
  const group = new FanotifyGroup(kernel, 0, named, 0, false);
  for (let i = 0; i < 129; i++) add(group, String(i));
  add(group, '1', FAN_DELETE);
  available(group, 129);
  add(group, '0', FAN_DELETE);
  available(group, 130);
  const v = read(group, 130 * 60);
  assert.equal(v.getUint32(8, true), FAN_CREATE);
  assert.equal(v.getUint32(68, true), FAN_CREATE | FAN_DELETE);
  assert.equal(v.getUint32(129 * 60 + 8, true), FAN_DELETE);
  group.drop();
});

test('fanotify keeps both rename names, target and pidfd aligned before a smaller event', () => {
  const group = new FanotifyGroup(kernel, 0, named | FAN_REPORT_FID | FAN_REPORT_TARGET_FID | FAN_REPORT_PIDFD, 0, false);
  group.add({ dir, inode, name: 'from', newDir: dir, newName: 'to', path: null, mask: FAN_RENAME }, FAN_RENAME, 3, null);
  add(group, 'a');
  const v = read(group, 140 + 100);
  assert.equal(v.getUint32(0, true), 140);
  assert.equal(v.getUint8(24), 10);
  assert.equal(v.getUint16(26, true), 40);
  assert.equal(v.getUint32(60, true), 0);
  assert.equal(v.getUint8(64), 12);
  assert.equal(v.getUint32(96, true), 0x6f74);
  assert.equal(v.getUint8(100), 1);
  assert.equal(v.getUint8(132), 4);
  assert.equal(v.getInt32(136, true), -1);
  assert.equal(v.getUint32(140, true), 100);
  assert.equal(v.getUint32(196, true), 97);
  assert.equal(v.getUint8(200), 1);
  assert.equal(v.getUint8(232), 4);
  group.drop();
});

test('fanotify loses only the faulting event and combines pending errors from the same filesystem', () => {
  const group = new FanotifyGroup(kernel, 0, FAN_REPORT_FID, 0, false);
  add(group, 'file');
  group.addError(fs, EIO, inode);
  group.addError(fs, EINVAL, null);
  available(group, 2);
  assert.throws(() => group.read(reader, UserBuf.of(reader.mem, 0, 128), 0, true), { errno: EFAULT });
  available(group, 1);
  const v = read(group, 68);
  assert.equal(v.getUint8(24), 5);
  assert.equal(v.getUint32(28, true), EIO);
  assert.equal(v.getUint32(32, true), 2);
  assert.equal(v.getUint8(36), 1);
  group.addError(fs, EINVAL, null);
  assert.equal(read(group, 56).getUint32(32, true), 1);
  group.drop();
});

test('fanotify preserves the order of a burst across small reads and refills', () => {
  const group = new FanotifyGroup(kernel, 0, FAN_REPORT_MNT, 0, false);
  const { mount } = task.fs.root;
  const mask = (i: number) => i % 2 ? FAN_MNT_ATTACH : FAN_MNT_DETACH;
  for (let i = 0; i < 1024; i++) group.addMount(mount, mask(i), null);
  for (let i = 0; i < 2048; i++) {
    const v = read(group, 40);
    assert.equal(v.getUint32(8, true), mask(i));
    assert.equal(v.getBigUint64(32, true), BigInt(mount.uniqueId));
    if (i < 1024) group.addMount(mount, mask(i + 1024), null);
  }
  available(group, 0);
  group.drop();
});

function interrupt(request: Blocking<number>): void {
  task.process.exiting = true;
  try {
    assert.deepEqual(request.next(), { done: true, value: EINTR });
  } finally {
    task.process.exiting = false;
  }
}

test('fanotify withdraws a permission request between two others and releases both on close', () => {
  const group = new FanotifyGroup(kernel, 0, FAN_CLASS_PRE_CONTENT, 0, false);
  const path = walk(task, '/file');
  const ask = (offset: number) => group.ask(task, {
    dir, inode, path, name: 'file', mask: FAN_PRE_ACCESS, range: { offset, count: 4096 },
  });
  const first = ask(0);
  const middle = ask(4096);
  const last = ask(8192);
  for (const request of [first, middle, last]) assert.equal(request.next().done, false);
  interrupt(middle);
  available(group, 2);
  const v = read(group, 48);
  assert.equal(v.getUint8(24), 6);
  assert.equal(v.getBigUint64(32, true), 0n);
  assert.equal(v.getBigUint64(40, true), 4096n);
  task.files.close(v.getInt32(16, true));
  available(group, 1);
  group.drop();
  for (const request of [first, last]) assert.deepEqual(request.next(), { done: true, value: 0 });
});

test('withdrawing a delivered request leaves the next queued event in place', () => {
  const group = new FanotifyGroup(kernel, 0, FAN_CLASS_PRE_CONTENT, 0, false);
  const h = { dir, inode, path: walk(task, '/file'), name: 'file', mask: FAN_PRE_ACCESS };
  const first = group.ask(task, h);
  const next = group.ask(task, h);
  assert.equal(first.next().done, false);
  assert.equal(next.next().done, false);
  const v = read(group, 24);
  task.files.close(v.getInt32(16, true));
  interrupt(first);
  available(group, 1);
  interrupt(next);
  available(group, 0);
  group.drop();
});
