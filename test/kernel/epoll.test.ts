import assert from 'node:assert/strict';
import { test } from 'node:test';
import { PAGE_SIZE } from '../../src/cpu/layout.ts';
import { makePipe } from '../../src/fs/pipe.ts';
import { O_RDWR } from '../../src/fs/vfs.ts';
import type { OpenFile } from '../../src/fs/vfs.ts';
import { nodeHost } from '../../src/host/node.ts';
import { createKernel, memoryRoot, startInit } from '../../src/kernel/boot.ts';
import { EpollFile, EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLL_CTL_MOD } from '../../src/kernel/epoll.ts';
import { EFAULT } from '../../src/kernel/errno.ts';
import { EventFile } from '../../src/kernel/eventfd.ts';
import { KernelBuf } from '../../src/kernel/iobuf.ts';
import { POLLERR, POLLHUP, POLLIN, POLLRDNORM } from '../../src/kernel/wait.ts';
import { PROT_READ, PROT_WRITE } from '../../src/mm/vma.ts';

const EPOLLONESHOT = 1 << 30;
const EPOLLET = 1 << 31;
const kernel = createKernel({ host: nodeHost(), memoryMB: 64, interpretOnly: true });
const task = startInit(kernel, memoryRoot(kernel), { mounts: false });
const addr = 0x10000;
task.space!.map({ start: addr, length: PAGE_SIZE, prot: PROT_READ | PROT_WRITE });

function add(ep: EpollFile, fd: number, file: OpenFile, events = POLLIN): void {
  assert.equal(ep.control(task, EPOLL_CTL_ADD, fd, file, { events, data: BigInt(fd) }), null);
}

function wait(ep: EpollFile, max = 8, at = addr, mask = POLLIN): bigint[] {
  const result = ep.wait(task, at, max, 0).next();
  assert.ok(result.done);
  return Array.from({ length: result.value }, (_, i) => {
    assert.equal(task.mem.readU32(at + 16 * i), mask);
    return task.mem.readBig(at + 16 * i + 8);
  });
}

test('polling an epoll file leaves the next event in place, even through another epoll file', () => {
  const ep = new EpollFile(kernel, O_RDWR);
  const outer = new EpollFile(kernel, O_RDWR);
  const files = Array.from({ length: 4 }, () => new EventFile(kernel, 1, false, O_RDWR));
  files.forEach((file, i) => add(ep, i, file));
  add(outer, 9, ep);
  assert.deepEqual(wait(outer), [9n]);
  assert.equal(ep.poll(task), POLLIN | POLLRDNORM);
  assert.deepEqual(wait(ep, 1), [0n]);
  assert.deepEqual(wait(ep, 2), [1n, 2n]);
  assert.deepEqual(wait(ep), [3n, 0n, 1n, 2n]);
  ep.drop();
  assert.deepEqual(wait(outer), []);
  outer.drop();
  for (const file of files) file.drop();
});

test('a failed copy keeps the first unsent event ahead of delivered level-triggered events', () => {
  const ep = new EpollFile(kernel, O_RDWR);
  assert.deepEqual(wait(ep, 1, 0), []);
  const files = Array.from({ length: 3 }, () => new EventFile(kernel, 1, false, O_RDWR));
  add(ep, 0, files[0]!);
  add(ep, 1, files[1]!, POLLIN | EPOLLONESHOT);
  add(ep, 2, files[2]!, POLLIN | EPOLLET);
  assert.throws(() => ep.wait(task, 0, 3, 0).next(), { errno: EFAULT });
  assert.throws(() => ep.wait(task, addr + PAGE_SIZE, 3, 0).next(), { errno: EFAULT });
  assert.deepEqual(wait(ep, 3, addr + PAGE_SIZE - 16), [0n]);
  assert.deepEqual(wait(ep), [1n, 2n, 0n]);
  assert.deepEqual(wait(ep), [0n]);
  ep.drop();
  for (const file of files) file.drop();
});

test('hangups and errors are implicit even with no requested events, until one-shot delivery', () => {
  const ep = new EpollFile(kernel, O_RDWR);
  const { pipeFs, pipes } = kernel.filesystems;
  const [reader, writer] = makePipe(task, pipeFs, pipes, 0);
  add(ep, 1, reader, EPOLLONESHOT);
  assert.deepEqual(wait(ep), []);
  writer.drop();
  assert.deepEqual(wait(ep, 1, addr, POLLHUP), [1n]);
  assert.deepEqual(wait(ep), []);
  const data = 0xfedcba9876543210n;
  ep.control(task, EPOLL_CTL_MOD, 1, reader, { events: 0, data });
  assert.deepEqual(wait(ep, 2, addr, POLLHUP), [data]);
  assert.deepEqual(wait(ep, 2, addr, POLLHUP), [data]);
  reader.drop();
  const [r, w] = makePipe(task, pipeFs, pipes, 0);
  r.drop();
  add(ep, 2, w, 0);
  assert.deepEqual(wait(ep, 1, addr, POLLERR), [2n]);
  w.drop();
  ep.drop();
});

test('deletion, last close and stale readiness leave the other events in order', () => {
  const ep = new EpollFile(kernel, O_RDWR);
  const files = Array.from({ length: 6 }, () => new EventFile(kernel, 1, false, O_RDWR));
  files.forEach((file, i) => add(ep, i, file, POLLIN | EPOLLET));
  ep.control(task, EPOLL_CTL_DEL, 0, files[0]!, null);
  files[2]!.drop();
  ep.control(task, EPOLL_CTL_DEL, 5, files[5]!, null);
  files[1]!.read(task, new KernelBuf(new Uint8Array(8)), 0, true);
  files[3]!.signal();
  add(ep, 0, files[0]!, POLLIN | EPOLLET);
  assert.deepEqual(wait(ep), [3n, 4n, 0n]);
  assert.equal(ep.poll(task), 0);
  files[3]!.signal();
  files[1]!.signal();
  assert.deepEqual(wait(ep), [3n, 1n]);
  assert.deepEqual(wait(ep), []);
  ep.drop();
  for (const [i, file] of files.entries()) if (i !== 2) file.drop();
});

test('a late readiness reply cannot restore a removed interest', () => {
  class Delayed extends EventFile {
    override *askReady(): Generator<undefined, void, undefined> {
      yield;
    }
  }
  const ep = new EpollFile(kernel, O_RDWR);
  const file = new Delayed(kernel, 1, false, O_RDWR);
  const check = ep.control(task, EPOLL_CTL_ADD, 3, file, { events: POLLIN, data: 7n })!;
  assert.equal(check.next().done, false);
  ep.control(task, EPOLL_CTL_DEL, 3, file, null);
  const replacement = new EventFile(kernel, 1, false, O_RDWR);
  add(ep, 3, replacement);
  assert.ok(check.next().done);
  assert.deepEqual(wait(ep), [3n]);
  file.drop();
  replacement.drop();
  ep.drop();
});
