import assert from 'node:assert/strict';
import { test } from 'node:test';
import { PAGE_SIZE } from '../../src/cpu/layout.ts';
import { O_CREAT, O_NONBLOCK, O_RDWR } from '../../src/fs/vfs.ts';
import { nodeHost } from '../../src/host/node.ts';
import { createKernel, memoryRoot, startInit } from '../../src/kernel/boot.ts';
import { EAGAIN, EINVAL } from '../../src/kernel/errno.ts';
import { mqCalls, type QueueFile } from '../../src/kernel/ipc/mqueue.ts';
import { NR } from '../../src/kernel/nr.ts';
import { POLLIN, POLLOUT, settle } from '../../src/kernel/wait.ts';
import { PROT_READ, PROT_WRITE } from '../../src/mm/vma.ts';

function setup(size: number, flags = O_NONBLOCK) {
  const kernel = createKernel({ host: nodeHost(), memoryMB: 64, interpretOnly: true });
  const t = startInit(kernel, memoryRoot(kernel), { mounts: false });
  const at = 0x10000;
  const priorityAt = at + 8;
  const attr = at + 64;
  t.space!.map({ start: at, length: PAGE_SIZE, prot: PROT_READ | PROT_WRITE });
  t.mem.write(at, new TextEncoder().encode('queue\0'));
  t.mem.writeU64(attr + 8, size);
  t.mem.writeU64(attr + 16, 4);
  const fd = mqCalls.mq_open!(t, at, O_CREAT | O_RDWR | flags, 0o600, attr, 0, 0) as number;
  const file = t.files.get(fd) as QueueFile;

  function send(id: number, priority: number) {
    t.mem.writeU32(at, id);
    // On RV64 the caller can sign-extend a 32-bit priority into a register.
    t.setX(10, fd);
    t.setX(11, at);
    t.setX(12, 4);
    t.setX(13, priority);
    t.setX(14, 0);
    return kernel.dispatch(t, NR.mq_timedsend);
  }
  function receive() {
    return mqCalls.mq_timedreceive!(t, fd, at, 4, priorityAt, 0, 0);
  }
  function check(id: number, priority: number) {
    assert.equal(t.mem.readU32(at), id);
    assert.equal(t.mem.readU32(priorityAt), priority);
  }
  function count(n: number) {
    assert.equal(mqCalls.mq_getsetattr!(t, fd, 0, attr, 0, 0, 0), 0);
    assert.equal(t.mem.readU64(attr + 24), n);
    assert.equal(file.inode.bytes, n * 4);
    assert.equal(Boolean(file.poll() & POLLIN), n > 0);
    assert.equal(Boolean(file.poll() & POLLOUT), n < size);
  }
  return { send, receive, check, count };
}

test('mq_timedsend checks the unsigned low 32 bits before queueing a message', () => {
  const q = setup(3);
  for (const priority of [-1, -2147483648, 32768, 0xffffffff]) {
    assert.equal(q.send(99, priority), -EINVAL);
    q.count(0);
  }
  assert.equal(q.send(1, 0), 0);
  assert.equal(q.send(2, 32767), 0);
  assert.equal(q.send(3, 2 ** 32 + 7), 0);
  q.count(3);
  assert.equal(q.send(4, -1), -EINVAL);
  assert.equal(q.send(4, 7), -EAGAIN);
  for (const [id, priority] of [[2, 32767], [3, 7], [1, 0]]) {
    assert.equal(q.receive(), 4);
    q.check(id, priority);
  }
  q.count(0);
});

test('mixed priorities preserve FIFO order across partial drains and refills', () => {
  const q = setup(4096);
  const pending: { id: number; priority: number }[] = [];
  let id = 0;
  for (let round = 0; round < 5; round++) {
    while (pending.length < 4096) {
      const priority = (id * 73) % 127;
      assert.equal(q.send(id, priority), 0);
      pending.push({ id: id++, priority });
    }
    q.count(4096);
    pending.sort((a, b) => b.priority - a.priority);
    for (const m of pending.splice(0, round === 4 ? 4096 : 1731)) {
      assert.equal(q.receive(), 4);
      q.check(m.id, m.priority);
    }
    q.count(pending.length);
  }
  assert.throws(q.receive, { errno: EAGAIN });
});

test('a waiting sender joins the end of its priority when a slot opens', () => {
  const q = setup(2, 0);
  assert.equal(q.send(1, 9), 0);
  assert.equal(q.send(2, 7), 0);
  const sender = settle(q.send(3, 7));
  assert.equal(sender.next().done, false);
  assert.equal(q.receive(), 4);
  q.check(1, 9);
  assert.deepEqual(sender.next(), { done: true, value: 0 });
  q.count(2);
  for (const id of [2, 3]) {
    assert.equal(q.receive(), 4);
    q.check(id, 7);
  }
  q.count(0);
});

test('direct delivery to a waiting receiver leaves the queue empty', () => {
  const q = setup(1, 0);
  const receiver = settle(q.receive());
  assert.equal(receiver.next().done, false);
  assert.equal(q.send(5, 32767), 0);
  q.count(0);
  assert.deepEqual(receiver.next(), { done: true, value: 4 });
  q.check(5, 32767);
});
