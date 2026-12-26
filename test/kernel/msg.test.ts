import assert from 'node:assert/strict';
import { test } from 'node:test';
import { PAGE_SIZE } from '../../src/cpu/layout.ts';
import { nodeHost } from '../../src/host/node.ts';
import { createKernel, memoryRoot, startInit } from '../../src/kernel/boot.ts';
import { E2BIG, EAGAIN, ENOMSG } from '../../src/kernel/errno.ts';
import { msgctl, msgget, msgsnd } from '../../src/kernel/ipc/msg.ts';
import { IPC_NOWAIT, IPC_STAT } from '../../src/kernel/ipc/table.ts';
import { NR } from '../../src/kernel/nr.ts';
import { settle } from '../../src/kernel/wait.ts';
import { PROT_READ, PROT_WRITE } from '../../src/mm/vma.ts';

const MSG_NOERROR = 0o10000;
const MSG_EXCEPT = 0o20000;
const MSG_COPY = 0o40000;

function setup(maxBytes = 16384) {
  const kernel = createKernel({ host: nodeHost(), memoryMB: 64, interpretOnly: true });
  const t = startInit(kernel, memoryRoot(kernel), { mounts: false });
  const at = 0x10000;
  t.space!.map({ start: at, length: PAGE_SIZE, prot: PROT_READ | PROT_WRITE });
  t.ns.ipc.msgMnb = maxBytes;
  const id = msgget(t, 0, 0o600);
  function send(type: bigint, value: number, flags = IPC_NOWAIT) {
    t.mem.writeU64(at, type);
    t.mem.writeU32(at + 8, value);
    return msgsnd(t, id, at, 4, flags);
  }
  function receive(type: bigint, flags = 0, size = 4) {
    t.setX(10, id);
    t.setX(11, at);
    t.setX(12, size);
    t.setX(13, type);
    t.setX(14, flags | IPC_NOWAIT);
    return kernel.dispatch(t, NR.msgrcv);
  }
  function check(type: bigint, value: number) {
    assert.equal(t.mem.readBig(at), type);
    assert.equal(t.mem.readU32(at + 8), value);
  }
  function count(n: number) {
    assert.equal(msgctl(t, id, IPC_STAT, at), 0);
    assert.equal(t.mem.readU64(at + 72), n * 4);
    assert.equal(t.mem.readU64(at + 80), n);
  }
  return { send, receive, check, count };
}

test('msgrcv uses the signed 64-bit selector without rounding adjacent types', () => {
  const q = setup();
  const a = 1n << 53n;
  const max = (1n << 63n) - 1n;
  q.send(a, 1);
  q.send(a + 1n, 2);
  q.send(max, 3);
  assert.equal(q.receive(a + 1n), 4);
  q.check(a + 1n, 2);
  assert.equal(q.receive(max), 4);
  q.check(max, 3);
  assert.equal(q.receive(a + 1n), -ENOMSG);
  assert.equal(q.receive(0n), 4);
  q.check(a, 1);
  q.send(a + 1n, 4);
  assert.equal(q.receive(-a), -ENOMSG);
  assert.equal(q.receive(-(a + 1n)), 4);
  q.check(a + 1n, 4);
  q.send(max, 5);
  assert.equal(q.receive(-(1n << 63n)), 4);
  q.check(max, 5);
  q.count(0);
});

test('selective reads keep FIFO order, copy positions and byte counts across refills', () => {
  const q = setup();
  const pending: { type: bigint; value: number }[] = [];
  let value = 0;
  for (let round = 0; round < 4; round++) {
    while (pending.length < 1024) {
      const type = BigInt((value * 73) % 97 + 1);
      assert.equal(q.send(type, value), 0);
      pending.push({ type, value: value++ });
    }
    for (let i = 0; i < (round === 3 ? 1024 : 721); i++) {
      let index = 0;
      let selector = 0n;
      let flags = 0;
      switch (i % 4) {
        case 1:
          selector = pending[(i * 17) % pending.length]!.type;
          index = pending.findIndex((m) => m.type === selector);
          break;
        case 2:
          selector = -97n;
          index = pending.reduce((best, m, j) => m.type < pending[best]!.type ? j : best, 0);
          break;
        case 3:
          selector = pending[0]!.type;
          flags = MSG_EXCEPT;
          index = pending.findIndex((m) => m.type !== selector);
          if (index < 0) {
            assert.equal(q.receive(selector, flags), -ENOMSG);
            selector = 0n;
            flags = 0;
            index = 0;
          }
      }
      assert.equal(q.receive(selector, flags), 4);
      const m = pending.splice(index, 1)[0]!;
      q.check(m.type, m.value);
      if (i % 101 === 0) {
        for (const j of [0, pending.length - 1, Math.floor(pending.length / 2)]) {
          assert.equal(q.receive(BigInt(j), MSG_COPY), 4);
          q.check(pending[j]!.type, pending[j]!.value);
        }
        assert.equal(q.receive(BigInt(pending.length), MSG_COPY), -ENOMSG);
        q.count(pending.length);
      }
    }
  }
  q.count(0);
  assert.equal(q.receive(-97n), -ENOMSG);
});

test('copies follow appends and removals when a queue switches to typed reads', () => {
  const q = setup();
  for (let i = 0; i < 16; i++) q.send(9n, i);
  assert.equal(q.receive(9n, MSG_EXCEPT), -ENOMSG);
  assert.equal(q.receive(15n, MSG_COPY), 4);
  q.check(9n, 15);
  q.send(4n, 16);
  assert.equal(q.receive(16n, MSG_COPY), 4);
  q.check(4n, 16);
  assert.equal(q.receive(-3n), -ENOMSG);
  assert.equal(q.receive(9n, MSG_EXCEPT), 4);
  q.check(4n, 16);
  q.send(2n, 17);
  assert.equal(q.receive(16n, MSG_COPY), 4);
  q.check(2n, 17);
  assert.equal(q.receive(-9n), 4);
  q.check(2n, 17);
  for (let i = 0; i < 16; i++) {
    assert.equal(q.receive(9n), 4);
    q.check(9n, i);
  }
  q.count(0);
});

test('only a consuming receive releases space for a waiting sender', () => {
  const q = setup(8);
  q.send(7n, 1);
  q.send(3n, 2);
  assert.throws(() => q.send(3n, 3), { errno: EAGAIN });
  const waiting = settle(q.send(3n, 3, 0));
  assert.equal(waiting.next().done, false);
  assert.equal(q.receive(-7n, 0, 1), -E2BIG);
  assert.equal(q.receive(1n, MSG_COPY), 4);
  q.check(3n, 2);
  q.count(2);
  assert.equal(q.receive(-7n, MSG_NOERROR, 1), 1);
  q.count(1);
  assert.deepEqual(waiting.next(), { done: true, value: 0 });
  q.count(2);
  assert.equal(q.receive(3n), 4);
  q.check(3n, 3);
  assert.equal(q.receive(0n), 4);
  q.check(7n, 1);
  q.count(0);
});
