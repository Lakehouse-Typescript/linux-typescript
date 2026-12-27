import assert from 'node:assert/strict';
import { test } from 'node:test';
import { PAGE_SIZE } from '../../src/cpu/layout.ts';
import { O_RDWR } from '../../src/fs/vfs.ts';
import { nodeHost } from '../../src/host/node.ts';
import { createKernel, memoryRoot, startInit } from '../../src/kernel/boot.ts';
import { EAGAIN, EFAULT, EINVAL } from '../../src/kernel/errno.ts';
import { SignalFile } from '../../src/kernel/eventfd.ts';
import { KernelBuf, UserBuf } from '../../src/kernel/iobuf.ts';
import { ALL_SIGNALS, lowestSignal, PendingSignals, SI_QUEUE, SI_TIMER, SIGMAX, SIGRTMIN, SIGUSR1, sigBit, sigSet } from '../../src/kernel/signals.ts';
import { POLLIN, POLLRDNORM } from '../../src/kernel/wait.ts';
import { PROT_READ, PROT_WRITE } from '../../src/mm/vma.ts';

test('taking a signal by number preserves arrival order for peeks and timer identity', () => {
  const q = new PendingSignals();
  const a = { signo: SIGMAX, code: SI_TIMER };
  const b = { signo: SIGUSR1, code: SI_TIMER };
  const c = { signo: SIGRTMIN, code: SI_QUEUE };
  const d = { ...a };
  for (const item of [a, b, c, d]) assert.ok(q.add(item));
  const duplicate = { ...b };
  assert.equal(q.add(duplicate), false);
  assert.equal(q.has(duplicate), false);
  assert.ok(q.has(a) && q.has(b) && q.has(d));
  assert.equal(q.peek(3), d);
  assert.equal(q.take(SIGUSR1), b);
  assert.equal(q.peek(1), c);
  assert.equal(q.take(SIGMAX), a);
  assert.equal(q.has(a), false);
  assert.equal(q.peek(0), c);
  assert.equal(q.peek(1), d);
  assert.equal(q.peek(2), undefined);
  assert.equal(q.set, sigSet(SIGRTMIN, SIGMAX));
  q.add(b);
  q.drop(sigSet(SIGMAX, SIGUSR1));
  assert.equal(q.peek(0), c);
  assert.equal(q.count, 1);
  assert.equal(q.set, sigBit(SIGRTMIN));
  q.clear();
  assert.equal(q.count, 0);
  assert.equal(q.peek(0), undefined);
  assert.equal(q.set, 0n);
  assert.ok(q.add(b));
  assert.equal(q.take(SIGUSR1), b);
});

test('real-time signals drain by number and then in arrival order', () => {
  const q = new PendingSignals();
  const input = Array.from({ length: 4096 }, (_, i) => ({
    signo: SIGMAX - i % (SIGMAX - SIGRTMIN + 1), code: SI_QUEUE, value: BigInt(i),
  }));
  for (const info of input) q.add(info);
  for (const info of input.sort((a, b) => a.signo - b.signo)) assert.equal(q.take(lowestSignal(q.set)), info);
  assert.equal(q.set, 0n);
  assert.equal(q.count, 0);
});

const addr = 0x10000;

function reader() {
  const kernel = createKernel({ host: nodeHost(), memoryMB: 64, interpretOnly: true });
  const task = startInit(kernel, memoryRoot(kernel), { mounts: false });
  task.space!.map({ start: addr, length: PAGE_SIZE, prot: PROT_READ | PROT_WRITE });
  return task;
}

test('signalfd counts only complete records and stops after the first failed copy', () => {
  const task = reader();
  const file = new SignalFile(task.kernel, sigBit(34), O_RDWR);
  const record = 128;
  for (let accessible = 0; accessible <= 3 * record; accessible++) {
    for (const value of [1n, 2n, 3n]) task.pending.add({ signo: 34, code: SI_QUEUE, value });
    const buf = new UserBuf(task.mem, [{ addr, length: accessible }, { addr: 0, length: 3 * record - accessible }]);
    const complete = Math.floor(accessible / record);
    if (complete === 0) assert.throws(() => file.read(task, buf, 0, true), { errno: EFAULT });
    else assert.equal(file.read(task, buf, 0, true), complete * record);
    for (let i = 0; i < complete; i++) assert.equal(task.mem.readBig(addr + i * record + 48), BigInt(i + 1));
    const remaining = Math.max(0, 2 - complete);
    assert.equal(task.pending.count, remaining);
    assert.equal(file.poll(task), remaining ? POLLIN | POLLRDNORM : 0);
    if (remaining) {
      const retry = UserBuf.of(task.mem, addr, 3 * record);
      assert.equal(file.read(task, retry, 0, true), remaining * record);
      for (let i = 0; i < remaining; i++) assert.equal(task.mem.readBig(addr + i * record + 48), BigInt(complete + i + 2));
    }
  }
  file.drop();
});

test('signalfd prefers thread signals and clears timer fields before the next record', () => {
  const task = reader();
  const file = new SignalFile(task.kernel, ALL_SIGNALS, O_RDWR);
  task.process.pending.add({ signo: SIGUSR1, code: SI_QUEUE });
  task.pending.add({ signo: SIGMAX, code: SI_TIMER, timerId: 17, value: 42n, onDequeue: (info) => { info.overrun = 3; } });
  assert.throws(() => file.read(task, new KernelBuf(new Uint8Array(127)), 0, true), { errno: EINVAL });
  const buf = new KernelBuf(new Uint8Array(256));
  assert.equal(file.read(task, buf, 0, true), 256);
  const view = new DataView(buf.bytes.buffer);
  assert.equal(view.getUint32(0, true), SIGMAX);
  assert.equal(view.getUint32(24, true), 17);
  assert.equal(view.getUint32(32, true), 3);
  assert.equal(view.getBigUint64(48, true), 42n);
  assert.equal(view.getUint32(128, true), SIGUSR1);
  assert.ok(buf.bytes.subarray(128 + 12).every((byte) => byte === 0));
  assert.throws(() => file.read(task, UserBuf.of(task.mem, addr, 128), 0, true), { errno: EAGAIN });
  file.drop();
});
