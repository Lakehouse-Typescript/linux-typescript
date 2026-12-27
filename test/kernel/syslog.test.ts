import assert from 'node:assert/strict';
import { test } from 'node:test';
import { O_NONBLOCK, SEEK_DATA, SEEK_END, SEEK_SET } from '../../src/fs/vfs.ts';
import { nodeHost } from '../../src/host/node.ts';
import { createKernel, memoryRoot, startInit } from '../../src/kernel/boot.ts';
import { EAGAIN, EFAULT, EPIPE } from '../../src/kernel/errno.ts';
import { KernelBuf } from '../../src/kernel/iobuf.ts';
import { NR } from '../../src/kernel/nr.ts';
import { isBlocking, POLLERR, POLLIN } from '../../src/kernel/wait.ts';
import type { Maybe } from '../../src/kernel/wait.ts';
import { fromBytes } from '../../src/lib/bytes.ts';
import { PROT_READ, PROT_WRITE } from '../../src/mm/vma.ts';

const base = 0x10000;
const room = 1 << 20;
const end = base + room;

function now<T>(call: Maybe<T>): T {
  if (!isBlocking(call)) return call;
  const result = call.next();
  assert.ok(result.done);
  return result.value;
}

function setup() {
  const host = nodeHost();
  let clock = 0;
  host.steady = () => clock;
  const kernel = createKernel({ host, memoryMB: 64, interpretOnly: true });
  const task = startInit(kernel, memoryRoot(kernel), {});
  task.space!.map({ start: base, length: room, prot: PROT_READ | PROT_WRITE });
  const syslog = (type: number, length = room, addr = base) => now(kernel.syscalls[NR.syslog]!(task, type, addr, length, 0, 0, 0));
  const read = (type: number, length = room) => fromBytes(task.mem.read(base, syslog(type, length)));
  const open = (name: string) => now(kernel.files.open(task, name, O_NONBLOCK, 0));
  syslog(2);
  syslog(5);
  clock = 123456789;
  return { kernel, task, syslog, read, open };
}

test('syslog and /proc/kmsg share the unread bytes, including a partial first line', () => {
  const { kernel, task, syslog, read, open } = setup();
  const proc = open('/proc/kmsg');
  const buf = new KernelBuf(new Uint8Array(5));
  assert.equal(proc.poll(task), 0);
  assert.equal(now(proc.read(task, buf, 0, false)), -EAGAIN);
  kernel.log(6, 'hello\xff', 14);
  const line = '<118>[123456.789000] hello\xff\n';
  assert.equal(read(2, 0), '');
  assert.equal(syslog(9), line.length);
  assert.equal(read(2, 1), '<');
  assert.equal(now(proc.read(task, buf, 0, false)), 5);
  assert.equal(fromBytes(buf.bytes), line.slice(1, 6));
  assert.ok(proc.poll(task) & POLLIN);
  assert.equal(syslog(9), line.length - 6);
  assert.equal(read(4), line);
  assert.equal(read(3), '');
  for (let i = 6; i < line.length; i++) {
    assert.equal(read(2, 1), line[i]);
    assert.equal(syslog(9), line.length - i - 1);
  }
  assert.equal(proc.poll(task), 0);
  proc.drop();
});

test('syslog consumes only the bytes copied before a bad page', () => {
  const { kernel, task, syslog, read } = setup();
  kernel.log(6, 'first');
  const first = read(3);
  kernel.log(6, 'second');
  const all = read(3);
  for (const n of [1, first.length, all.length - 1]) {
    if (n !== 1) {
      kernel.log(6, 'first');
      kernel.log(6, 'second');
    }
    assert.throws(() => syslog(2, room, end), { errno: EFAULT });
    assert.equal(syslog(9), all.length);
    assert.equal(syslog(2, room, end - n), n);
    assert.equal(fromBytes(task.mem.read(end - n, n)), all.slice(0, n));
    assert.equal(syslog(9), all.length - n);
    assert.equal(read(2), all.slice(n));
  }
});

test('snapshots keep the newest complete lines and a failed read-clear preserves them', () => {
  const { kernel, syslog, read } = setup();
  kernel.log(6, 'first');
  const first = read(3);
  kernel.log(6, 'second');
  const all = read(3);
  const last = all.slice(first.length);
  assert.equal(read(4, 0), '');
  assert.equal(read(3, last.length - 1), '');
  assert.equal(read(3, last.length), last);
  assert.equal(read(3, all.length - 1), last);
  assert.throws(() => syslog(4, room, end - all.length + 1), { errno: EFAULT });
  assert.equal(read(3), all);
  assert.equal(read(4, last.length), last);
  assert.equal(read(3), '');
  assert.equal(read(2, first.length + 1), first);
  assert.equal(read(2), last);
});

test('wrap discards a partial line and keeps independent /dev/kmsg readers in sequence', () => {
  const { kernel, task, syslog, read, open } = setup();
  const dev = open('/dev/kmsg');
  const next = () => {
    const buf = new KernelBuf(new Uint8Array(128));
    return fromBytes(buf.bytes, 0, now(dev.read(task, buf, 0, true)));
  };
  dev.seek(task, 0, SEEK_END);
  kernel.log(6, 'old');
  assert.equal(read(2, 3), '<6>');
  for (let i = 0; i < 4096; i++) kernel.log(6, String(i));
  assert.ok(dev.poll(task) & POLLERR);
  assert.throws(next, { errno: EPIPE });
  assert.match(next(), /;0\n$/);
  assert.match(next(), /;1\n$/);
  const all = Array.from({ length: 4096 }, (_, i) => `<6>[123456.789000] ${i}\n`).join('');
  assert.equal(syslog(9), all.length);
  assert.throws(() => syslog(4, room, end - 65536), { errno: EFAULT });
  assert.equal(read(3), all);
  assert.equal(read(2), all);
  syslog(5);
  kernel.log(6, 'new');
  dev.seek(task, 0, SEEK_DATA);
  assert.match(next(), /;new\n$/);
  assert.equal(dev.poll(task), 0);
  dev.seek(task, 0, SEEK_SET);
  assert.match(next(), /;1\n$/);
  assert.equal(read(2), read(3));
  dev.drop();
});
