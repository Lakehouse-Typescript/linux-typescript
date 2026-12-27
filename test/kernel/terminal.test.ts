import assert from 'node:assert/strict';
import { test } from 'node:test';
import { PAGE_SIZE } from '../../src/cpu/layout.ts';
import { walk } from '../../src/fs/walk.ts';
import { nodeHost } from '../../src/host/node.ts';
import { createKernel, memoryRoot, startInit } from '../../src/kernel/boot.ts';
import { EFAULT } from '../../src/kernel/errno.ts';
import { KernelBuf, UserBuf } from '../../src/kernel/iobuf.ts';
import { PROT_READ, PROT_WRITE } from '../../src/mm/vma.ts';
import { DevPts } from '../../src/tty/pty.ts';
import { inside, online } from '../library/support.ts';
import { Puppet } from '../support/puppet.ts';

const [ioctl, openat, close, read, write, setuid] = [29, 56, 57, 63, 64, 146];
const [AT_FDCWD, O_RDWR, O_NOCTTY, O_NONBLOCK] = [-100, 2, 0o400, 0o4000];
const [TCGETS, TCSETS, TCFLSH, TIOCGPTN, TIOCSPTLCK, TIOCVHANGUP, TCXONC] = [0x5401, 0x5402, 0x540b, 0x80045430, 0x40045431, 0x5437, 0x540a];
const TIOCSLCKTRMIOS = 0x5457;
const [EPERM, EIO, EAGAIN] = [-1, -5, -11];
const ECHO = 8;
const options = { skip: !(await online()) && 'Docker Hub cannot be reached' };

test('a short terminal read leaves exactly the unread bytes, even across writes', (t) => {
  const kernel = createKernel({ host: nodeHost(), memoryMB: 64, interpretOnly: true });
  t.after(() => kernel.halt());
  const task = startInit(kernel, memoryRoot(kernel));
  const { sb } = walk(task, '/dev/pts').mount;
  assert.ok(sb instanceof DevPts);
  const pty = sb.open(task);
  const capacity = pty.room();
  const start = 0x10000;
  task.space!.map({ start, length: PAGE_SIZE, prot: PROT_READ | PROT_WRITE });
  const end = start + PAGE_SIZE;
  const data = Uint8Array.of(1, 2, 3, 4, 5, 6);
  for (const n of [2, 3, 4]) {
    pty.output(data.subarray(0, 3));
    pty.output(data.subarray(3));
    assert.throws(() => pty.pull(UserBuf.of(task.mem, end, 6)), { errno: EFAULT });
    assert.equal(pty.waiting, 6);
    assert.equal(pty.pull(UserBuf.of(task.mem, end - n, 6)), n);
    assert.deepEqual(task.mem.read(end - n, n), data.subarray(0, n));
    assert.equal(pty.waiting, 6 - n);
    const rest = new KernelBuf(new Uint8Array(6 - n));
    assert.equal(pty.pull(rest), 6 - n);
    assert.deepEqual(rest.bytes, data.subarray(n));
    assert.equal(pty.waiting, 0);
    assert.equal(pty.room(), capacity);
  }
});

/** Both sides of a new terminal. The answers are those of a real 6.18 system. */
class Pair {
  readonly puppet: Puppet;
  readonly master: number;
  private readonly name: string;
  constructor(puppet: Puppet, master: number, name: string) {
    this.puppet = puppet;
    this.master = master;
    this.name = name;
  }
  static async make(puppet: Puppet): Promise<Pair> {
    const master = await puppet.call(openat, [AT_FDCWD, '/dev/ptmx', O_RDWR | O_NOCTTY | O_NONBLOCK, 0]);
    await puppet.call(ioctl, [master, TIOCSPTLCK, new Uint8Array(4)]);
    const number = new Uint8Array(4);
    await puppet.call(ioctl, [master, TIOCGPTN, number]);
    return new Pair(puppet, master, `/dev/pts/${number[0]}`);
  }
  open(): Promise<number> {
    return this.puppet.call(openat, [AT_FDCWD, this.name, O_RDWR | O_NOCTTY | O_NONBLOCK, 0]);
  }
  async read(fd: number): Promise<string | number> {
    const into = new Uint8Array(5000);
    const n = await this.puppet.call(read, [fd, into, into.length]);
    return n < 0 ? n : new TextDecoder().decode(into.subarray(0, n));
  }
  write(fd: number, text: string): Promise<number> {
    const b = new TextEncoder().encode(text);
    return this.puppet.call(write, [fd, b, b.length]);
  }
  /** The local flags, after changing them. */
  async local(fd: number, clear = 0): Promise<number> {
    const b = new Uint8Array(36);
    if ((await this.puppet.call(ioctl, [fd, TCGETS, b])) !== 0) return -1;
    b[12] = b[12]! & ~clear;
    if (clear) await this.puppet.call(ioctl, [fd, TCSETS, b]);
    return b[12]!;
  }
}

test('a terminal works again after a hangup', options, async (t) => {
  const { linux } = await inside();
  t.after(() => linux.shutdown());
  const puppet = await Puppet.start(linux);
  const p = await Pair.make(puppet);
  const old = await p.open();
  await p.local(old, ECHO);
  await p.write(p.master, 'unread\n');
  await p.write(old, 'seen');
  assert.equal(await puppet.call(ioctl, [old, TIOCVHANGUP, 0]), 0);
  assert.deepEqual([await p.read(old), await p.write(old, 'x'), await p.local(old)], ['', EIO, -1]);
  assert.deepEqual([await p.read(p.master), await p.read(p.master)], ['seen', EAGAIN]);

  const fresh = await p.open();
  assert.equal((await p.local(fresh)) & ECHO, ECHO, 'the settings of a new terminal');
  assert.equal(await p.read(fresh), EAGAIN);
  await p.write(p.master, 'line\n');
  assert.deepEqual([await p.read(fresh), await p.read(p.master)], ['line\n', 'line\r\n']);

  // The other side sees the end only when the dead files are closed too.
  await puppet.call(close, [fresh]);
  assert.equal(await p.read(p.master), EAGAIN);
  await puppet.call(close, [old]);
  assert.equal(await p.read(p.master), EIO);
  await puppet.end();
});

test('echo waits while output is stopped, and input for a reader', options, async (t) => {
  const { linux } = await inside();
  t.after(() => linux.shutdown());
  const puppet = await Puppet.start(linux);
  const p = await Pair.make(puppet);
  const fd = await p.open();
  await p.write(p.master, '\x13abc\n');
  assert.deepEqual([await p.read(p.master), await p.read(fd), await p.write(fd, 'out')], [EAGAIN, 'abc\n', EAGAIN]);
  await p.write(p.master, '\x11');
  assert.equal(await p.read(p.master), 'abc\r\n');

  await p.local(fd, ECHO);
  assert.equal(await p.write(p.master, 'line\n'.repeat(3000)), 15000);
  let lines = 0;
  while ((await p.read(fd)) === 'line\n') lines++;
  assert.equal(lines, 3000);
  await p.write(p.master, 'line\n'.repeat(3000));
  await puppet.call(ioctl, [fd, TCFLSH, 0]);
  assert.equal(await p.read(fd), EAGAIN);
  await p.write(fd, 'left');
  await puppet.call(ioctl, [p.master, TCFLSH, 0]);
  assert.equal(await p.read(p.master), EAGAIN);
  await puppet.call(ioctl, [fd, TCXONC, 1]);
  await puppet.end();
});

test('locked settings stay as they are', options, async (t) => {
  const { linux } = await inside();
  t.after(() => linux.shutdown());
  const puppet = await Puppet.start(linux);
  const p = await Pair.make(puppet);
  const fd = await p.open();
  const locks = new Uint8Array(36);
  new DataView(locks.buffer).setUint32(12, ECHO, true);
  locks[17] = 1;
  assert.equal(await puppet.call(ioctl, [fd, TIOCSLCKTRMIOS, locks]), 0);
  const wanted = new Uint8Array(36);
  await puppet.call(ioctl, [fd, TCGETS, wanted]);
  const before = wanted.slice();
  wanted.fill(0, 12, 19);
  await puppet.call(ioctl, [fd, TCSETS, wanted]);
  const now = new Uint8Array(36);
  await puppet.call(ioctl, [fd, TCGETS, now]);
  assert.deepEqual([new DataView(now.buffer).getUint32(12, true), now[17], now[18]], [ECHO, before[17], 0]);
  await puppet.call(setuid, [1000]);
  assert.equal(await puppet.call(ioctl, [fd, TIOCSLCKTRMIOS, new Uint8Array(36)]), EPERM);
  await puppet.end();
});
