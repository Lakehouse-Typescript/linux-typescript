import assert from 'node:assert/strict';
import { test } from 'node:test';
import { PAGE_SIZE } from '../../src/cpu/layout.ts';
import { FIONREAD } from '../../src/fs/pipe.ts';
import { F_SEAL_WRITE } from '../../src/fs/tmpfs.ts';
import { O_DIRECT, O_NONBLOCK } from '../../src/fs/vfs.ts';
import { nodeHost } from '../../src/host/node.ts';
import { createKernel, memoryRoot, startInit } from '../../src/kernel/boot.ts';
import { EAGAIN, EFAULT, EINVAL, EPERM, Errno } from '../../src/kernel/errno.ts';
import { RLIMIT_FSIZE } from '../../src/kernel/limits.ts';
import { NR } from '../../src/kernel/nr.ts';
import type { SyscallName } from '../../src/kernel/nr.ts';
import { sigBit, SIGPIPE } from '../../src/kernel/signals.ts';
import { settle } from '../../src/kernel/wait.ts';
import { PROT_READ, PROT_WRITE } from '../../src/mm/vma.ts';
import { AF_UNIX, MSG_DONTWAIT, SO_SNDBUF, SOCK_STREAM, SOL_SOCKET } from '../../src/net/constants.ts';

const base = 0x10000;
const data = base + PAGE_SIZE;
const out = data + 2 * PAGE_SIZE;
const F_SETPIPE_SZ = 1031;
const F_ADD_SEALS = 1033;

function setup() {
  const kernel = createKernel({ host: nodeHost(), memoryMB: 64, interpretOnly: true });
  const t = startInit(kernel, memoryRoot(kernel), { mounts: false });
  t.space!.map({ start: base, length: 5 * PAGE_SIZE, prot: PROT_READ | PROT_WRITE });
  const { mem } = t;
  function* start(name: SyscallName, a = 0, b = 0, c = 0, d = 0, e = 0, f = 0) {
    try {
      return yield* settle(kernel.syscalls[NR[name]]!(t, a, b, c, d, e, f));
    } catch (error) {
      if (error instanceof Errno) return -error.errno;
      throw error;
    }
  }
  function call(name: SyscallName, ...args: number[]): number {
    const step = start(name, ...args).next();
    assert.ok(step.done, name + ' blocked');
    return step.value;
  }
  function pipe(flags = O_NONBLOCK): [number, number] {
    assert.equal(call('pipe2', base, flags), 0);
    return [mem.readU32(base), mem.readU32(base + 4)];
  }
  function file(seal = false): number {
    const fd = call('memfd_create', base + 16, 2);
    assert.ok(fd >= 0);
    if (seal) assert.equal(call('fcntl', fd, F_ADD_SEALS, F_SEAL_WRITE), 0);
    return fd;
  }
  function write(fd: number, text: string): void {
    mem.write(data, Buffer.from(text));
    assert.equal(call('write', fd, data, text.length), text.length);
  }
  function read(fd: number, n = PAGE_SIZE): string {
    const got = call('read', fd, out, n);
    assert.ok(got >= 0);
    return Buffer.from(mem.read(out, got)).toString();
  }
  function size(fd: number): number {
    assert.equal(call('ioctl', fd, FIONREAD, base + 8), 0);
    return mem.readU32(base + 8);
  }
  return { t, mem, start, call, pipe, file, read, write, size };
}

test('a failed splice preserves packets, including the tail discarded by a short read', () => {
  const { call, pipe, file, write, read, size } = setup();
  const [r, w] = pipe(O_DIRECT | O_NONBLOCK);
  const sealed = file(true);
  write(w, 'one');
  write(w, 'two');
  for (const n of [2, 6]) {
    assert.equal(call('splice', r, 0, sealed, 0, n), -EPERM);
    assert.equal(size(r), 6);
  }
  assert.equal(read(r, 1), 'o');
  assert.equal(size(r), 3);
  assert.equal(read(r), 'two');
  assert.equal(size(r), 0);
});

test('a failed splice of part of a page leaves the original room for writes', () => {
  const { call, pipe, file, write, read } = setup();
  const [r, w] = pipe();
  write(w, 'hello');
  assert.equal(call('splice', r, 0, file(true), 0, 2), -EPERM);
  assert.equal(call('fcntl', w, F_SETPIPE_SZ, PAGE_SIZE), PAGE_SIZE);
  write(w, '!');
  assert.equal(read(r), 'hello!');
});

test('a short splice advances only the accepted prefix and the explicit offset', () => {
  const { t, mem, call, pipe, file, write, read, size } = setup();
  const [r, w] = pipe(O_DIRECT);
  const sink = file();
  write(w, 'one');
  write(w, 'two');
  const offset = base + 32;
  mem.writeU64(offset, 1);
  t.process.limits[RLIMIT_FSIZE]!.soft = 3;
  assert.equal(call('splice', r, 0, sink, offset, 6), 2);
  assert.equal(mem.readU64(offset), 3);
  assert.equal(read(sink), '\0on');
  assert.equal(size(r), 4);
  assert.equal(read(r), 'e');
  assert.equal(read(r), 'two');
});

test('a read-only offset neither masks a failed splice nor keeps the files open', () => {
  const { t, call, pipe, file, write, read, size } = setup();
  const offset = base + 5 * PAGE_SIZE;
  t.space!.map({ start: offset, length: PAGE_SIZE, prot: PROT_READ });
  const [r, w] = pipe();
  const sealed = file(true);
  const dest = file();
  write(w, 'abc');
  assert.equal(call('splice', r, 0, sealed, offset, 3), -EPERM);
  assert.equal(size(r), 3);
  assert.equal(call('splice', r, 0, dest, offset, 3), -EFAULT);
  assert.equal(size(r), 0);
  assert.equal(read(dest), 'abc');
  assert.equal(call('splice', dest, offset, w, 0, 3), -EFAULT);
  assert.equal(read(r), 'abc');
  assert.equal(call('close', w), 0);
  assert.equal(call('splice', r, 0, dest, offset, 3), -EFAULT);
  for (const fd of [r, sealed, dest]) assert.equal(t.files.get(fd).useCount, 1);
});

test('vmsplice keeps its page through a failed transfer and a partial tee', () => {
  const { t, mem, call, pipe, file, read, size } = setup();
  const [r, w] = pipe();
  const [copy, dest] = pipe();
  const vec = base + 32;
  mem.write(data, Buffer.from('hello'));
  const frame = t.space!.frameAt(data);
  const { uses } = t.kernel.phys;
  const before = uses[frame]!;
  mem.writeU64(vec, data);
  mem.writeU64(vec + 8, 5);
  assert.equal(call('vmsplice', w, vec, 1), 5);
  assert.equal(call('splice', r, 0, file(true), 0, 3), -EPERM);
  assert.equal(call('tee', r, dest, 4), 4);
  assert.equal(uses[frame], before + 2);
  mem.write(data, Buffer.from('HELLO'));
  assert.equal(size(copy), 4);
  assert.equal(read(copy), 'HELL');
  assert.equal(uses[frame], before + 1);
  assert.equal(read(r), 'HELLO');
  assert.equal(uses[frame], before);
});

test('file pages stay live across an unaligned splice and a rejected write', () => {
  const { call, pipe, file, mem, write, read, size } = setup();
  const [r, w] = pipe();
  const source = file();
  const dest = file();
  write(source, 'a'.repeat(PAGE_SIZE) + 'tail');
  const offset = base + 32;
  mem.writeU64(offset, PAGE_SIZE - 2);
  assert.equal(call('splice', source, offset, w, 0, 6), 6);
  assert.equal(call('splice', r, 0, file(true), 0, 5), -EPERM);
  mem.write(data, Buffer.from('ABCDEF'));
  assert.equal(call('pwrite64', source, data, 6, PAGE_SIZE - 2), 6);
  mem.writeU64(offset, PAGE_SIZE - 1);
  assert.equal(call('splice', r, 0, dest, offset, 5), 5);
  assert.equal(mem.readU64(offset), PAGE_SIZE + 4);
  assert.equal(call('lseek', dest, PAGE_SIZE - 1, 0), PAGE_SIZE - 1);
  assert.equal(read(dest), 'ABCDE');
  assert.equal(size(r), 1);
  assert.equal(read(r), 'F');
});

test('a splice that waits for data can take the whole burst, then sees EOF', () => {
  const { call, pipe, file, write, read, start } = setup();
  const [r, w] = pipe(0);
  const sink = file();
  assert.equal(call('splice', r, 0, sink, 0, PAGE_SIZE, 2), -EAGAIN);
  const waiting = start('splice', r, 0, sink, 0, 2 * PAGE_SIZE);
  assert.equal(waiting.next().done, false);
  const text = 'a'.repeat(PAGE_SIZE) + 'tail';
  write(w, text);
  assert.deepEqual(waiting.next(), { done: true, value: text.length });
  assert.equal(call('close', w), 0);
  assert.equal(call('splice', r, 0, sink, 0, PAGE_SIZE), 0);
  assert.equal(call('lseek', sink, 0, 0), 0);
  assert.equal(read(sink, text.length), text);
});

for (const cancel of [false, true]) {
  test(`a reader waits until a blocked socket splice ${cancel ? 'is cancelled' : 'finishes'}`, () => {
    const { mem, call, pipe, write, read, start } = setup();
    const [r, w] = pipe(0);
    assert.equal(call('socketpair', AF_UNIX, SOCK_STREAM, 0, base), 0);
    const sock = mem.readI32(base);
    const peer = mem.readI32(base + 4);
    mem.writeU32(base, PAGE_SIZE);
    assert.equal(call('setsockopt', sock, SOL_SOCKET, SO_SNDBUF, base, 4), 0);
    const filled = call('sendto', sock, data, 2 * PAGE_SIZE, MSG_DONTWAIT);
    assert.ok(filled > 0);
    assert.equal(call('sendto', sock, data, 1, MSG_DONTWAIT), -EAGAIN);
    write(w, 'first');
    write(w, 'rest');
    const splice = start('splice', r, 0, sock, 0, 5);
    assert.equal(splice.next().done, false);
    const count = start('ioctl', r, FIONREAD, base + 8);
    assert.equal(count.next().done, false);
    const reader = start('read', r, out, 9);
    assert.equal(reader.next().done, false);
    if (cancel) splice.return(0);
    else {
      assert.equal(call('read', peer, data, filled), filled);
      assert.deepEqual(splice.next(), { done: true, value: 5 });
      assert.equal(read(peer, 5), 'first');
    }
    const expected = cancel ? 'firstrest' : 'rest';
    assert.deepEqual(count.next(), { done: true, value: 0 });
    assert.equal(mem.readU32(base + 8), expected.length);
    assert.deepEqual(reader.next(), { done: true, value: expected.length });
    assert.equal(Buffer.from(mem.read(out, expected.length)).toString(), expected);
  });
}

test('the last reader closing signals a partial writer, but an empty write does nothing', () => {
  const { t, call, start, pipe } = setup();
  const [r, w] = pipe(0);
  t.setBlocked(sigBit(SIGPIPE));
  assert.equal(call('fcntl', w, F_SETPIPE_SZ, PAGE_SIZE), PAGE_SIZE);
  const writer = start('write', w, data, 2 * PAGE_SIZE);
  assert.equal(writer.next().done, false);
  assert.equal(call('close', r), 0);
  assert.equal(call('write', w, data, 0), 0);
  assert.equal(t.process.pending.set & sigBit(SIGPIPE), 0n);
  assert.deepEqual(writer.next(), { done: true, value: PAGE_SIZE });
  assert.equal(t.process.pending.set & sigBit(SIGPIPE), sigBit(SIGPIPE));
});

test('a size_t with the high bit set is accepted only between pipes', () => {
  const { call, pipe, file, write, read } = setup();
  const [r, w] = pipe();
  const [r2, w2] = pipe();
  const fd = file();
  write(w, 'abc');
  assert.equal(call('splice', r, 0, fd, 0, -1), -EINVAL);
  assert.equal(call('splice', fd, 0, w, 0, -1), -EINVAL);
  assert.equal(call('tee', r, w2, -1), 3);
  assert.equal(call('splice', r, 0, w2, 0, -1), 3);
  assert.equal(read(r2), 'abcabc');
});

test('byte counts follow failed copies, partial moves, merged writes and repeated refills', () => {
  const { call, pipe, mem, read, write, size } = setup();
  const [r, w] = pipe();
  const [r2, w2] = pipe();
  write(w, 'abc');
  write(w, 'def');
  assert.equal(call('write', w, 0, 3), -EFAULT);
  assert.equal(call('read', r, 0, 3), -EFAULT);
  assert.equal(size(r), 6);
  assert.equal(call('splice', r, 0, w2, 0, 2), 2);
  assert.equal(size(w), 4);
  assert.equal(size(w2), 2);
  assert.equal(read(r2), 'ab');
  assert.equal(read(r), 'cdef');
  const [packets, send] = pipe(O_DIRECT);
  for (let i = 0; i < 4096; i++) {
    mem.writeU32(data, i);
    assert.equal(call('write', send, data, 4), 4);
    if (i < 7) continue;
    assert.equal(size(packets), 32);
    assert.equal(call('tee', packets, w2, 5), 5);
    assert.equal(size(packets), 32);
    assert.equal(size(r2), 5);
    assert.equal(call('read', r2, out, 4), 4);
    assert.equal(mem.readU32(out), i - 7);
    assert.equal(call('read', r2, out, 4), 1);
    assert.equal(mem.readU8(out), (i - 6) & 255);
    assert.equal(call('read', packets, out, 4), 4);
    assert.equal(mem.readU32(out), i - 7);
  }
  assert.equal(size(packets), 28);
});
