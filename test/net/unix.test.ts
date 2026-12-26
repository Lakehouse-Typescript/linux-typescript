import assert from 'node:assert/strict';
import { test } from 'node:test';
import { EAGAIN, EFAULT } from '../../src/kernel/errno.ts';
import { FdTable } from '../../src/kernel/files.ts';
import { StructReader, StructWriter } from '../../src/lib/struct.ts';
import {
  MSG_CMSG_CLOEXEC, MSG_CTRUNC, MSG_DONTWAIT, MSG_OOB, MSG_PEEK, MSG_TRUNC, MSG_WAITALL,
  SCM_RIGHTS, SO_INQ, SO_PASSCRED, SO_PEEK_OFF, SO_SNDBUF, SO_SNDBUFFORCE, SOCK_DGRAM, SOCK_SEQPACKET, SOL_SOCKET,
} from '../../src/net/constants.ts';
import { World } from './support/program.ts';
import type { Program } from './support/program.ts';

function rights(...fds: number[]) {
  const w = new StructWriter(4 * fds.length);
  for (const fd of fds) w.u32(fd);
  return { level: SOL_SOCKET, type: SCM_RIGHTS, data: w.bytes };
}

function available(p: Program, fd: number): number {
  const at = p.room(4);
  assert.equal(p.task.files.get(fd).ioctl(p.task, 0x541b, at), 0);
  return p.task.mem.readU32(at);
}

test('Unix stream faults commit only the pieces that reached the reader', () => {
  const p = new World().program();
  const { mem } = p.task;
  for (const flags of [0, MSG_PEEK, MSG_WAITALL]) {
    for (let fit = 0; fit < 6; fit++) {
      const [a, b] = p.pair();
      assert.equal(p.setsockopt(b, SOL_SOCKET, SO_PEEK_OFF, 0), 0);
      assert.equal(p.send(a, 'ab'), 2);
      assert.equal(p.send(a, 'cdef'), 4);
      const done = fit < 2 ? 0 : 2;
      assert.equal(p.call('recvfrom', b, mem.bytes.length - fit, 6, flags), done || -EFAULT);
      const peek = flags === MSG_PEEK;
      assert.equal(p.optionInt(b, SOL_SOCKET, SO_PEEK_OFF), peek ? done : 0);
      assert.equal(available(p, b), peek ? 6 : 6 - done);
      assert.equal(p.recv(b, 6), peek || !done ? 'abcdef' : 'cdef');
      p.close(a);
      p.close(b);
    }
  }
});

test('a blocked MSG_WAITALL returns earlier bytes and leaves the next piece with its descriptor', () => {
  const w = new World();
  const p = w.program();
  const [a, b] = p.pair();
  const [fd] = p.pair();
  const { mem, files } = p.task;
  const h = p.header(['  ', '    ']);
  const iov = mem.readU64(h + 16);
  mem.writeU64(iov + 16, mem.bytes.length - 1);
  assert.equal(p.send(a, 'ab'), 2);
  const job = p.start('recvmsg', b, h, MSG_WAITALL);
  w.settle();
  assert.equal(job.done, false);
  assert.equal(p.sendmsg(a, 'cdef', [rights(fd)]), 4);
  w.settle();
  assert.equal(job.value, 2);
  assert.equal(mem.readU64(h + 40), 0);
  assert.deepEqual(mem.read(mem.readU64(iov), 2), Uint8Array.of(97, 98));
  assert.equal(w.ns.stack.travelling, 1);
  assert.equal(available(p, b), 4);
  const got = p.recvmsg(b, 4);
  assert.ok(typeof got !== 'string');
  assert.equal(got.text, 'cdef');
  assert.equal(got.controls[0]!.type, SCM_RIGHTS);
  const received = new StructReader(got.controls[0]!.data).i32();
  assert.equal(files.get(received), files.get(fd));
  assert.equal(w.ns.stack.travelling, 0);
  p.close(received);
  assert.equal(files.get(fd).useCount, 1);
});

for (const type of [SOCK_DGRAM, SOCK_SEQPACKET]) {
  test(`a fault discards one Unix ${type === SOCK_DGRAM ? 'datagram' : 'sequenced packet'} with its files, unless peeking`, () => {
    const w = new World();
    const p = w.program();
    const [a, b] = p.pair(type);
    const [fd] = p.pair();
    const { files, mem } = p.task;
    for (const fit of [0, 1]) {
      assert.equal(p.sendmsg(a, 'abc', [rights(fd)]), 3);
      assert.equal(p.send(a, 'next'), 4);
      assert.equal(p.setsockopt(b, SOL_SOCKET, SO_PEEK_OFF, 1), 0);
      const addr = mem.bytes.length - fit;
      assert.equal(p.call('recvfrom', b, addr, 2, MSG_PEEK), -EFAULT);
      assert.equal(w.ns.stack.travelling, 1);
      assert.equal(files.get(fd).useCount, 2);
      assert.equal(available(p, b), type === SOCK_DGRAM ? 3 : 7);
      assert.equal(p.call('recvfrom', b, addr, 2, MSG_TRUNC), -EFAULT);
      assert.equal(w.ns.stack.travelling, 0);
      assert.equal(files.get(fd).useCount, 1);
      assert.equal(p.optionInt(b, SOL_SOCKET, SO_PEEK_OFF), 1);
      assert.equal(available(p, b), 4);
      assert.equal(p.recv(b, 4), 'next');
    }
    assert.equal(p.send(a, 'valid'), 5);
    assert.equal(p.call('recvfrom', b, mem.bytes.length - 2, 2, MSG_TRUNC), 5);
    assert.equal(p.call('recvfrom', b, 0, 1, MSG_DONTWAIT), -EAGAIN);
  });
}

test('a failed datagram read frees space for a blocked writer only when it consumes the message', () => {
  const w = new World();
  const p = w.program();
  const [a, b] = p.pair(SOCK_DGRAM);
  assert.equal(p.setsockopt(a, SOL_SOCKET, SO_SNDBUF, 1), 0);
  assert.equal(p.send(a, new Uint8Array(4000)), 4000);
  const job = p.start('sendto', a, 'x', 1);
  w.settle();
  assert.equal(job.done, false);
  assert.equal(p.call('recvfrom', b, 0, 8, MSG_PEEK), -EFAULT);
  w.settle();
  assert.equal(job.done, false);
  assert.equal(p.call('recvfrom', b, 0, 8), -EFAULT);
  w.settle();
  assert.equal(job.value, 1);
  assert.equal(p.recv(b, 8), 'x');
});

test('SCM_RIGHTS installs only descriptors that fit in both the file table and writable memory', () => {
  const p = new World().program();
  const { mem } = p.task;
  const table = new FdTable();
  Object.assign(p.task, { files: table });
  const [a, b] = p.pair();
  const [fd] = p.pair();
  const file = table.get(fd);
  const free = table.reserve();
  for (const [slots, writable, count] of [[2, 19, 0], [2, 20, 1], [0, 24, 0], [1, 24, 1], [2, 24, 2]]) {
    assert.equal(p.sendmsg(a, 'x', [rights(fd, fd)]), 1);
    table.limit = () => free + slots;
    const h = p.header([' ']);
    const control = mem.bytes.length - writable;
    mem.writeU64(h + 32, control);
    mem.writeU64(h + 40, 24);
    assert.equal(p.call('recvmsg', b, h, MSG_CMSG_CLOEXEC), 1);
    assert.equal(mem.readU32(h + 48), MSG_CMSG_CLOEXEC | (count < 2 ? MSG_CTRUNC : 0));
    assert.equal(mem.readU64(h + 40), count ? 24 : 0);
    assert.equal(file.useCount, 1 + count);
    assert.equal(table.peek(free + count), undefined);
    if (count) assert.equal(mem.readU64(control), 16 + count * 4);
    for (let i = 0; i < count; i++) {
      const received = mem.readU32(control + 16 + 4 * i);
      assert.equal(table.get(received), file);
      assert.ok(table.getCloseOnExec(received));
      table.close(received);
    }
    assert.equal(file.useCount, 1);
  }
});

test('a fault in credentials or SO_INQ does not undo received bytes or descriptors', () => {
  const w = new World();
  const p = w.program();
  const [a, b] = p.pair();
  const [fd] = p.pair();
  const { mem, files } = p.task;
  assert.equal(p.setsockopt(b, SOL_SOCKET, SO_PASSCRED, 1), 0);
  assert.equal(p.setsockopt(b, SOL_SOCKET, SO_INQ, 1), 0);
  assert.equal(p.sendmsg(a, 'ok', [rights(fd)]), 2);
  for (const flags of [MSG_PEEK, 0]) {
    const h = p.header(['  ']);
    // A descriptor fits here, but credentials need 28 bytes and SO_INQ follows the descriptor.
    const control = mem.bytes.length - 24;
    mem.writeU64(h + 32, control);
    mem.writeU64(h + 40, 80);
    assert.equal(p.call('recvmsg', b, h, flags), 2);
    assert.equal(mem.readU64(h + 40), 24);
    assert.equal(mem.readU32(h + 48), 0);
    assert.equal(mem.readU32(control + 12), SCM_RIGHTS);
    const received = mem.readU32(control + 16);
    assert.equal(files.get(received), files.get(fd));
    p.close(received);
    assert.equal(w.ns.stack.travelling, flags ? 1 : 0);
    assert.equal(files.get(fd).useCount, flags ? 2 : 1);
  }
});

test('Unix byte counts survive partial reads, peeks, urgent marks and queue compaction', () => {
  const w = new World();
  const p = w.program();
  const [a, b] = p.pair();
  assert.equal(p.setsockopt(a, SOL_SOCKET, SO_SNDBUFFORCE, 2 ** 22), 0);
  assert.equal(p.setsockopt(b, SOL_SOCKET, SO_INQ, 1), 0);
  for (let i = 0; i < 4096; i++) assert.equal(p.send(a, String.fromCharCode(i & 255)), 1);
  const first = p.recvBytes(b, 3072);
  for (let i = 0; i < first.length; i++) assert.equal(first[i], i & 255);
  assert.equal(available(p, b), 1024);
  assert.equal(p.send(a, 'abc'), 3);
  assert.equal(p.sendmsg(a, 'X', [rights(a)], MSG_OOB), 1);
  assert.equal(p.send(a, 'def'), 3);
  assert.equal(p.recv(b, 1, MSG_OOB | MSG_PEEK), 'X');
  assert.equal(available(p, b), 1031);
  assert.equal(p.recv(b, 1, MSG_OOB), 'X');
  assert.equal(available(p, b), 1030);
  assert.equal(p.send(a, 'Y', MSG_OOB), 1);
  assert.equal(w.ns.stack.travelling, 0);
  assert.equal(available(p, b), 1031);
  const msg = p.recvmsg(b, 1025);
  assert.ok(typeof msg !== 'string');
  assert.equal(msg.text.at(-1), 'a');
  assert.deepEqual(msg.controls, [{ level: SOL_SOCKET, type: SO_INQ, data: new Uint8Array([6, 0, 0, 0]) }]);
  assert.equal(p.recv(b, 16, MSG_PEEK), 'bcdef');
  assert.equal(p.recv(b, 16), 'bcdef');
  assert.equal(available(p, b), 1);
  assert.equal(p.recv(b, 1, MSG_DONTWAIT), 'EAGAIN');
  assert.equal(available(p, b), 0);
  assert.equal(p.send(a, 'again'), 5);
  assert.equal(p.recv(b, 5), 'again');
});
