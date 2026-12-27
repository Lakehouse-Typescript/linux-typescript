import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import type { Linux } from '../../src/api.ts';
import { inside, online } from '../library/support.ts';
import { Puppet } from '../support/puppet.ts';

const [SETUP, ENTER, REGISTER, MMAP, OPENAT, CLOSE, PIPE2, WRITE, READ, SOCKETPAIR, SHUTDOWN] = [425, 426, 427, 222, 56, 57, 59, 64, 63, 199, 210];
const OPS = {
  NOP: 0, READ_FIXED: 4, POLL_ADD: 6, TIMEOUT: 11, ASYNC_CANCEL: 14, LINK_TIMEOUT: 15, READ: 22, SEND: 26, RECV: 27,
  PROVIDE_BUFFERS: 31, REMOVE_BUFFERS: 32,
};
const [FIXED_FILE, LINK, SELECT, SILENT] = [1, 4, 32, 64];
const DEFER_TASKRUN = (1 << 12) | (1 << 13);
const [EBADF, EINVAL, ETIME, ENOBUFS, ECANCELED] = [9, 22, 62, 105, 125];

/** Rings at RINGS, their entries at ENTRIES, and room for data at ROOM. */
const [RINGS, ENTRIES, ROOM] = [0x4000_0000, 0x4001_0000, 0x4002_0000];

interface Entry {
  op: keyof typeof OPS;
  data: number;
  flags?: number;
  prio?: number;
  fd?: number;
  off?: number;
  addr?: number;
  len?: number;
  more?: number;
  group?: number;
}

/** The program's side of a ring with 16 entries. */
class Rings {
  readonly fd: number;
  private readonly puppet: Puppet;
  private readonly params: DataView;
  private tail = 0;
  private head = 0;
  private constructor(puppet: Puppet, fd: number, params: DataView) {
    this.puppet = puppet;
    this.fd = fd;
    this.params = params;
  }
  static async open(puppet: Puppet, setup = 0): Promise<Rings> {
    const params = new Uint8Array(120);
    const v = new DataView(params.buffer);
    v.setUint32(8, setup, true);
    const fd = await puppet.call(SETUP, [16, params]);
    assert.ok(fd > 0);
    assert.equal(await puppet.call(MMAP, [RINGS, 4096, 3, 0x11, fd, 0]), RINGS);
    assert.equal(await puppet.call(MMAP, [ENTRIES, 4096, 3, 0x11, fd, 0x1000_0000]), ENTRIES);
    assert.equal(await puppet.call(MMAP, [ROOM, 65536, 3, 0x32, -1, 0]), ROOM);
    return new Rings(puppet, fd, v);
  }

  /** Fill in entries and submit them. Returns what io_uring_enter(2) does. */
  async submit(...entries: Entry[]): Promise<number> {
    const array = this.params.getUint32(40 + 24, true);
    for (const e of entries) {
      const v = new DataView(new ArrayBuffer(64));
      v.setUint8(0, OPS[e.op]);
      v.setUint8(1, e.flags ?? 0);
      v.setUint16(2, e.prio ?? 0, true);
      v.setInt32(4, e.fd ?? -1, true);
      v.setBigInt64(8, BigInt(e.off ?? 0), true);
      v.setBigUint64(16, BigInt(e.addr ?? 0), true);
      v.setUint32(24, e.len ?? 0, true);
      v.setUint32(28, e.more ?? 0, true);
      v.setBigUint64(32, BigInt(e.data), true);
      v.setUint16(40, e.group ?? 0, true);
      const slot = this.tail++ & 15;
      await this.puppet.poke(ENTRIES + slot * 64, new Uint8Array(v.buffer));
      await this.puppet.poke(RINGS + array + slot * 4, new Uint8Array(Uint32Array.of(slot).buffer));
    }
    await this.puppet.poke(RINGS + this.params.getUint32(40 + 4, true), new Uint8Array(Uint32Array.of(this.tail).buffer));
    return this.puppet.call(ENTER, [this.fd, entries.length, 0, 0, 0, 0]);
  }
  /** Results since the last look: data, result, flags. Waits for `least` of them. */
  async results(least = 0): Promise<number[][]> {
    assert.equal(await this.puppet.call(ENTER, [this.fd, 0, least, 1, 0, 0]), 0);
    const at = (field: number): number => RINGS + this.params.getUint32(80 + field, true);
    const tail = new DataView((await this.puppet.peek(at(4), 4)).buffer).getUint32(0, true);
    const out: number[][] = [];
    for (; this.head !== tail; this.head++) {
      const v = new DataView((await this.puppet.peek(at(20) + (this.head & 31) * 16, 16)).buffer);
      out.push([Number(v.getBigUint64(0, true)), v.getInt32(8, true), v.getUint32(12, true)]);
    }
    await this.puppet.poke(at(0), new Uint8Array(Uint32Array.of(this.head).buffer));
    return out;
  }
}

const pair = (b: Uint8Array): [number, number] => [new DataView(b.buffer).getInt32(0, true), new DataView(b.buffer).getInt32(4, true)];
const text = (s: string): Uint8Array => new TextEncoder().encode(s);
const time = (ms: number): Uint8Array => new Uint8Array(BigInt64Array.of(BigInt(Math.floor(ms / 1000)), BigInt((ms % 1000) * 1e6)).buffer);

// Linux 6.18 examples and regression tests for provided buffers.
describe('io_uring', { skip: !(await online()) && 'Docker Hub cannot be reached' }, () => {
  let linux: Linux;
  before(async () => {
    ({ linux } = await inside());
  });
  after(() => linux?.shutdown());

  const start = async (setup = 0): Promise<[Puppet, Rings]> => {
    const puppet = await Puppet.start(linux);
    return [puppet, await Rings.open(puppet, setup)];
  };
  const pipe = async (puppet: Puppet): Promise<[number, number]> => {
    const fds = new Uint8Array(8);
    assert.equal(await puppet.call(PIPE2, [fds, 0]), 0);
    return pair(fds);
  };
  const sockets = async (puppet: Puppet, type = 1): Promise<[number, number]> => {
    const fds = new Uint8Array(8);
    assert.equal(await puppet.call(SOCKETPAIR, [1, type, 0, fds]), 0);
    return pair(fds);
  };

  test('results come in order, a chain ends at its first failure', async () => {
    const [puppet, ring] = await start();
    assert.equal(await ring.submit({ op: 'NOP', data: 1 }, { op: 'NOP', data: 2, flags: SILENT }, { op: 'NOP', data: 3 }), 3);
    assert.deepEqual(await ring.results(), [[1, 0, 0], [3, 0, 0]]);
    assert.equal(await ring.submit(
      { op: 'NOP', data: 1, flags: LINK }, { op: 'READ', data: 2, fd: 99, addr: ROOM, len: 1, flags: LINK }, { op: 'NOP', data: 3, flags: LINK }, { op: 'NOP', data: 4 }, { op: 'NOP', data: 5 },
    ), 5);
    assert.deepEqual((await ring.results()).sort(), [[1, 0, 0], [2, -EBADF, 0], [3, -ECANCELED, 0], [4, -ECANCELED, 0], [5, 0, 0]]);
    await puppet.end();
  });

  test('files and memory that a ring keeps', async () => {
    const [puppet, ring] = await start();
    await linux.files.write('/words', 'hello from a file');
    assert.equal(await puppet.call(REGISTER, [ring.fd, 2, new Uint8Array(Int32Array.of(-1, -1).buffer), 2]), 0);
    await puppet.poke(ROOM, text('/words\0'));
    await ring.submit({ op: 'READ', data: 1, fd: 0, flags: FIXED_FILE, addr: ROOM + 100, len: 5 });
    assert.deepEqual(await ring.results(1), [[1, -EBADF, 0]]);
    const fd = await puppet.call(OPENAT, [-100, '/words', 0, 0]);
    // io_uring_register(2): IORING_REGISTER_FILES_UPDATE with offset 1, then the memory for fixed buffers.
    const update = new DataView(new ArrayBuffer(16));
    update.setUint32(0, 1, true);
    update.setBigUint64(8, BigInt(Puppet.at(0)), true);
    assert.equal(await puppet.call(REGISTER, [ring.fd, 6, new Uint8Array(update.buffer), 1], [new Uint8Array(Int32Array.of(fd).buffer)]), 1);
    assert.equal(await puppet.call(REGISTER, [ring.fd, 0, new Uint8Array(BigUint64Array.of(BigInt(ROOM), 4096n).buffer), 1]), 0);
    assert.equal(await puppet.call(CLOSE, [fd]), 0);
    await ring.submit({ op: 'READ_FIXED', data: 2, fd: 1, flags: FIXED_FILE | LINK, addr: ROOM + 100, len: 64, off: 6 }, { op: 'NOP', data: 3 });
    // Less than what was asked for ends a chain.
    assert.deepEqual(await ring.results(2), [[2, 11, 0], [3, -ECANCELED, 0]]);
    assert.equal(new TextDecoder().decode(await puppet.peek(ROOM + 100, 11)), 'from a file');
    await puppet.end();
  });

  test('time limits: alone, for a request, and for those who wait', async () => {
    const [puppet, ring] = await start();
    const [from, to] = await pipe(puppet);
    await puppet.poke(ROOM, time(30));
    await ring.submit({ op: 'READ', data: 1, fd: from, addr: ROOM + 100, len: 5, flags: LINK }, { op: 'LINK_TIMEOUT', data: 2, addr: ROOM, len: 1 });
    assert.deepEqual((await ring.results(2)).sort(), [[1, -ECANCELED, 0], [2, -ETIME, 0]]);
    // The end of a timeout wakes whoever waits, also for more results.
    await ring.submit({ op: 'TIMEOUT', data: 3, addr: ROOM, len: 1 });
    assert.deepEqual(await ring.results(4), [[3, -ETIME, 0]]);
    await puppet.poke(ROOM, time(60_000));
    await ring.submit({ op: 'TIMEOUT', data: 4, addr: ROOM, len: 1, off: 1 }, { op: 'READ', data: 5, fd: from, addr: ROOM + 100, len: 5 });
    assert.equal(await puppet.call(WRITE, [to, text('abc'), 3]), 3);
    assert.deepEqual(await ring.results(2), [[5, 3, 0], [4, 0, 0]]);
    await ring.submit({ op: 'READ', data: 6, fd: from, addr: ROOM + 100, len: 5 }, { op: 'ASYNC_CANCEL', data: 7, addr: 6 });
    assert.deepEqual((await ring.results(2)).sort(), [[6, -ECANCELED, 0], [7, 0, 0]]);
    await puppet.end();
  });

  test('MSG_TRUNC reports the entire datagram but consumes only the selected buffer', async () => {
    const [SOCK_DGRAM, MSG_TRUNC] = [2, 0x20];
    const [puppet, ring] = await start();
    const [ours, theirs] = await sockets(puppet, SOCK_DGRAM);
    await ring.submit({ op: 'PROVIDE_BUFFERS', data: 1, group: 7, addr: ROOM, len: 4, fd: 2, off: 8 });
    assert.deepEqual(await ring.results(), [[1, 0, 0]]);
    assert.equal(await puppet.call(WRITE, [theirs, text('abcdefghi'), 9]), 9);
    assert.equal(await puppet.call(WRITE, [theirs, text('jklm'), 4]), 4);
    const recv = { op: 'RECV', fd: ours, flags: SELECT, group: 7, more: MSG_TRUNC } as const;
    await ring.submit({ ...recv, data: 2 }, { ...recv, data: 3 });
    assert.deepEqual(await ring.results(), [[2, 9, 0x80001], [3, 4, 0x90001]]);
    assert.deepEqual(await puppet.peek(ROOM, 8), text('abcdjklm'));
    await puppet.end();
  });

  test('a waiting read keeps its requested length when the next buffer is larger', async () => {
    const [puppet, ring] = await start();
    const [from, to] = await pipe(puppet);
    await ring.submit({ op: 'PROVIDE_BUFFERS', data: 1, group: 7, addr: ROOM, len: 2, fd: 1 });
    await ring.submit({ op: 'READ', data: 2, fd: from, flags: SELECT, group: 7, len: 5 });
    assert.deepEqual(await ring.results(), [[1, 0, 0]]);
    await ring.submit(
      { op: 'REMOVE_BUFFERS', data: 3, group: 7, fd: 1 },
      { op: 'PROVIDE_BUFFERS', data: 4, group: 7, addr: ROOM + 8, len: 8, fd: 1, off: 6 },
    );
    assert.deepEqual(await ring.results(), [[3, 1, 0], [4, 0, 0]]);
    assert.equal(await puppet.call(WRITE, [to, text('abcdef'), 6]), 6);
    assert.deepEqual(await ring.results(1), [[2, 5, 0x60001]]);
    assert.deepEqual(await puppet.peek(ROOM + 8, 6), text('abcde\0'));
    await puppet.end();
  });

  test('a send that waits for socket space returns the buffer ID once', async () => {
    const [puppet, ring] = await start();
    const [ours, theirs] = await sockets(puppet);
    const [SETSOCKOPT, SOL_SOCKET, SO_SNDBUF, MSG_WAITALL] = [208, 1, 7, 0x100];
    assert.equal(await puppet.call(SETSOCKOPT, [ours, SOL_SOCKET, SO_SNDBUF, new Uint8Array(Int32Array.of(2048).buffer), 4]), 0);
    const bytes = Uint8Array.from({ length: 16384 }, (_, i) => i);
    await puppet.poke(ROOM, bytes);
    await ring.submit(
      { op: 'PROVIDE_BUFFERS', data: 1, group: 7, addr: ROOM, len: bytes.length, fd: 1, off: 3 },
      { op: 'SEND', data: 2, fd: ours, group: 7, flags: SELECT, more: MSG_WAITALL },
    );
    assert.deepEqual(await ring.results(), [[1, 0, 0]]);
    for (let at = 0; at < bytes.length;) {
      const n = await puppet.call(READ, [theirs, ROOM + bytes.length + at, bytes.length - at]);
      assert.ok(n > 0);
      at += n;
    }
    assert.deepEqual(await puppet.peek(ROOM + bytes.length, bytes.length), bytes);
    assert.deepEqual(await ring.results(1), [[2, bytes.length, 0x30001]]);
    await ring.submit({ op: 'REMOVE_BUFFERS', data: 3, group: 7, fd: 1 });
    assert.deepEqual(await ring.results(), [[3, 0, 0]]);
    await puppet.end();
  });

  test('one receive serves many messages, each in a buffer of the program', async () => {
    const [puppet, ring] = await start();
    const [ours, theirs] = await sockets(puppet);
    // Two buffers with 4 bytes each, in a ring of 4 places.
    const buffers = new DataView(new ArrayBuffer(64));
    for (const id of [0, 1]) {
      buffers.setBigUint64(id * 16, BigInt(ROOM + 8192 + id * 4), true);
      buffers.setUint32(id * 16 + 8, 4, true);
      buffers.setUint16(id * 16 + 12, id, true);
    }
    buffers.setUint16(14, 2, true);
    await puppet.poke(ROOM + 4096, new Uint8Array(buffers.buffer));
    const group = new DataView(new ArrayBuffer(40));
    group.setBigUint64(0, BigInt(ROOM + 4096), true);
    group.setUint32(8, 4, true);
    group.setUint16(12, 7, true);
    assert.equal(await puppet.call(REGISTER, [ring.fd, 22, new Uint8Array(group.buffer), 1]), 0);
    await ring.submit({ op: 'RECV', data: 1, fd: ours, prio: 2, flags: SELECT, group: 7 });
    assert.deepEqual(await ring.results(), []);
    await puppet.call(WRITE, [theirs, text('ab'), 2]);
    assert.deepEqual(await ring.results(), [[1, 2, 3]]);
    // More than what fits into the last buffer.
    await puppet.call(WRITE, [theirs, text('cdefgh'), 6]);
    assert.deepEqual(await ring.results(), [[1, 4, 0x10007], [1, -ENOBUFS, 0]]);
    assert.equal(new TextDecoder().decode(await puppet.peek(ROOM + 8192, 8)), 'ab\0\0cdef');
    await puppet.end();
  });

  test('a poll says what happened, also when it is over', async () => {
    const [IN, OUT, HUP, RDHUP] = [1, 4, 0x10, 0x2000];
    for (const setup of [0, DEFER_TASKRUN]) {
      const [puppet, ring] = await start(setup);
      const [ours, theirs] = await sockets(puppet);
      await ring.submit({ op: 'POLL_ADD', data: 1, fd: ours, more: IN, len: 1 });
      await puppet.call(WRITE, [theirs, text('a'), 1]);
      await puppet.call(READ, [ours, new Uint8Array(1), 1]);
      assert.deepEqual(await ring.results(), [[1, IN, 2]]);
      await puppet.call(SHUTDOWN, [theirs, 1]);
      assert.deepEqual(await ring.results(), [[1, IN | RDHUP, 2]]);
      await puppet.call(CLOSE, [theirs]);
      assert.deepEqual(await ring.results(), [[1, IN | HUP | RDHUP, 2]]);
      await ring.submit({ op: 'POLL_ADD', data: 2, fd: ours, more: OUT });
      assert.deepEqual(await ring.results(), [[2, OUT | HUP | RDHUP, 0]]);
      await puppet.end();
    }
  });

  test('an entry that makes no sense ends its chain and the submission', async () => {
    const [puppet, ring] = await start();
    assert.equal(await ring.submit({ op: 'NOP', data: 1, flags: LINK }, { op: 'TIMEOUT', data: 2, addr: ROOM, len: 2 }, { op: 'NOP', data: 3 }), 2);
    assert.deepEqual((await ring.results()).sort(), [[1, -ECANCELED, 0], [2, -EINVAL, 0]]);
    assert.equal(await puppet.call(ENTER, [ring.fd, 1, 0, 0, 0, 0]), 1);
    assert.deepEqual(await ring.results(), [[3, 0, 0]]);
    await puppet.end();
  });
});
