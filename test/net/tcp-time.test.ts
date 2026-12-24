/** What a TCP connection does when time passes. The clock is virtual, so minutes take no time. The numbers were measured on Linux. */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { StructWriter } from '../../src/lib/struct.ts';
import { cable, GOOD } from './support/link.ts';
import type { BadLink, Quality } from './support/link.ts';
import { inet, nameOf, World } from './support/program.ts';
import type { Program } from './support/program.ts';

const TCP = 6;
const [NODELAY, CORK, KEEPIDLE, KEEPINTVL, KEEPCNT, SYNCNT, INFO, QUICKACK, USER_TIMEOUT] = [1, 3, 4, 5, 6, 7, 11, 12, 18];
const POLLOUT = 4;
const POLLHUP = 0x10;

interface Seen {
  /** Seconds since the scene began. */
  at: number;
  flags: string;
  length: number;
}

/** Two machines, and a record of the segments between them. */
class Scene {
  readonly world = new World();
  readonly client: Program;
  readonly server: Program;
  readonly listener: number;
  readonly ends: [BadLink, BadLink];
  /** From the client, and from the server. */
  readonly seen: [Seen[], Seen[]] = [[], []];
  /** Lose everything that goes this way. */
  readonly cut = [false, false];
  start = 0;
  c = -1;
  s = -1;

  constructor(quality: Partial<Quality> = {}) {
    const far = this.world.namespace();
    this.ends = cable(this.world.ns, far, { ...GOOD, ...quality }, () => 0.5);
    this.client = this.world.program();
    this.server = this.world.program({ netns: far });
    this.listener = this.server.listen(inet('0.0.0.0', 80));
    this.ends.forEach((end, i) => (end.watch = (f) => this.note(f, i)));
    this.start = this.world.kernel.now();
  }
  private note(f: Uint8Array, i: number): boolean {
    if (f[12] !== 8 || f[13] !== 0 || f[23] !== TCP) return false;
    const t = 14 + (f[14]! & 15) * 4;
    const flags = [...'FSRPAUEC'].filter((_, k) => f[t + 13]! & (1 << k)).join('');
    this.seen[i]!.push({ at: this.time, flags, length: ((f[16]! << 8) | f[17]!) + 14 - t - (f[t + 12]! >> 4) * 4 });
    return this.cut[i]!;
  }
  get time(): number {
    return (this.world.kernel.now() - this.start) / 1e9;
  }
  /** Make a connection, and forget how. */
  join(): this {
    this.c = this.client.socket(2, 1);
    assert.equal(this.client.connect(this.c, inet('10.9.0.2', 80)), 0);
    this.s = this.server.call('accept', this.listener, 0, 0);
    assert.ok(this.s >= 0);
    this.world.pass(1);
    return this.again();
  }
  again(): this {
    this.seen[0].length = this.seen[1].length = 0;
    this.start = this.world.kernel.now();
    return this;
  }
  /** When segments left, in seconds. */
  times(from: 0 | 1 = 0, digits = 1): number[] {
    return this.seen[from].map((s) => Number(s.at.toFixed(digits)));
  }
  /** When this socket reports an error, and which. */
  end(p: Program, fd: number, limit = 4000): [number, string | number] {
    const { kernel } = this.world;
    while (!(p.poll(fd) & POLLHUP) && kernel.tick(this.start + limit * 1e9));
    return [Number(this.time.toFixed(1)), nameOf(-(p.optionInt(fd, 1, 4) as number))];
  }
}

test('a call that nobody answers', () => {
  const x = new Scene();
  x.cut[0] = true;
  const c = x.client.socket(2, 1);
  x.client.nonBlocking(c);
  assert.equal(nameOf(x.client.connect(c, inet('10.9.0.2', 80))), 'EINPROGRESS');
  assert.deepEqual(x.end(x.client, c), [131, 'ETIMEDOUT']);
  assert.deepEqual(x.times(), [0, 1, 2, 3, 4, 5, 7, 11, 19, 35, 67]);
  for (const [count, end, sent] of [[1, 3, 3], [2, 7, 6], [5, 67, 10]]) {
    x.again();
    const d = x.client.socket(2, 1);
    x.client.nonBlocking(d);
    x.client.setsockopt(d, TCP, SYNCNT, count!);
    x.client.connect(d, inet('10.9.0.2', 80));
    assert.deepEqual(x.end(x.client, d), [end, 'ETIMEDOUT']);
    assert.equal(x.seen[0].length, sent);
  }
});

test('a caller that never says the last word', () => {
  const x = new Scene();
  const c = x.client.socket(2, 1);
  x.client.nonBlocking(c);
  x.client.connect(c, inet('10.9.0.2', 80));
  x.cut[1] = true;
  x.world.pass(0.5);
  x.client.setsockopt(c, 1, 13, new StructWriter(8).u32(1).u32(0).bytes);
  x.cut[0] = true;
  x.client.close(c);
  x.world.pass(100);
  assert.deepEqual(x.times(1), [0, 1, 3, 7, 15, 31]);
  assert.equal([...x.server.task.netns.tcp.all()].length, 0);
});

test('data that nobody acknowledges', () => {
  const x = new Scene().join();
  x.world.ns.sysctl.tcp_retries2 = 8;
  x.cut[0] = true;
  x.client.send(x.c, 'hello');
  const [at, error] = x.end(x.client, x.c);
  assert.equal(error, 'ETIMEDOUT');
  // The first repetition only asks how things are, and every pause after the second one is twice as long as the last.
  const times = x.times(0, 3);
  assert.equal(times.length, 10);
  assert.ok(Math.abs(times[1]! - 0.2) < 0.01, String(times));
  times.push(at);
  for (let i = 3; i < times.length; i++) assert.ok(Math.abs((times[i]! - times[i - 1]!) / (times[i - 1]! - times[i - 2]!) - 2) < 0.02, String(times));
  assert.ok(at > 102 && at < 106, String(at));
});

test('TCP_USER_TIMEOUT', () => {
  for (const [timeout, end] of [[1000, 1.4], [3000, 3.4], [7000, 7.4]]) {
    const x = new Scene().join();
    x.client.setsockopt(x.c, TCP, USER_TIMEOUT, timeout!);
    x.cut[0] = true;
    x.client.send(x.c, 'hello');
    assert.deepEqual(x.end(x.client, x.c), [end, 'ETIMEDOUT']);
  }
});

test('keepalive', () => {
  const x = new Scene().join();
  for (const [name, v] of [[KEEPIDLE, 5], [KEEPINTVL, 2], [KEEPCNT, 3]]) x.client.setsockopt(x.c, TCP, name!, v!);
  x.client.setsockopt(x.c, 1, 9, 1);
  x.world.pass(21);
  assert.deepEqual(x.times(), [5, 10, 15, 20]);
  assert.deepEqual(x.times(1), [5, 10, 15, 20]);
  x.cut[1] = true;
  x.again();
  assert.deepEqual(x.end(x.client, x.c), [10, 'ETIMEDOUT']);
  assert.deepEqual(x.seen[0].map((s) => s.flags), ['A', 'A', 'A', 'RA']);
});

test('a reader that takes its time', () => {
  const x = new Scene().join();
  const { client, server, world } = x;
  client.nonBlocking(x.c);
  const piece = new Uint8Array(100000).fill(7);
  let sent = 0;
  const fill = (): void => {
    for (let n = 0; (n = client.send(x.c, piece)) > 0; ) sent += n;
  };
  for (let i = 0; i < 20; i++) {
    fill();
    world.pass(0.1);
  }
  assert.equal(client.poll(x.c) & POLLOUT, 0);
  x.again();
  world.pass(60);
  // Probes, with growing pauses, are answered.
  const probes = x.seen[0].length;
  assert.ok(probes >= 5 && probes <= 10, String(probes));
  assert.ok(x.seen[1].length >= probes);
  // The news that there is room again gets lost, so the next probe finds out.
  x.cut[1] = true;
  let got = 0;
  const read = (): void => {
    server.nonBlocking(x.s);
    for (let b: Uint8Array; (b = server.recvBytes(x.s, 65536)).length > 0; ) {
      got += b.length;
      if (server.poll(x.s) & 1) continue;
      break;
    }
  };
  read();
  world.pass(1);
  x.cut[1] = false;
  for (let i = 0; i < 3000 && got < sent; i++) {
    world.pass(0.1);
    if (server.poll(x.s) & 1) read();
  }
  assert.equal(got, sent);
});

test('small pieces are collected while others are under way', () => {
  const x = new Scene({ delay: 0.05 }).join();
  const write = (): void => {
    for (let i = 0; i < 100; i++) {
      assert.equal(x.client.send(x.c, 'x'), 1);
      x.world.pass(0.01);
    }
    x.world.pass(0.5);
  };
  write();
  assert.equal(x.server.recv(x.s, 1000).length, 100);
  const few = x.seen[0].filter((s) => s.length > 0).length;
  assert.ok(few >= 5 && few <= 12, String(few));
  x.again();
  x.client.setsockopt(x.c, TCP, NODELAY, 1);
  write();
  assert.equal(x.seen[0].filter((s) => s.length === 1).length, 100);
});

test('TCP_CORK holds a piece back for 0.2 seconds', () => {
  const x = new Scene().join();
  x.client.setsockopt(x.c, TCP, CORK, 1);
  x.client.send(x.c, 'head');
  x.world.pass(1);
  assert.deepEqual(x.times(), [0.2]);
  x.again();
  x.client.send(x.c, 'head');
  x.client.send(x.c, 'tail');
  x.client.setsockopt(x.c, TCP, CORK, 0);
  assert.deepEqual(x.seen[0].map((s) => s.length), [8]);
});

test('acknowledgements wait for an answer to travel with', () => {
  const x = new Scene({ delay: 0.001 }).join();
  // Questions and answers.
  for (let i = 0; i < 20; i++) {
    x.client.send(x.c, 'question');
    assert.equal(x.server.recv(x.s), 'question');
    x.server.send(x.s, 'answer');
    assert.equal(x.client.recv(x.c), 'answer');
  }
  x.world.pass(1);
  x.again();
  x.client.send(x.c, 'question');
  assert.equal(x.server.recv(x.s), 'question');
  x.world.pass(1);
  assert.deepEqual(x.times(1, 3), [0.041]);
  x.again();
  x.server.setsockopt(x.s, TCP, QUICKACK, 1);
  x.client.send(x.c, 'question');
  x.world.pass(1);
  assert.deepEqual(x.times(1, 3), [0.001]);
});

test('how long the ends of connections are remembered', () => {
  const x = new Scene().join();
  const states = (): number[] => [x.world.ns, x.server.task.netns].map((ns) => [...ns.tcp.all()].map((c) => c.state)).map((s) => s[0] ?? 0);
  x.client.close(x.c);
  x.world.pass(1);
  // FIN_WAIT2 and CLOSE_WAIT.
  assert.deepEqual(states(), [5, 8]);
  x.world.pass(60);
  assert.deepEqual(states(), [0, 8]);
  x.server.close(x.s);
  x.world.pass(1);
  assert.deepEqual(states(), [0, 0]);
  // This time both say goodbye.
  x.join();
  x.client.close(x.c);
  x.world.pass(0.1);
  x.server.close(x.s);
  x.world.pass(1);
  assert.deepEqual(states(), [6, 0]);
  x.world.pass(58);
  assert.deepEqual(states(), [6, 0]);
  x.world.pass(2);
  assert.deepEqual(states(), [0, 0]);
});

test('congestion marks instead of losses', () => {
  const bytes = 3e6;
  const result = (ecn: boolean): { lost: number; resent: number; seconds: number } => {
    const x = new Scene({ rate: 1e6, delay: 0.02, queue: 6e4, marks: true });
    if (ecn) x.world.ns.sysctl.tcp_ecn = 1;
    x.join();
    const before = x.ends[0].lost;
    const { client, server, world } = x;
    client.nonBlocking(x.c);
    server.nonBlocking(x.s);
    const piece = new Uint8Array(50000);
    let got = 0;
    for (let sent = 0; got < bytes; ) {
      for (let n = 1; sent < bytes && n > 0; ) if ((n = client.send(x.c, piece)) > 0) sent += n;
      world.pass(0.01);
      while (server.poll(x.s) & 1) got += server.recvBytes(x.s).length;
      assert.ok(x.time < 60, 'too slow');
    }
    const info = client.getsockopt(x.c, TCP, INFO, 248) as Uint8Array;
    assert.equal((info[5]! & 8) !== 0, ecn);
    return { lost: x.ends[0].lost - before, resent: new DataView(info.buffer, info.byteOffset).getUint32(100, true), seconds: x.time };
  };
  const without = result(false);
  assert.ok(without.lost > 0 && without.resent > 0);
  const marked = result(true);
  // The queue runs over once at most, at the end of slow start.
  assert.ok(marked.lost < without.lost / 2, `${marked.lost} instead of ${without.lost}`);
  for (const r of [without, marked]) assert.ok(r.seconds < 4, `${r.seconds} seconds`);
});

