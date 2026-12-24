/**
 * TCP over cables of all kinds, in virtual time. NET_SEEDS=200 tries more of them,
 * NET_SEED=17 repeats one.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { Blocking } from '../../src/kernel/wait.ts';
import { StructWriter } from '../../src/lib/struct.ts';
import { between, cable, dice, pick } from './support/link.ts';
import type { Dice, Quality } from './support/link.ts';
import { inet, World } from './support/program.ts';
import type { Program } from './support/program.ts';

const pattern = (seed: number, at: number, n: number): Uint8Array => {
  const b = new Uint8Array(n);
  for (let i = 0; i < n; i++) b[i] = ((at + i) * 131 + ((at + i) >> 8) * 7 + seed) & 255;
  return b;
};

function* send(p: Program, fd: number, seed: number, total: number, d: Dice, abandon: { stop: boolean }): Blocking<void> {
  for (let at = 0; at < total && !abandon.stop; ) {
    const size = Math.min(total - at, d() < 0.3 ? between(d, 1, 200) : between(d, 1, 200000));
    const n = yield* p.step('sendto', fd, pattern(seed, at, size), size, d() < 0.1 ? 0x8000 : 0, 0, 0);
    assert.ok(n > 0 && n <= size, `send ${n}`);
    at += n;
    if (d() < 0.02) yield* rest(p, d() * 0.5);
  }
  assert.equal(yield* p.step('shutdown', fd, 1), 0);
}
function* receive(p: Program, fd: number, seed: number, total: number, d: Dice): Blocking<void> {
  const slow = d() < 0.2;
  for (let at = 0; ; ) {
    const size = pick(d, 1, 100, 5000, 65536, 300000);
    const buf = p.room(size);
    const n = yield* p.step('recvfrom', fd, buf, size, 0, 0, 0);
    assert.ok(n >= 0, `recv ${n}`);
    if (n === 0) {
      assert.equal(at, total);
      return;
    }
    const got = p.task.mem.read(buf, n);
    assert.ok(Buffer.compare(got, pattern(seed, at, n)) === 0, `wrong bytes at ${at}`);
    at += n;
    if (d() < (slow ? 0.1 : 0.005)) yield* rest(p, d() * 0.3);
  }
}
function* rest(p: Program, seconds: number): Blocking<void> {
  yield* p.task.kernel.sleep(p.task, [], { deadline: p.task.kernel.now() + seconds * 1e9 });
}
const linger = (seconds: number): Uint8Array => new StructWriter(8).u32(1).u32(seconds).bytes;

function run(seed: number): { seconds: number; bytes: number; lost: number } | null {
  const d = dice(seed);
  const w = new World();
  w.kernel.random = (n) => Uint8Array.from({ length: n }, () => d() * 256);
  const far = w.namespace();
  const bad = pick(d, 0, 0.01, 0.03, 0.1, 0.2);
  const delay = pick(d, 0.0001, 0.005, 0.05, 0.3);
  const quality: Quality = {
    rate: pick(d, 1e5, 1e6, 1e7, 1e9), delay, jitter: pick(d, 0, 0, delay / 10, delay * 2), loss: bad * d(),
    duplicate: pick(d, 0, 0, 0.1), damage: pick(d, 0, 0, 0.02), queue: pick(d, 2e4, 1e5, 1e6), marks: d() < 0.3,
  };
  const [a, b] = cable(w.ns, far, quality, d, pick(d, 576, 1280, 1500, 1500, 9000));
  for (const ns of [w.ns, far]) {
    const { sysctl } = ns;
    if (d() < 0.2) sysctl.tcp_sack = 0;
    if (d() < 0.2) sysctl.tcp_timestamps = 0;
    if (d() < 0.2) sysctl.tcp_window_scaling = 0;
    if (d() < 0.3) sysctl.tcp_ecn = 1;
  }
  if (process.env.NET_DUMP) {
    for (const [name, end] of [['>', a], ['<', b]] as const) end.watch = (f) => (console.log(name, (w.kernel.now() / 1e9 - 1).toFixed(6), describe(f)), false);
  }
  const v6 = a.mtu >= 1280 && d() < 0.3;
  const client = w.program();
  const server = w.program({ netns: far });
  const l = server.listen(inet(v6 ? '::' : '0.0.0.0', 80));
  const c = client.socket(v6 ? 10 : 2, 1);
  if (d() < 0.3) client.setsockopt(c, 1, 7, between(d, 2000, 200000));
  if (d() < 0.3) client.setsockopt(c, 1, 8, between(d, 2000, 200000));
  if (d() < 0.3) server.setsockopt(l, 1, 8, between(d, 2000, 200000));
  if (d() < 0.3) client.setsockopt(c, 6, 1, 1);
  const scale = Math.min(1, quality.rate / 1e6) * (bad > 0.05 ? 0.2 : 1) * (delay > 0.1 ? 0.3 : 1);
  const up = Math.floor(d() * 1e6 * scale);
  const down = d() < 0.4 ? 0 : Math.floor(d() * 1e6 * scale);
  const begin = w.kernel.now();
  const accepted = server.start('accept', l, 0, 0);
  const connected = client.start('connect', c, inet(v6 ? 'fd09::2' : '10.9.0.2', 80), v6 ? 28 : 16);
  while (!(connected.done && accepted.done) && w.kernel.tick(begin + 400e9));
  if (!(connected.done && accepted.done)) {
    // With very bad luck every try is lost.
    assert.ok(quality.loss > 0.05 && a.lost + b.lost >= 4, 'no connection');
    return null;
  }
  assert.equal(connected.value, 0);
  const s = accepted.value!;
  const no = { stop: false };
  const jobs = [
    w.kernel.spawn(send(client.thread(), c, 1, up, d, no)), w.kernel.spawn(receive(server.thread(), s, 1, up, d)),
    w.kernel.spawn(send(server.thread(), s, 2, down, d, no)), w.kernel.spawn(receive(client.thread(), c, 2, down, d)),
  ];
  const limit = begin + 4000e9;
  while (!jobs.every((j) => j.done)) {
    const more = w.kernel.tick(limit);
    for (const j of jobs) if (j.error) throw j.error;
    if (!more) {
      const states = [client.getsockopt(c, 6, 11, 300), server.getsockopt(s, 6, 11, 300)].map((i) => (typeof i === 'string' ? i : i[0]));
      throw new Error(`stuck: ${jobs.map((j) => j.done)} states ${states}`);
    }
  }
  const seconds = (w.kernel.now() - begin) / 1e9;
  if (d() < 0.2) client.setsockopt(c, 1, 13, linger(0));
  client.close(c);
  server.close(s);
  server.close(l);
  // Whatever happens to the last segments, nothing may stay behind.
  w.pass(2000);
  assert.deepEqual([w.ns, far].map((ns) => [...ns.tcp.all()].length), [0, 0]);
  return { seconds, bytes: up + down, lost: a.lost + b.lost };
}

/** One line for a frame, for NET_DUMP=1. */
function describe(f: Uint8Array): string {
  const dv = new DataView(f.buffer, f.byteOffset);
  const type = dv.getUint16(12);
  if (type === 0x806) return 'arp';
  const v4 = type === 0x800;
  const at = 14 + (v4 ? (f[14]! & 15) * 4 : 40);
  if (f[v4 ? 23 : 20] !== 6) return `protocol ${f[v4 ? 23 : 20]}`;
  const flags = f[at + 13]!;
  const names = [...'FSRPAUEC'].filter((_, i) => flags & (1 << i)).join('');
  const length = (v4 ? dv.getUint16(16) + 14 : dv.getUint16(18) + 54) - at - (f[at + 12]! >> 4) * 4;
  return `${names} seq ${dv.getUint32(at + 4)} +${length} ack ${dv.getUint32(at + 8)} win ${dv.getUint16(at + 14)} ${Buffer.from(f.subarray(at + 20, at + (f[at + 12]! >> 4) * 4)).toString('hex')}`;
}

const only = process.env.NET_SEED;
const count = only ? 1 : Number(process.env.NET_SEEDS ?? 40);
test(`${count} links`, () => {
  let failed = 0;
  for (let i = 0; i < count; i++) {
    const seed = only ? Number(only) : i + Number(process.env.NET_FIRST ?? 1);
    try {
      const r = run(seed);
      if (!r) failed++;
      else if (process.env.NET_LOG) console.log(seed, r.seconds.toFixed(2), r.bytes, r.lost);
    } catch (e) {
      throw new Error(`NET_SEED=${seed}: ${(e as Error).message}`, { cause: e });
    }
  }
  assert.ok(failed <= count / 100 + 1, `${failed} without a connection`);
});
