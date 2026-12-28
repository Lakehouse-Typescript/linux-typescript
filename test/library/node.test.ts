import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { pathToFileURL } from 'node:url';
import { NodeNetwork } from '../../src/host/net-node.ts';
import { boot } from '../../src/node.ts';
import type { Linux } from '../../src/node.ts';
import { cases } from './cases.ts';
import { online, remote } from './support.ts';

const options = { skip: !(await online()) && 'Docker Hub cannot be reached' };
const top = mkdtempSync(join(tmpdir(), 'linux-ts-test-'));
let linux: Linux;
before(async () => {
  if (!options.skip) linux = await boot({ image: 'alpine', env: { GREETING: 'hi' }, hostname: 'box' });
});
after(async () => {
  await linux?.shutdown();
  rmSync(top, { recursive: true });
});

const world = { get linux() { return linux; }, boot };
for (const c of cases) test(c.name, options, () => c.run(world));

test('the same with the machine at the other end of a channel', options, async (t) => {
  const far = await remote({ env: { GREETING: 'hi' }, hostname: 'box' });
  for (const c of cases) await t.test(c.name, () => c.run({ linux: far, boot: remote }));
  await far.shutdown();
});

test('the network in both directions', options, async () => {
  await linux.files.write('/serve', 'while true; do printf "HTTP/1.0 200 OK\\r\\n\\r\\nserved" | nc -l -p 80; done');
  await linux.exec('sh /serve >/dev/null 2>&1 &');
  const f = await linux.forward({ host: 0, guest: 80 });
  let answer = '';
  for (let i = 0; i < 50 && answer === ''; i++) answer = await fetch(`http://127.0.0.1:${f.port}/`).then((r) => r.text()).catch(() => '');
  assert.equal(answer, 'served');
  await assert.rejects(linux.forward({ host: f.port, guest: 80 }), { code: 'EADDRINUSE' });
  f.close();
  // Services of this computer are only there for machines that may use them.
  const server = createServer((_, res) => res.end('hello'));
  await new Promise<void>((done) => server.listen(0, '127.0.0.1', done));
  const url = `http://10.0.2.2:${(server.address() as AddressInfo).port}/`;
  assert.notEqual((await linux.exec(['wget', '-T', '2', '-qO-', url])).exitCode, 0);
  const other = await boot({ image: 'alpine', network: { loopback: true } });
  assert.equal((await other.exec(['wget', '-qO-', url])).stdout, 'hello');
  await other.shutdown();
  server.close();
});

test('a port that finishes opening after shutdown is free to bind again', options, async (t) => {
  const other = await boot({ memory: 64 });
  const ready = Promise.withResolvers<void>();
  const host = new NodeNetwork();
  const listen = host.listen.bind(host);
  const delayed = t.mock.method(NodeNetwork.prototype, 'listen', async (...args: Parameters<typeof listen>) => {
    await ready.promise;
    return listen(...args);
  });
  const opening = assert.rejects(other.forward({ host: 0, guest: 80 }), { code: 'SHUT_DOWN' });
  await other.shutdown({ timeout: 0 });
  await opening;
  ready.resolve();
  const listener = await delayed.mock.calls[0]!.result!;
  t.after(() => listener.close());
  delayed.mock.restore();
  const rebound = await linux.forward({ host: listener.port, guest: 80 });
  rebound.close();
});

test('a disk keeps everything, and only one machine uses it', options, async () => {
  const disk = join(top, 'my.img');
  const first = await boot({ image: 'alpine', disk, diskSize: 2 ** 30 });
  await first.exec('echo kept > /root/file; sleep 100 &');
  await assert.rejects(boot({ disk }), { code: 'EBUSY' });
  await first.shutdown();
  assert.ok(!existsSync(`${disk}.lock`));
  const check = spawnSync('e2fsck', ['-fn', disk]);
  if (!check.error) assert.equal(check.status, 0, check.stdout.toString());
  const second = await boot({ disk });
  assert.equal((await second.exec('cat /root/file; df -m / | tail -1 | awk \'{print ($2 > 900 && $2 < 1024)}\'')).stdout, 'kept\n1\n');
  assert.deepEqual(second.config.command, ['/bin/sh']);
  await second.shutdown();
  // The same disk as an image: changes are gone afterwards.
  const third = await boot({ image: disk });
  await third.exec('echo gone > /root/file');
  await third.shutdown();
  const fourth = await boot({ image: pathToFileURL(disk) });
  assert.equal(await fourth.files.readText('/root/file'), 'kept\n');
  await fourth.shutdown();
});

test('a failed boot leaves a persistent disk available for the next boot', options, async () => {
  const disk = join(top, 'retry.img');
  const settings = { disk, diskSize: 64 << 20, memory: 64, network: false };
  await assert.rejects(boot({ ...settings, mounts: [{ host: join(top, 'missing'), guest: '/data' }] }), { code: 'ENOENT' });
  assert.equal(existsSync(disk), false);
  assert.equal(existsSync(`${disk}.lock`), false);
  await assert.rejects(boot({ ...settings, init: [] }), { code: 'EINVAL' });
  assert.equal(existsSync(`${disk}.lock`), false);
  const retry = await boot(settings);
  await retry.shutdown();
});

test('shutdown discards both open and queued atomic writes', options, async () => {
  const settings = { disk: join(top, 'staging.img'), diskSize: 64 << 20, memory: 64, network: false };
  const first = await boot(settings);
  await first.files.write('/data/old', 'keep');
  const open = first.files.createWriteStream('/data/old', { atomic: true }).getWriter();
  await open.write(Uint8Array.of(1));
  const discarded = assert.rejects(open.closed, { code: 'SHUT_DOWN' });
  await first.files.rename('/data', '/renamed');
  const queued = first.files.createWriteStream('/renamed/new', { atomic: true }).getWriter();
  const failed = assert.rejects(queued.closed, { code: 'SHUT_DOWN' });
  await first.shutdown();
  await Promise.all([discarded, failed]);
  const second = await boot(settings);
  try {
    assert.deepEqual((await second.files.list('/renamed')).map((entry) => entry.name), ['old']);
    assert.equal(await second.files.readText('/renamed/old'), 'keep');
  } finally {
    await second.shutdown();
  }
});

test('Node ends when nobody waits for the machine', options, () => {
  const script = join(top, 'end.ts');
  writeFileSync(script, `import { boot } from ${JSON.stringify(new URL('../../src/node.ts', import.meta.url).href)};\nconst l = await boot();\nawait l.exec('sleep 1000 >/dev/null 2>&1 &');\nconsole.log((await l.exec('sleep 0.2; echo done')).stdout);`);
  const r = spawnSync(process.execPath, [script], { timeout: 20000 });
  assert.equal(r.stdout.toString(), 'done\n\n', r.stderr.toString());
  assert.equal(r.status, 0);
});

test('stdin accepts reusable buffers and offset views', options, async () => {
  for (const bytes of [Buffer.alloc(8192), Buffer.allocUnsafe(8200).subarray(5, 8197), new Uint8Array(8200).subarray(5, 8197)]) {
    const p = linux.spawn(['cat']);
    const output = new Response(p.stdout).bytes();
    const writer = p.stdin.getWriter();
    for (const value of [65, 66, 67]) await writer.write(bytes.fill(value));
    bytes.fill(0);
    await writer.close();
    const want = Buffer.concat([65, 66, 67].map((v) => Buffer.alloc(8192, v)));
    assert.deepEqual(Buffer.from(await output), want);
    const direct = linux.exec(['cat'], { input: bytes.fill(68) });
    bytes.fill(69);
    assert.equal((await direct).stdout, 'D'.repeat(8192));
  }
});

test('a partial pipe write stays ahead of queued input and counts each byte once', options, async () => {
  const before = (await linux.stats()).io;
  const cat = linux.spawn(['cat']);
  const output = new Response(cat.stdout).bytes();
  const writer = cat.stdin.getWriter();
  const large = 3 * 65536 + 7;
  const bytes = Uint8Array.from({ length: large + 2049 }, (_, i) => i * 71);
  await writer.write(bytes.subarray(0, large));
  for (let i = large; i < bytes.length; i++) await writer.write(bytes.subarray(i, i + 1));
  await writer.close();
  assert.deepEqual(await output, bytes);
  assert.equal((await cat.done).exitCode, 0);
  const { io } = await linux.stats();
  assert.equal(io.stdinBytesTotal - before.stdinBytesTotal, bytes.length);
  assert.equal(io.pendingInputBytes, 0);
});

test('a stream can hand over successive slices of a reusable Node buffer', options, async () => {
  const block = Buffer.allocUnsafe(8197).subarray(5);
  let next = 65;
  const input = new ReadableStream<Uint8Array>({
    pull(c) {
      if (next > 67) c.close();
      else c.enqueue(block.fill(next++));
    },
  }, { highWaterMark: 0 });
  const result = await linux.exec(['cat'], { input });
  assert.equal(result.stdout, ['A', 'B', 'C'].map((s) => s.repeat(8192)).join(''));
});

test('a persistent disk snapshot sees dirty files and stays independent', options, async () => {
  const source = await boot({ disk: join(top, 'snapshot.img'), diskSize: 64 << 20, memory: 64, network: false });
  try {
    await source.files.write('/first', 'saved');
    const snapshot = await source.snapshot();
    await source.files.write('/first', 'later');
    const copy = await snapshot.clone({ memory: 64, network: false });
    try {
      assert.equal(await copy.files.readText('/first'), 'saved');
      await copy.files.remove('/first');
      assert.equal(await source.files.readText('/first'), 'later');
    } finally {
      await copy.shutdown();
    }
  } finally {
    await source.shutdown();
  }
});

test('invalid JIT budgets fail before boot', async () => {
  for (const n of [-1, Infinity, 1.5, NaN]) await assert.rejects(boot({ jit: { maxCodeBytes: n } }), { code: 'EINVAL' });
});

test('concurrent launches see same-size account file edits and removals', options, async () => {
  const guest = await boot({ memory: 64, network: false });
  try {
    const accounts = async (n: number) => {
      await guest.files.write('/etc/passwd', `alice:x:100${n}:2000::/home/alice:/bin/sh\n`);
      await guest.files.write('/etc/group', `staff:x:300${n}:alice\n`);
    };
    const check = async (n: number) => {
      const result = await guest.exec('id -u; id -G', { user: 'alice' });
      assert.equal(result.exitCode, 0);
      assert.equal(result.stdout, `100${n}\n2000 300${n}\n`);
    };
    for (const n of [1, 2]) {
      await accounts(n);
      await Promise.all(Array.from({ length: 8 }, () => check(n)));
    }
    await guest.files.remove('/etc/group');
    await assert.rejects(guest.exec('true', { user: 'alice:staff' }), { code: 'EINVAL' });
    await guest.files.remove('/etc/passwd');
    await assert.rejects(guest.exec('true', { user: 'alice' }), { code: 'EINVAL' });
  } finally {
    await guest.shutdown();
  }
});
