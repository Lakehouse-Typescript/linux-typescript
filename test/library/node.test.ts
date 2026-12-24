import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { pathToFileURL } from 'node:url';
import { boot } from '../../src/node.ts';
import type { Linux } from '../../src/node.ts';
import { online } from './support.ts';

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

test('programs give back output and exit code', options, async () => {
  assert.deepEqual(await linux.exec(['uname', '-m']), { exitCode: 0, signal: null, stdout: 'riscv64\n', stderr: '' });
  assert.deepEqual(await linux.exec('echo out; echo err >&2; exit 3'), { exitCode: 3, signal: null, stdout: 'out\n', stderr: 'err\n' });
  assert.deepEqual(await linux.exec('kill -9 $$'), { exitCode: 137, signal: 'SIGKILL', stdout: '', stderr: '' });
  assert.equal((await linux.exec('echo $GREETING $X; hostname; pwd; id -un', { env: { X: 'there' }, cwd: '/new/place', user: 'nobody' })).stdout, 'hi there\nbox\n/new/place\nnobody\n');
  // Something that stays in the background does not hold it up.
  assert.equal((await linux.exec('sleep 1000 & echo started')).stdout, 'started\n');
});

test('input of any kind and size', options, async () => {
  const large = new Uint8Array(3e6).map((_, i) => i * 7);
  assert.equal((await linux.exec(['cat'], { input: 'ü\n' })).stdout, 'ü\n');
  assert.deepEqual((await linux.exec(['cat'], { input: large, encoding: 'bytes' })).stdout, large);
  assert.deepEqual((await linux.exec(['cat'], { input: new Blob([large]).stream(), encoding: 'bytes' })).stdout, large);
  // A program that does not want it all.
  assert.equal((await linux.exec(['head', '-c', '3'], { input: 'abc'.repeat(1e6) })).stdout, 'abc');
});

test('what goes wrong says why', options, async () => {
  await assert.rejects(linux.exec(['nosuch']), { name: 'LinuxError', code: 'ENOENT', message: 'nosuch: no such file or directory' });
  await assert.rejects(linux.exec(['/etc/passwd']), { code: 'EACCES' });
  await assert.rejects(linux.exec(['sleep', '9'], { timeout: 50 }), { code: 'ETIMEDOUT' });
  await assert.rejects(linux.exec(['yes'], { maxOutput: 1000 }), { code: 'OUTPUT_LIMIT' });
  await assert.rejects(linux.exec(['sleep', '9'], { signal: AbortSignal.timeout(50) }), { name: 'TimeoutError' });
  await assert.rejects(linux.spawn(['nosuch']).exit, { code: 'ENOENT' });
  await assert.rejects(linux.files.read('/nosuch'), { code: 'ENOENT', message: '/nosuch: no such file or directory' });
  assert.equal((await linux.exec('ps | grep -c "[s]leep 9"')).stdout, '0\n');
  await assert.rejects(boot({ image: './nosuch.tar' }), { code: 'ENOENT' });
});

test('a terminal', options, async () => {
  const p = linux.spawn(['sh'], { tty: { columns: 100, rows: 30 } });
  const writer = p.stdin.getWriter();
  await writer.write('stty size; tty\n');
  let seen = '';
  for await (const chunk of p.stdout) {
    seen += new TextDecoder().decode(chunk);
    if (/pts\/\d+\r\n.*# (\x1b\[6n)?$/s.test(seen) && !seen.includes('resized')) {
      p.resize({ columns: 50, rows: 20 });
      await writer.write('echo resized; stty size; exit 5\n');
    }
  }
  assert.match(seen, /30 100\r\n\/dev\/pts\/\d/);
  assert.match(seen, /20 50\r\n/);
  assert.deepEqual(await p.exit, { exitCode: 5, signal: null });
});

test('a slow reader holds up the program and not the memory', options, async () => {
  const p = linux.spawn('yes | head -c 5000000; echo end >&2');
  let ended = false;
  void (async () => {
    for await (const _ of p.stderr) ended = true;
  })();
  await linux.exec(['sleep', '0.3']);
  assert.equal(ended, false);
  let n = 0;
  for await (const chunk of p.stdout) n += chunk.length;
  assert.equal(n, 5000000);
  assert.equal((await p.exit).exitCode, 0);
});

test('files', options, async () => {
  const { files } = linux;
  await files.write('/deep/down/text', 'one\n', { mode: 0o600 });
  await files.write('/deep/down/text', 'two\n', { append: true });
  assert.equal(await files.readText('/deep/down/text'), 'one\ntwo\n');
  assert.equal(new TextDecoder().decode(await files.read('/deep/down/text', { offset: 4, length: 2 })), 'tw');
  assert.equal((await linux.exec('stat -c "%a %s" /deep/down/text')).stdout, '600 8\n');
  await files.symlink('text', '/deep/down/link');
  assert.equal((await files.lstat('/deep/down/link')).type, 'symlink');
  assert.equal((await files.stat('/deep/down/link')).size, 8);
  assert.equal(await files.readlink('/deep/down/link'), 'text');
  assert.deepEqual((await files.list('/deep/down')).map((e) => `${e.name} ${e.type}`), ['link symlink', 'text file']);
  await files.chmod('/deep/down/text', 0o640);
  await files.chown('/deep/down/text', 5, 6);
  const archive = await files.pack('/deep');
  await files.unpack(archive, '/copy');
  const s = await files.stat('/copy/down/text');
  assert.deepEqual([s.mode, s.uid, s.gid, s.size], [0o640, 5, 6, 8]);
  await files.rename('/copy/down/text', '/copy/moved');
  assert.equal(await files.exists('/copy/moved'), true);
  await assert.rejects(files.remove('/copy'), { code: 'ENOTEMPTY' });
  await files.remove('/copy', { recursive: true });
  assert.equal(await files.exists('/copy'), false);
  assert.match(await files.readText('/proc/version'), /Linux version/);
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

test('shutdown asks first and then insists', options, async () => {
  const other = await boot({ image: 'alpine' });
  const polite = other.spawn('trap "echo bye; exit 7" TERM; echo ready; while true; do sleep 0.05; done');
  const stubborn = other.spawn('trap "" TERM; echo ready; while true; do sleep 1; done');
  const reader = polite.stdout.getReader();
  await reader.read();
  await stubborn.stdout.getReader().read();
  await other.shutdown({ timeout: 300 });
  assert.equal(new TextDecoder().decode((await reader.read()).value), 'bye\n');
  assert.equal((await polite.exit).exitCode, 7);
  assert.equal((await stubborn.exit).signal, 'SIGKILL');
  assert.deepEqual(await other.ended, { reason: 'shutdown', exitCode: 0, message: '' });
  await assert.rejects(other.exec(['true']), { code: 'SHUT_DOWN' });
});

test('a program that wants to be the first', options, async () => {
  const other = await boot({ image: 'alpine', init: ['/bin/sh', '-c', 'echo console works; read line; echo "got $line"; exit 4'] });
  const reader = other.console.output.getReader();
  let seen = '';
  while (!seen.includes('works')) seen += new TextDecoder().decode((await reader.read()).value);
  other.console.write('text\n');
  while (!seen.includes('got text')) seen += new TextDecoder().decode((await reader.read()).value);
  const end = await other.ended;
  assert.equal(end.reason, 'init');
  assert.equal(end.exitCode, 4);
});

test('Node ends when nobody waits for the machine', options, () => {
  const script = join(top, 'end.ts');
  writeFileSync(script, `import { boot } from ${JSON.stringify(new URL('../../src/node.ts', import.meta.url).href)};\nconst l = await boot();\nawait l.exec('sleep 1000 >/dev/null 2>&1 &');\nconsole.log((await l.exec('sleep 0.2; echo done')).stdout);`);
  const r = spawnSync(process.execPath, [script], { timeout: 20000 });
  assert.equal(r.stdout.toString(), 'done\n\n', r.stderr.toString());
  assert.equal(r.status, 0);
});
