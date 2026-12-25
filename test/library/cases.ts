/** What works the same wherever the machine runs. test/library/node.test.ts and browser.test.ts go through these. */
import type { BootOptions, Linux, LinuxProcess } from '../../src/api.ts';
import { assert } from './check.ts';

export interface World {
  /** A running Alpine called "box" with GREETING=hi. */
  linux: Linux;
  /** Start another one. */
  boot(options?: BootOptions): Promise<Linux>;
}
export const cases: { name: string; run: (world: World) => Promise<void> }[] = [];
const test = (name: string, run: (world: World) => Promise<void>): void => void cases.push({ name, run });

/** Text from a program, for as long as `more` wants it. Streams are not iterable in all browsers. */
async function hear(stream: LinuxProcess['stdout'], more: (text: string) => unknown = () => true): Promise<string> {
  const reader = stream.getReader();
  const decoder = new TextDecoder();
  let text = '';
  for (;;) {
    const { done, value } = await reader.read();
    text += decoder.decode(value, { stream: true });
    if (done || (await more(text)) === false) break;
  }
  reader.releaseLock();
  return text;
}

test('programs give back output and exit code', async ({ linux }) => {
  assert.deepEqual(await linux.exec(['uname', '-m']), { exitCode: 0, signal: null, stdout: 'riscv64\n', stderr: '' });
  assert.deepEqual(await linux.exec('echo out; echo err >&2; exit 3'), { exitCode: 3, signal: null, stdout: 'out\n', stderr: 'err\n' });
  assert.deepEqual(await linux.exec('kill -9 $$'), { exitCode: 137, signal: 'SIGKILL', stdout: '', stderr: '' });
  assert.equal((await linux.exec('echo $GREETING $X; hostname; pwd; id -un', { env: { X: 'there' }, cwd: '/new/place', user: 'nobody' })).stdout, 'hi there\nbox\n/new/place\nnobody\n');
  // Something that stays in the background does not hold it up.
  assert.equal((await linux.exec('sleep 1000 & echo started')).stdout, 'started\n');
});

test('input of any kind and size', async ({ linux }) => {
  const large = new Uint8Array(3e6).map((_, i) => i * 7);
  assert.equal((await linux.exec(['cat'], { input: 'ü\n' })).stdout, 'ü\n');
  assert.deepEqual((await linux.exec(['cat'], { input: large, encoding: 'bytes' })).stdout, large);
  assert.deepEqual((await linux.exec(['cat'], { input: new Blob([large]).stream(), encoding: 'bytes' })).stdout, large);
  // A program that does not want it all.
  assert.equal((await linux.exec(['head', '-c', '3'], { input: 'abc'.repeat(1e6) })).stdout, 'abc');
});

test('what goes wrong says why', async ({ linux }) => {
  await assert.rejects(linux.exec(['nosuch']), { name: 'LinuxError', code: 'ENOENT', message: 'nosuch: no such file or directory' });
  await assert.rejects(linux.exec(['/etc/passwd']), { code: 'EACCES' });
  await assert.rejects(linux.exec(['id'], { user: 'nosuch' }), { code: 'EINVAL', message: 'there is no user nosuch in the machine' });
  await assert.rejects(linux.exec(['sleep', '9'], { timeout: 50 }), { code: 'ETIMEDOUT' });
  await assert.rejects(linux.exec(['yes'], { maxOutput: 1000 }), { code: 'OUTPUT_LIMIT' });
  await assert.rejects(linux.exec(['sleep', '9'], { signal: AbortSignal.timeout(50) }), { name: 'TimeoutError' });
  await assert.rejects(linux.spawn(['nosuch']).exit, { code: 'ENOENT' });
  await assert.rejects(linux.files.read('/nosuch'), { code: 'ENOENT', message: '/nosuch: no such file or directory' });
  assert.equal((await linux.exec('ps | grep -c "[s]leep 9"')).stdout, '0\n');
});

test('a terminal', async ({ linux }) => {
  const p = linux.spawn(['sh'], { tty: { columns: 100, rows: 30 } });
  const writer = p.stdin.getWriter();
  await writer.write('stty size; tty\n');
  const seen = await hear(p.stdout, async (seen) => {
    if (/pts\/\d+\r\n.*# (\x1b\[6n)?$/s.test(seen) && !seen.includes('resized')) {
      p.resize({ columns: 50, rows: 20 });
      await writer.write('echo resized; stty size; exit 5\n');
    }
  });
  assert.match(seen, /30 100\r\n\/dev\/pts\/\d/);
  assert.match(seen, /20 50\r\n/);
  assert.deepEqual(await p.exit, { exitCode: 5, signal: null });
});

test('a slow reader holds up the program and not the memory', async ({ linux }) => {
  const p = linux.spawn('yes | head -c 5000000; echo end >&2');
  let ended = false;
  void hear(p.stderr, () => (ended = true));
  await linux.exec(['sleep', '0.3']);
  assert.equal(ended, false);
  assert.equal((await hear(p.stdout)).length, 5000000);
  assert.equal((await p.exit).exitCode, 0);
});

test('files', async ({ linux }) => {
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

test('shutdown asks first and then insists', async ({ boot }) => {
  const other = await boot({ image: 'alpine' });
  const polite = other.spawn('trap "echo bye; exit 7" TERM; echo ready; while true; do sleep 0.05; done');
  const stubborn = other.spawn('trap "" TERM; echo ready; while true; do sleep 1; done');
  await hear(polite.stdout, () => false);
  await hear(stubborn.stdout, () => false);
  await other.shutdown({ timeout: 300 });
  assert.equal(await hear(polite.stdout), 'bye\n');
  assert.equal((await polite.exit).exitCode, 7);
  assert.equal((await stubborn.exit).signal, 'SIGKILL');
  assert.deepEqual(await other.ended, { reason: 'shutdown', exitCode: 0, message: '' });
  await assert.rejects(other.exec(['true']), { code: 'SHUT_DOWN' });
});

test('a program that wants to be the first', async ({ boot }) => {
  const other = await boot({ image: 'alpine', init: ['/bin/sh', '-c', 'echo console works; read line; echo "got $line"; exit 4'] });
  await hear(other.console.output, (seen) => !seen.includes('works'));
  other.console.write('text\n');
  await hear(other.console.output, (seen) => !seen.includes('got text'));
  const end = await other.ended;
  assert.equal(end.reason, 'init');
  assert.equal(end.exitCode, 4);
  await assert.rejects(boot({ image: 'alpine', init: ['/sbin/nosuch'] }), { code: 'ENOENT', message: '/sbin/nosuch: no such file or directory' });
});

