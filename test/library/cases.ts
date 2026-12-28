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
  const options = { input: large, encoding: 'bytes' } as const;
  const output: Uint8Array = (await linux.exec(['cat'], options)).stdout;
  assert.deepEqual(output, large);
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

test('a full output window can finish before the first read', async ({ linux }) => {
  const size = 1 << 20;
  for (const tty of [false, true]) {
    const head = `head -c ${size} /dev/zero`;
    const p = linux.spawn(tty ? head : `${head}; ${head} >&2`, { tty });
    assert.equal((await p.exit).exitCode, 0);
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const status = await Promise.race([p.done, new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error('still waiting for a reader after exit')), 3000);
      })]);
      assert.equal(status.exitCode, 0);
    } finally {
      clearTimeout(timer);
    }
    assert.equal((await new Response(p.stdout).bytes()).length, size);
    assert.equal((await new Response(p.stderr).bytes()).length, tty ? 0 : size);
  }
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

test('file writes and archives capture their bytes and options when scheduled', async ({ linux: { files } }) => {
  const path = '/capture/data';
  await files.write(path, 'before');
  const bytes = new Uint8Array(8199).subarray(7).fill(65);
  const options = { append: true };
  const writing = files.write(path, bytes, options);
  bytes.fill(66);
  options.append = false;
  await writing;
  const expected = 'before' + 'A'.repeat(8192);
  assert.equal(await files.readText(path), expected);
  const archive = await files.pack('/capture');
  const unpacking = files.unpack(archive, '/restored');
  archive.fill(0);
  await unpacking;
  assert.equal(await files.readText('/restored/data'), expected);
});

test('direct and streamed reads accept the same byte ranges', async ({ linux: { files } }) => {
  await files.write('/range', 'abc');
  for (const n of [-1, 0.5, NaN, -Infinity, 2 ** 53]) {
    for (const options of [{ offset: n }, { length: n }]) {
      await assert.rejects(files.read('/range', options), { code: 'EINVAL' });
      await assert.rejects(Promise.resolve().then(() => files.createReadStream('/range', options)), { code: 'EINVAL' });
    }
  }
  await assert.rejects(files.read('/range', { offset: Infinity }), { code: 'EINVAL' });
  for (const options of [{ offset: 1, length: Infinity }, { length: 0 }, { offset: Number.MAX_SAFE_INTEGER }]) {
    const direct = await files.read('/range', options);
    assert.deepEqual(await new Response(files.createReadStream('/range', options)).bytes(), direct);
  }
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
  const input = new TextEncoder().encode('text\n');
  other.console.write(input);
  input.fill(63, 0, 4);
  assert.match(await hear(other.console.output), /got text/);
  const end = await other.ended;
  assert.equal(end.reason, 'init');
  assert.equal(end.exitCode, 4);
  await assert.rejects(boot({ image: 'alpine', init: ['/sbin/nosuch'] }), { code: 'ENOENT', message: '/sbin/nosuch: no such file or directory' });
});

test('a short-lived init leaves its final console output and exit status', async ({ boot }) => {
  const other = await boot({ image: 'alpine', init: ['/bin/sh', '-c', 'printf first; printf last; exit 37'] });
  assert.deepEqual(await other.ended, { reason: 'init', exitCode: 37, message: '' });
  assert.equal(await hear(other.console.output), 'firstlast');
  await other.shutdown();
  await assert.rejects(boot({ image: 'alpine', init: [] }), { code: 'EINVAL' });
});

test('commands and direct input are captured when scheduled', async ({ linux }) => {
  const args = ['echo', 'one'];
  const first = linux.exec(args);
  args[1] = 'two';
  const second = linux.spawn(args);
  args[1] = 'three';
  assert.equal((await first).stdout, 'one\n');
  assert.equal(await hear(second.stdout), 'two\n');
  const bytes = new Uint8Array((2 << 20) + 19).fill(65).subarray(17);
  const result = linux.exec(['cat'] as const, { input: bytes, encoding: 'bytes' });
  bytes.fill(66);
  const { stdout } = await result;
  assert.equal(stdout.length, bytes.length);
  assert.ok(stdout.every((b) => b === 65));
});

test('exec releases its reader on EOF, error, cancellation and early exit', async ({ linux }) => {
  const normal = new Blob(['hello']).stream();
  assert.equal((await linux.exec(['cat'], { input: normal })).stdout, 'hello');
  assert.equal(normal.locked, false);
  const broken = new ReadableStream<Uint8Array>({ start(c) { c.error(new Error('input failed')); } });
  await assert.rejects(linux.exec(['cat'], { input: broken }), { message: 'input failed' });
  assert.equal(broken.locked, false);
  for (const reason of ['ENOENT', 'ETIMEDOUT', 'OUTPUT_LIMIT', 'abort', 'early']) {
    let cancelled = 0;
    const input = new ReadableStream<string>({
      start(c) { c.enqueue('abc'); },
      cancel() { cancelled++; return Promise.reject(new Error('cleanup')); },
    });
    if (reason === 'early') assert.equal((await linux.exec(['head', '-c', '1'], { input })).stdout, 'a');
    else if (reason === 'abort') {
      const controller = new AbortController();
      const result = linux.exec(['cat'], { input, signal: controller.signal });
      controller.abort();
      await assert.rejects(result, { name: 'AbortError' });
    } else {
      const cmd = reason === 'ENOENT' ? 'nosuch' : reason === 'ETIMEDOUT' ? 'cat' : 'yes';
      await assert.rejects(linux.exec([cmd], { input, maxOutput: 100, timeout: reason === 'ETIMEDOUT' ? 40 : undefined }), { code: reason });
    }
    assert.equal(cancelled, 1);
    assert.equal(input.locked, false);
  }
});

test('a child that inherits stdin sees EOF after exec releases its reader', async ({ linux }) => {
  const input = new ReadableStream<string>({ start(c) { c.enqueue('payload'); } });
  const parent = await linux.exec('exec 3<&0; (cat <&3 >/tmp/partial && mv /tmp/partial /tmp/complete) &', { input, timeout: 5000 });
  assert.equal(parent.exitCode, 0);
  assert.equal(input.locked, false);
  const child = await linux.exec('until test -f /tmp/complete; do sleep 0.01; done; cat /tmp/complete', { timeout: 5000 });
  assert.equal(child.stdout, 'payload');
});

test('statistics separate guest processes, memory, code and standard streams', async ({ linux }) => {
  const before = await linux.stats();
  const cat = linux.spawn(['cat']);
  await cat.pid;
  const during = await linux.stats();
  assert.equal(during.processes.totalStarted, before.processes.totalStarted + 1);
  const writer = cat.stdin.getWriter();
  await writer.write('ß');
  await writer.close();
  assert.equal(await hear(cat.stdout), 'ß');
  await cat.done;
  await linux.exec('printf abc >&2', { maxOutput: 3 });
  const { io, processes, memory, cpu, uptimeMs } = await linux.stats();
  assert.equal(io.stdinBytesTotal - before.io.stdinBytesTotal, 2);
  assert.equal(io.stdoutBytesTotal - before.io.stdoutBytesTotal, 2);
  assert.equal(io.stderrBytesTotal - before.io.stderrBytesTotal, 3);
  assert.equal(io.pendingInputBytes + io.pendingOutputBytes, 0);
  assert.ok(processes.totalExited >= before.processes.totalExited + 2);
  assert.equal(processes.totalStarted - processes.totalExited, processes.running + processes.sleeping + processes.stopped);
  assert.equal(memory.configuredBytes, (memory.allocatedPages + memory.freePages) * memory.pageSize);
  assert.ok(memory.pageCacheBytes > 0);
  assert.ok(cpu.compiledBytesTotal >= cpu.activeWasmBytes && cpu.compiledRegionsTotal >= cpu.activeRegions);
  assert.ok(cpu.decodedPagesTotal > 0 && uptimeMs >= before.uptimeMs);
});

test('shutdown releases pending reads and ends statistics', async ({ boot }) => {
  const other = await boot({ image: 'alpine' });
  const consoleText = hear(other.console.output);
  const reader = other.files.createReadStream('/etc/hosts', { chunkSize: 1 }).getReader();
  const writer = other.files.createWriteStream('/file', { atomic: true }).getWriter();
  await writer.write((await reader.read()).value!);
  const closed = [reader.closed, writer.closed].map((p) => assert.rejects(p, { code: 'SHUT_DOWN' }));
  const input = new ReadableStream<Uint8Array>();
  const stopped = assert.rejects(other.exec(['cat'], { input }), { code: 'SHUT_DOWN' });
  await other.shutdown({ timeout: 0 });
  await stopped;
  await Promise.all(closed);
  assert.equal(await consoleText, '');
  assert.equal(input.locked, false);
  await assert.rejects(other.stats(), { code: 'SHUT_DOWN' });
});

test('stream files by range and replace them on close', async ({ linux }) => {
  const { files } = linux;
  const bytes = new Uint8Array(2 ** 20 + 23).map((_, i) => i * 13);
  await files.write('/streams/source', bytes);
  await files.createReadStream('/streams/source', { offset: 7, length: bytes.length - 11, chunkSize: 50003 })
    .pipeTo(files.createWriteStream('/streams/copy', { mode: 0o600 }));
  assert.deepEqual(await files.read('/streams/copy'), bytes.slice(7, -4));
  assert.equal((await files.stat('/streams/copy')).mode, 0o600);
  const w = files.createWriteStream('/streams/copy', { atomic: true }).getWriter();
  await w.write(bytes);
  assert.equal((await files.stat('/streams/copy')).size, bytes.length - 11);
  await w.close();
  assert.deepEqual(await files.read('/streams/copy'), bytes);
  const aborted = files.createWriteStream('/streams/copy', { atomic: true }).getWriter();
  await aborted.write(Uint8Array.of(0));
  await aborted.abort();
  assert.equal((await files.list('/streams')).length, 2);
  const append = files.createWriteStream('/streams/copy', { append: true }).getWriter();
  await append.write(Uint8Array.of(17));
  await append.close();
  assert.deepEqual(await files.read('/streams/copy', { offset: bytes.length }), Uint8Array.of(17));
  const reader = files.createReadStream('/streams/copy', { chunkSize: 1 }).getReader();
  await reader.read();
  await files.rename('/streams/copy', '/streams/moved');
  assert.deepEqual((await reader.read()).value, bytes.slice(1, 2));
  await reader.cancel();
});

test('a filesystem snapshot starts independent machines after the source shuts down', async ({ boot }) => {
  const source = await boot({ image: 'alpine', memory: 64 });
  await source.exec('echo prepared > /ready; rm /etc/motd');
  const snapshot = await source.snapshot();
  await source.files.write('/ready', 'later');
  await source.shutdown();
  assert.ok(snapshot.size > 0 && snapshot.size < 64 << 20);
  const [a, b] = await snapshot.cloneMany(['blue', 'green'].map((hostname) => ({ memory: 64, hostname, network: false })));
  assert.ok(a && b);
  if (!a || !b) return;
  try {
    assert.equal((await a.exec('cat /ready; hostname > /ready')).stdout, 'prepared\n');
    assert.equal(await b.files.readText('/ready'), 'prepared\n');
    assert.equal(await a.files.readText('/ready'), 'blue\n');
    assert.equal(await b.files.exists('/etc/motd'), false);
    assert.equal((await b.exec('hostname')).stdout, 'green\n');
  } finally {
    await Promise.all([a.shutdown(), b.shutdown()]);
  }
});

test('workload accounting follows children and enforces independent limits', async ({ linux }) => {
  const limited = await linux.exec('ulimit -n', { limits: { openFiles: 30 } });
  assert.equal(limited.stdout, '30\n');
  assert.equal(limited.usage?.bytesWritten, 3);
  assert.ok(limited.usage!.peakMemoryBytes > 0);
  assert.ok((await linux.exec('echo hi | cat', { limits: { processes: 1 } })).exitCode !== 0);
  const loop = await linux.exec('while :; do :; done', { limits: { cpuTimeMs: 30 }, timeout: 10000 });
  assert.equal(loop.signal, 'SIGKILL');
  assert.equal(loop.usage?.limitReached, 'cpuTimeMs');
  const writer = linux.spawn('yes > /dev/null & wait', { limits: { writtenBytes: 4096 } });
  assert.equal((await writer.done).usage?.limitReached, 'writtenBytes');
  await assert.rejects(linux.exec('echo hi', { limits: { openFiles: 1 } }), { code: 'EINVAL' });
  assert.equal((await linux.exec('echo hi | cat')).stdout, 'hi\n');
});

test('a background child can finish writing after the parent settles', async ({ linux }) => {
  const p = linux.spawn('(sleep 0.1; echo child) & echo parent');
  await p.done;
  assert.equal(await hear(p.stdout), 'parent\nchild\n');
});

test('aborted streams and failed replacements clean up staging files', async ({ linux }) => {
  const { files } = linux;
  await files.mkdir('/stage/dir');
  const failed = files.createWriteStream('/stage/dir', { atomic: true }).getWriter();
  await failed.write(Uint8Array.of(7));
  await assert.rejects(failed.close(), { code: 'EISDIR' });
  const signal = new AbortController();
  const writer = files.createWriteStream('/stage/out', { signal: signal.signal, atomic: true }).getWriter();
  await writer.write(Uint8Array.of(9));
  signal.abort();
  await assert.rejects(writer.closed, { name: 'AbortError' });
  assert.deepEqual((await files.list('/stage')).map((e) => e.name), ['dir']);
  const reader = files.createReadStream('/etc/hosts', { signal: signal.signal }).getReader();
  await assert.rejects(reader.read(), { name: 'AbortError' });
});

test('atomic writes stay with the directory where they started', async ({ linux: { files } }) => {
  const bytes = new TextEncoder().encode('new');
  await files.write('/moving/value', 'old');
  const save = files.createWriteStream('/moving/value', { atomic: true }).getWriter();
  const discard = files.createWriteStream('/moving/unused', { atomic: true }).getWriter();
  await Promise.all([save.write(bytes), discard.write(bytes)]);
  await files.rename('/moving', '/moved');
  await files.write('/moving/value', 'other');
  await save.close();
  await discard.abort();
  assert.equal(await files.readText('/moving/value'), 'other');
  assert.equal(await files.readText('/moved/value'), 'new');
  assert.deepEqual((await files.list('/moved')).map((entry) => entry.name), ['value']);
});

test('an atomic writer only publishes or removes its own staged file', async ({ linux: { files } }) => {
  for (const action of ['close', 'abort']) {
    const dir = '/replacement-' + action;
    await files.write(dir + '/value', 'original');
    const writer = files.createWriteStream(dir + '/value', { atomic: true }).getWriter();
    await writer.write(Uint8Array.of(65));
    const staged = dir + '/' + (await files.list(dir)).find((e) => e.name !== 'value')!.name;
    await files.rename(staged, dir + '/saved');
    await files.write(staged, 'other');
    if (action === 'close') await assert.rejects(writer.close(), { code: 'ENOENT' });
    else await writer.abort();
    assert.equal(await files.readText(dir + '/value'), 'original');
    assert.equal(await files.readText(dir + '/saved'), 'A');
    assert.equal(await files.readText(staged), 'other');
  }
});
