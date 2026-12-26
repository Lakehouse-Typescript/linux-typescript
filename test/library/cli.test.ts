import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { mkdirSync, mkdtempSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';
import { setTimeout } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { Options, parsePublish, parseSize, parseVolume, UsageError } from '../../src/cli/options.ts';
import { online } from './support.ts';

const options = { skip: !(await online()) && 'Docker Hub cannot be reached' };
const cli = fileURLToPath(new URL('../../src/cli.ts', import.meta.url));
const top = mkdtempSync(join(tmpdir(), 'linux-test-'));
after(() => rmSync(top, { recursive: true }));

function linux(args: string[], input = ''): { code: number | null; out: string; err: string } {
  const r = spawnSync(process.execPath, [cli, ...args], { input, timeout: 30000 });
  return { code: r.status, out: r.stdout.toString(), err: r.stderr.toString() };
}

test('options, ports, volumes and sizes', () => {
  const specs = [{ name: 'publish', short: 'p', value: 'P', many: true, help: '' }, { name: 'interactive', short: 'i', help: '' }, { name: 'tty', short: 't', help: '' }, { name: 'name', short: 'n', value: 'N', help: '' }];
  const o = new Options(specs, ['-itp', '1:2', '--publish=3:4', '-n5', '--name', '6', 'image', '-x', '--', 'y'], true);
  assert.ok(o.has('interactive') && o.has('tty'));
  assert.deepEqual([o.all('publish'), o.get('name'), o.rest], [['1:2', '3:4'], '6', ['image', '-x', '--', 'y']]);
  for (const bad of [['--what'], ['-z'], ['-p'], ['--tty=yes']]) assert.throws(() => new Options(specs, bad), UsageError);
  assert.deepEqual(parsePublish('8080:80'), { address: '127.0.0.1', host: 8080, guest: 80, protocol: 'tcp' });
  assert.deepEqual(parsePublish('0.0.0.0::53/udp'), { address: '0.0.0.0', host: 0, guest: 53, protocol: 'udp' });
  assert.deepEqual(parsePublish('[::1]:1:2'), { address: '::1', host: 1, guest: 2, protocol: 'tcp' });
  assert.equal(parsePublish('80').host, 80);
  for (const bad of ['a:80', '80:', '1:70000', '', '1:2:3:4']) assert.throws(() => parsePublish(bad), UsageError, bad);
  assert.deepEqual(parseVolume('./a:/b:ro'), { host: './a', guest: '/b', readOnly: true });
  assert.deepEqual(parseVolume('C:\\a b:/b'), { host: 'C:\\a b', guest: '/b', readOnly: false });
  for (const bad of ['a', 'a:b', ':/b', 'a:/b:rx']) assert.throws(() => parseVolume(bad), UsageError, bad);
  assert.deepEqual(['512m', '2G', '1.5k', '100'].map((s) => parseSize(s, 1)), [2 ** 29, 2 ** 31, 1536, 100]);
});

test('help and mistakes', () => {
  assert.match(linux(['help']).out, /linux COMMAND/);
  assert.match(linux(['run', '--help']).out, /--publish HOST:GUEST/);
  assert.match(linux(['--version']).out, /^linux \d+\.\d+\.\d+\n$/);
  assert.equal(linux(['fly']).code, 2);
  assert.match(linux(['run', '--fly', 'alpine']).err, /no option --fly/);
  assert.match(linux(['run', '-m', '512', 'alpine']).err, /4m to 4g, and not 512 bytes/);
});

test('a program in a pipe', options, () => {
  assert.deepEqual(linux(['run', '-e', 'A=b', '-w', '/tmp', 'alpine', 'sh', '-c', 'cat; echo $A; pwd; echo err >&2; exit 4'], 'input\n'), { code: 4, out: 'input\nb\n/tmp\n', err: 'err\n' });
  assert.deepEqual(linux(['run', 'alpine', 'nosuch']), { code: 127, out: '', err: 'linux: nosuch: no such file or directory\n' });
  assert.equal(linux(['run', '--entrypoint', '/bin/echo', 'alpine', 'x', 'y']).out, 'x y\n');
});

test('a short-lived init prints every chunk and sets the exit code', options, () => {
  const r = linux(['run', '--init', 'alpine', '/bin/sh', '-c', 'printf one; printf two; printf three; exit 37']);
  assert.deepEqual(r, { code: 37, out: 'onetwothree', err: '' });
});

test('a failed port forward stops init and lets the command exit', options, () => {
  const r = linux(['run', '--init', '--no-network', '-p', '0:80', 'alpine', '/bin/sleep', '90']);
  assert.deepEqual(r, { code: 125, out: '', err: 'linux: this machine has no network\n' });
});

test('folders, disks and archives', options, () => {
  const [disk, archive, dir] = [join(top, 'my.img'), join(top, 'files.tar'), join(top, 'dir')];
  mkdirSync(dir);
  writeFileSync(join(dir, 'f'), 'shared');
  assert.equal(linux(['run', '-v', `${dir}:/d:ro`, '--disk', disk, '--disk-size', '1g', 'alpine', 'cp', '/d/f', '/root/f']).code, 0);
  assert.equal(statSync(disk).size, 2 ** 30);
  assert.equal(linux(['run', '--disk', disk, 'alpine', 'cat', '/root/f']).out, 'shared');
  assert.equal(linux(['export', '-o', archive, disk]).code, 0);
  assert.equal(linux(['run', archive, 'cat', '/root/f']).out, 'shared');
  assert.match(linux(['images']).out, /^IMAGE .*\n[^]*alpine:latest/);
  assert.match(linux(['rm', archive]).out, /removed/);
});

test('a machine with an init system restarts and is told to switch off', options, async () => {
  const init = join(top, 'init');
  writeFileSync(init, `#!/bin/sh
echo x >> /count
echo "start $(wc -l < /count)"
read line
echo "heard $line"
[ $(wc -l < /count) = 1 ] && exec reboot -f
trap 'echo asked; exit 3' TERM
echo ready
while :; do sleep 0.1; done
`, { mode: 0o755 });
  const p = spawn(process.execPath, [cli, 'run', '--init', '--disk', join(top, 'init.img'), '-v', `${top}:/s`, 'alpine', '/s/init']);
  let out = '';
  p.stdout.on('data', (b) => (out += b));
  const until = async (text: string): Promise<void> => {
    while (!out.includes(text)) {
      assert.equal(p.exitCode, null, out);
      await setTimeout(20);
    }
  };
  for (const n of [1, 2]) {
    await until(`start ${n}`);
    p.stdin.write(`line ${n}\n`);
    await until(`heard line ${n}`);
  }
  await until('ready');
  const closed = once(p, 'close');
  p.kill('SIGINT');
  await until('asked');
  assert.equal((await closed)[0], 3);
});

test('signals reach the program, and a reader that goes away ends it', options, async () => {
  const p = spawn(process.execPath, [cli, 'run', 'alpine', 'sh', '-c', 'trap "echo got it; exit 9" TERM; echo ready; while true; do sleep 0.05; done']);
  let out = '';
  p.stdout.on('data', (b: Buffer) => {
    if (out === '') p.kill('SIGTERM');
    out += b.toString();
  });
  assert.equal(await new Promise((done) => p.on('close', done)), 9);
  assert.equal(out, 'ready\ngot it\n');
  const yes = spawn(process.execPath, [cli, 'run', 'alpine', 'yes']);
  yes.stdout.once('data', () => yes.stdout.destroy());
  assert.equal(await new Promise((done) => yes.on('close', done)), 141);
});
