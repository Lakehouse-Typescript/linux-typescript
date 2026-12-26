/** Programs from Alpine see a directory of this machine, and nothing outside of it. */
import assert from 'node:assert/strict';
import { appendFileSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { EROFS } from '../../src/kernel/errno.ts';
import { boot } from '../../src/node.ts';
import { NodeFolder } from '../../src/host/folder-node.ts';
import type { Linux } from '../../src/node.ts';
import { online } from './support.ts';

const options = { skip: !(await online()) && 'Docker Hub cannot be reached' };
const top = mkdtempSync(join(tmpdir(), 'linux-ts-test-'));
const dir = join(top, 'shared');
const secret = join(top, 'secret');
let linux: Linux;
/** Output and errors of a command, sorted out by nobody. */
const sh = async (command: string): Promise<string> => {
  const r = await linux.exec(command);
  return (r.stdout + r.stderr).trim();
};
const text = (path: string): string => readFileSync(path, 'utf8');

before(async () => {
  if (options.skip) return;
  mkdirSync(dir);
  mkdirSync(secret);
  writeFileSync(join(secret, 'key'), 'SECRET');
  writeFileSync(join(top, 'one.conf'), 'old');
  writeFileSync(join(dir, 'a'), 'from outside\n');
  linux = await boot({ image: 'alpine', mounts: [{ host: dir, guest: '/data' }, { host: dir, guest: '/look', readOnly: true }, { host: join(top, 'one.conf'), guest: '/etc/one.conf' }] });
});
after(async () => {
  await linux?.shutdown();
  rmSync(top, { recursive: true });
});

test('shutdown closes cached host files with a throwaway root disk', options, async (t) => {
  const opened = t.mock.method(NodeFolder.prototype, 'open');
  const guest = await boot({ memory: 64, network: false, mounts: [{ host: dir, guest: '/data' }] });
  assert.equal(await guest.files.readText('/data/a'), 'from outside\n');
  const handles = opened.mock.calls.map(({ result }) => t.mock.method(result!, 'close'));
  assert.ok(handles.length > 0);
  await guest.shutdown({ timeout: 0 });
  for (const close of handles) assert.equal(close.mock.callCount(), 1);
});

test('both sides see what the other one does', options, async () => {
  assert.equal(await sh('cat /data/a; stat -c "%u %g %s" /data/a'), 'from outside\n0 0 13');
  assert.match(await sh('echo x > /look/a'), /Read-only file system/);
  await sh('mkdir -p /data/x/y; echo abc > /data/x/y/f; ln /data/x/y/f /data/x/hard; ln -s ../a /data/x/soft; chmod 750 /data/x/y/f; mv /data/x/y /data/x/z');
  assert.equal(await sh('cat /data/x/z/f /data/x/hard /data/x/soft; ls /data/x'), 'abc\nabc\nfrom outside\nhard\nsoft\nz');
  assert.equal(text(join(dir, 'x/z/f')), 'abc\n');
  assert.equal(statSync(join(dir, 'x/z/f')).mode & 0o777, 0o750);
  appendFileSync(join(dir, 'x/z/f'), 'def\n');
  assert.equal(await sh('cat /data/x/hard; stat -c %s /data/x/z/f'), 'abc\ndef\n8');
  writeFileSync(join(dir, 'new'), 'n');
  assert.match(await sh('cat /data/new; rm /data/new; ls /data/new'), /^nls: .*No such file/);
  assert.ok(!readdirSync(dir).includes('new'));
  assert.equal(await sh('echo long line > /data/cut; echo s > /data/cut; cat /data/cut'), 's');
  assert.equal(await sh('exec 3<>/data/u; echo one >&3; rm /data/u; echo two >&3; cat /proc/self/fd/3'), 'one\ntwo');
});

test('a single file, also when an editor replaces it', options, async () => {
  assert.equal(await sh('cat /etc/one.conf; echo changed > /etc/one.conf'), 'old');
  assert.equal(text(join(top, 'one.conf')), 'changed\n');
  writeFileSync(join(top, 'draft'), 'replaced');
  renameSync(join(top, 'draft'), join(top, 'one.conf'));
  assert.equal(await sh('cat /etc/one.conf'), 'replaced');
});

test('a program that follows a file hears about more', options, async () => {
  writeFileSync(join(dir, 'log'), 'one\n');
  const tail = linux.spawn(['tail', '-f', '/data/log']);
  const reader = tail.stdout.getReader();
  const next = async (): Promise<string> => new TextDecoder().decode((await reader.read()).value);
  assert.equal(await next(), 'one\n');
  appendFileSync(join(dir, 'log'), 'two\n');
  assert.equal(await next(), 'two\n');
  tail.kill();
  assert.equal((await tail.exit).signal, 'SIGTERM');
});

test('no link leads out of the directory', options, async () => {
  symlinkSync(secret, join(dir, 'link'));
  assert.match(await sh('cat /data/link/key'), /No such file/);
  // A directory that is in use turns into a link, from inside or from outside.
  const inside = await sh(`mkdir /data/d; cd /data/d; rmdir /data/d; ln -s ${secret} /data/d; cat key; ls; echo x > key; cat ./key /data/d/key`);
  assert.ok(!inside.includes('SECRET') && !/^key$/m.test(inside), inside);
  const p = linux.spawn(['sh', '-c', 'mkdir /data/e; cd /data/e; echo ready; read x; cat key; ls; echo x > key; rm key']);
  const reader = p.stdout.getReader();
  await reader.read();
  rmSync(join(dir, 'e'), { recursive: true });
  symlinkSync(secret, join(dir, 'e'));
  const writer = p.stdin.getWriter();
  await writer.write('go\n');
  assert.equal((await reader.read()).done, true);
  await p.exit;
  assert.deepEqual(readdirSync(secret), ['key']);
  assert.equal(text(join(secret, 'key')), 'SECRET');
});

test('rights, owners, times and strange names', options, async () => {
  assert.equal(await sh('chmod 4755 /data/a; stat -c %a /data/a'), '4755');
  assert.equal(statSync(join(dir, 'a')).mode & 0o7777, 0o755);
  assert.equal(await sh('echo > /data/own; chown 1000:1001 /data/own; stat -c "%u:%g" /data/own'), '1000:1001');
  assert.match(await sh('su nobody -s /bin/sh -c "echo > /data/other"'), /Permission denied/);
  assert.match(await sh('mkfifo /data/pipe'), /not permitted/);
  await sh('touch -d "2020-01-02 03:04:05" /data/own');
  assert.equal(statSync(join(dir, 'own')).mtimeMs, 1577934245000);
  assert.match(await sh('echo > "/data/ü x"; echo > "/data/$(printf "\\377bad")"'), /can't create/);
  assert.ok(readdirSync(dir).includes('ü x'));
  assert.equal(await sh('mkdir /data/many; for i in $(seq 1 300); do echo $i > /data/many/f$i; done; ls /data/many | wc -l; cat /data/many/* | wc -l; rm -r /data/many; ls -d /data/many 2>&1 | grep -c "No such"'), '300\n300\n1');
});

test('a guest cannot make a read-only share writable', options, async () => {
  const result = await linux.exec(['mount', '-o', 'remount,rw', '/look']);
  assert.notEqual(result.exitCode, 0);
  assert.match(result.stderr, /Permission denied/);
  assert.equal(await sh('cat /look/a'), text(join(dir, 'a')).trim());
  await assert.rejects(linux.files.write('/look/new', 'x'), { code: 'EROFS' });
  assert.equal((await linux.exec(['mount', '-o', 'remount,ro', '/data'])).exitCode, 0);
  await assert.rejects(linux.files.write('/data/new', 'x'), { code: 'EROFS' });
  assert.equal((await linux.exec(['mount', '-o', 'remount,rw', '/data'])).exitCode, 0);
  await linux.files.write('/data/new', 'ok');
  assert.equal(text(join(dir, 'new')), 'ok');
});

test('the host folder itself refuses mutations even without a guest', () => {
  const path = mkdtempSync(join(top, 'readonly-'));
  writeFileSync(join(path, 'file'), 'original');
  const folder = new NodeFolder(path, true);
  const file = ['file'];
  const handle = folder.open(file, false);
  try {
    const mutations = [
      () => folder.open(file, true), () => folder.create(['new'], 0o600), () => folder.mkdir(['dir'], 0o700),
      () => folder.symlink(['sym'], 'file'), () => folder.link(file, ['link']), () => folder.rename(file, ['other']),
      () => folder.unlink(file), () => folder.rmdir(['dir']), () => folder.chmod(file, 0o600),
      () => folder.chown(file, 0, 0), () => folder.utimes(file, 0n, 0n),
      () => handle.write(0, Uint8Array.of(1)), () => handle.resize(0),
    ];
    for (const mutate of mutations) assert.throws(mutate, { errno: EROFS });
    assert.deepEqual(folder.list([]), ['file']);
    assert.equal(text(join(path, 'file')), 'original');
  } finally {
    handle.close();
  }
});
