import assert from 'node:assert/strict';
import { test } from 'node:test';
import { inside, online } from '../library/support.ts';
import { Puppet } from '../support/puppet.ts';

const [NO_XDEV, NO_MAGICLINKS, NO_SYMLINKS, BENEATH, IN_ROOT] = [1, 2, 4, 8, 16];
const O_PATH = 0x200000;

// The answers are those of a real 6.18 system.
test('openat2 stays where it is told to', { skip: !(await online()) && 'Docker Hub cannot be reached' }, async (t) => {
  const { linux } = await inside();
  t.after(() => linux.shutdown());
  await linux.exec('mkdir -p /r/d/e; touch /r/f; cd /r; ln -s /d abs; ln -s /etc out; ln -s ../../../d up; ln -s d/e rel; ln -s /proc/self/cwd magic; ln -s loop loop');
  const p = await Puppet.start(linux, { cwd: '/r/d' });
  const open = (path: string, flags = 0): Promise<number> => p.call(56, [-100, path, O_PATH | flags, 0]);
  const how = (resolve: number): Uint8Array => new Uint8Array(new BigUint64Array([BigInt(O_PATH), 0n, BigInt(resolve)]).buffer);
  const names: Record<number, string> = { [-2]: 'ENOENT', [-9]: 'EBADF', [-18]: 'EXDEV', [-20]: 'ENOTDIR', [-40]: 'ELOOP' };
  const resolve = async (dir: number, path: string, flags: number): Promise<string> => {
    const fd = await p.call(437, [dir, path, how(flags), 24]);
    if (fd < 0) return names[fd] ?? String(fd);
    const name = new Uint8Array(100);
    const length = await p.call(78, [-100, `/proc/self/fd/${fd}`, name, name.length]);
    await p.call(57, [fd]);
    return new TextDecoder().decode(name.subarray(0, length));
  };
  const [dir, file] = [await open('/r'), await open('/r/f')];
  const ways = [0, NO_XDEV, NO_MAGICLINKS, NO_SYMLINKS, BENEATH, IN_ROOT];
  const table: [number, string, string][] = [
    [dir, '/d', 'ENOENT ENOENT ENOENT ENOENT EXDEV /r/d'],
    [dir, 'd', '/r/d /r/d /r/d /r/d /r/d /r/d'],
    [dir, 'abs/e', 'ENOENT EXDEV ENOENT ELOOP EXDEV /r/d/e'],
    [dir, 'out', '/etc EXDEV /etc ELOOP EXDEV ENOENT'],
    [dir, 'up', 'ENOENT ENOENT ENOENT ELOOP EXDEV /r/d'],
    [dir, 'rel', '/r/d/e /r/d/e /r/d/e ELOOP /r/d/e /r/d/e'],
    [dir, 'loop', 'ELOOP ELOOP ELOOP ELOOP ELOOP ELOOP'],
    [dir, '/', '/ / / / EXDEV /r'],
    [dir, '', 'ENOENT ENOENT ENOENT ENOENT ENOENT ENOENT'],
    [-100, '/', '/ / / / EXDEV /r/d'],
    [999, '/', '/ / / / EXDEV EBADF'],
    [999, '', 'ENOENT ENOENT ENOENT ENOENT ENOENT ENOENT'],
    [file, '/', '/ / / / EXDEV ENOTDIR'],
  ];
  for (const [from, path, expected] of table) {
    const got = [];
    for (const flags of ways) got.push(await resolve(from, path, flags));
    assert.equal(got.join(' '), expected, `${from} ${path}`);
  }
  await p.end();
});

test('two names change places, and those who are below them move along', { skip: !(await online()) && 'Docker Hub cannot be reached' }, async (t) => {
  const { linux } = await inside();
  t.after(() => linux.shutdown());
  await linux.exec('mkdir -p /e/a/below /e/b; touch /e/a/in-a /e/b/in-b');
  const p = await Puppet.start(linux, { cwd: '/e/a/below' });
  const cwd = async (): Promise<string> => {
    const name = new Uint8Array(100);
    return new TextDecoder().decode(name.subarray(0, (await p.call(17, [name, name.length])) - 1));
  };
  const EXCHANGE = 2;
  assert.equal(await cwd(), '/e/a/below');
  assert.equal(await p.call(276, [-100, '/e/a', -100, '/e/b', EXCHANGE]), 0);
  assert.equal(await cwd(), '/e/b/below');
  assert.equal((await linux.exec('ls /e/a /e/b')).stdout, '/e/a:\nin-b\n\n/e/b:\nbelow\nin-a\n');
  assert.equal(await p.call(276, [-100, '/e/a', -100, '/e/none', EXCHANGE]), -2);
  await p.end();
});
