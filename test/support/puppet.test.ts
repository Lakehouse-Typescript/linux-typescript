import assert from 'node:assert/strict';
import { test } from 'node:test';
import { inside, online } from '../library/support.ts';
import { Puppet } from './puppet.ts';

test('a program that makes any system call', { skip: !(await online()) && 'Docker Hub cannot be reached' }, async (t) => {
  const { linux } = await inside({ hostname: 'theatre' });
  t.after(() => linux.shutdown());
  const p = await Puppet.start(linux);
  const name = new Uint8Array(390);
  assert.equal(await p.call(160, [name]), 0);
  assert.equal(new TextDecoder().decode(name.subarray(65, 72)), 'theatre');
  assert.equal(await p.call(56, [-100, '/nothing', 0, 0]), -2);
  const fd = await p.call(56, [-100, '/etc/hostname', 0, 0]);
  assert.equal(fd, 3);
  assert.equal(await p.call(57, [fd]), 0);
  await p.end();
});
