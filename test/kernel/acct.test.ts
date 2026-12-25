import assert from 'node:assert/strict';
import { test } from 'node:test';
import { compact } from '../../src/kernel/acct.ts';
import { inside, online } from '../library/support.ts';
import { Puppet } from '../support/puppet.ts';

const ACCT = 89;

test('large numbers are kept with 13 bits and an exponent', () => {
  // Pairs that a real system wrote.
  for (const [n, stored] of [[38644, 0x32df], [38652, 0x32e0], [448316, 0x5b5d], [3184448, 0x784c], [8191, 8191], [0, 0]]) assert.equal(compact(n!), stored);
});

test('acct(2) writes a record for every process that ends', { skip: !(await online()) && 'Docker Hub cannot be reached' }, async (t) => {
  const { linux } = await inside();
  t.after(() => linux.shutdown());
  await linux.files.write('/acct', '');
  const puppet = await Puppet.start(linux);
  assert.equal(await puppet.call(ACCT, ['/acct']), 0);
  await linux.exec(['sh', '-c', 'exit 3']);
  await linux.exec(`(sh -c 'kill -9 $PPID'; :); :`);
  await linux.exec(['chroot', '/', 'true']);
  assert.equal(await puppet.call(ACCT, [0]), 0);
  await linux.exec(['true']);

  const file = await linux.files.read('/acct');
  assert.equal(file.length % 64, 0);
  const v = new DataView(file.buffer, file.byteOffset, file.length);
  const records = Array.from({ length: file.length / 64 }, (_, i) => ({
    flags: v.getUint8(i * 64), version: v.getUint8(i * 64 + 1), code: v.getUint32(i * 64 + 4, true),
    name: new TextDecoder().decode(file.subarray(i * 64 + 48, i * 64 + 64)).replace(/\0.*$/s, ''),
  }));
  assert.ok(records.every((r) => r.version === 3));
  const [FORKED, PRIVILEGED, KILLED] = [1, 2, 16];
  assert.deepEqual(records[0], { flags: 0, version: 3, code: 3 << 8, name: 'sh' });
  assert.ok(records.some((r) => r.name === 'sh' && r.code === 9 && r.flags === (FORKED | KILLED)));
  assert.ok(records.some((r) => r.name === 'true' && r.flags === PRIVILEGED));
  // The last one is about the process that ended it.
  assert.equal(records.at(-1)!.name, 'puppet');
});
