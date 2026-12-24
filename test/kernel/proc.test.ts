import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { Errno } from '../../src/kernel/errno.ts';
import type { NumberStyle } from '../../src/fs/virtual.ts';
import { parseNumber, takeNumbers } from '../../src/fs/virtual.ts';
import { inside, online } from '../library/support.ts';
import { Puppet } from '../support/puppet.ts';

const EINVAL = (e: unknown): boolean => (e as Errno).errno === 22;

// The answers are those of a real 6.18 system.
test('a number that is written to a file', () => {
  const plain: NumberStyle = { min: -1000, max: 1000 };
  const bare: NumberStyle = { bare: true };
  const decimal: NumberStyle = { bare: true, decimal: true };
  const fine: [string, NumberStyle, number][] = [
    ['300', plain, 300], ['300\0x', plain, 300], ['300\n\0', plain, 300], [' 300 ', plain, 300], ['0x10', plain, 16], ['010', plain, 8], ['+5', plain, 5], ['-5', plain, -5], ['1 \0 2', plain, 1],
    ['300\n', bare, 300], ['300\n\0', bare, 300], ['010', bare, 8], ['+5', bare, 5],
    ['010', decimal, 10],
  ];
  for (const [text, style, n] of fine) assert.equal(parseNumber(text, style), n, JSON.stringify(text));
  const wrong: [string, NumberStyle][] = [
    ['300 1', plain], ['300x', plain], ['\0', plain], ['', plain], ['\n', plain], ['1001', plain], ['08', plain],
    ['300 ', bare], [' 300', bare], ['300\n\n', bare], ['-5', bare], ['0x10', decimal],
  ];
  for (const [text, style] of wrong) assert.throws(() => parseNumber(text, style), EINVAL, JSON.stringify(text));
});

test('numbers that are written to a sysctl', () => {
  const take = (text: string, most: number): [number[], number, boolean] => {
    const { values, used, error } = takeNumbers(text, most);
    return [values.map(Number), used, error];
  };
  assert.deepEqual(take('5000 7', 1), [[5000], 5, false]);
  assert.deepEqual(take('5000\n\n', 1), [[5000], 6, false]);
  assert.deepEqual(take('5000 \0 7', 1), [[5000], 5, false]);
  assert.deepEqual(take('0x20', 1), [[32], 4, false]);
  assert.deepEqual(take('040', 1), [[32], 3, false]);
  assert.deepEqual(take('11 21 31 41 7', 4), [[11, 21, 31, 41], 12, false]);
  assert.deepEqual(take('-1', 4), [[-1], 2, false]);
  assert.deepEqual(take('11 21 31 41x', 4), [[11, 21, 31], 9, true]);
  for (const text of ['5000\0', '\n', '+33', 'x']) assert.deepEqual(take(text, 1), [[], 0, true], JSON.stringify(text));
});

test('/proc takes values that end with a zero byte', { skip: !(await online()) && 'Docker Hub cannot be reached' }, async (t) => {
  const { linux } = await inside();
  t.after(() => linux.shutdown());
  const { stdout } = await linux.exec(`exec 2>&1
    printf '300\\0' > /proc/self/oom_score_adj; cat /proc/self/oom_score_adj
    unshare -U sleep 100 & sleep 0.2; p=$!
    printf 'deny\\0' > /proc/$p/setgroups; printf '0 1000 1\\n\\0' > /proc/$p/uid_map; cat /proc/$p/setgroups /proc/$p/uid_map; kill $p`);
  assert.equal(stdout.replace(/ +/g, ' '), '300\ndeny\n 0 1000 1\n');
});

test('where special files end', { skip: !(await online()) && 'Docker Hub cannot be reached' }, async (t) => {
  const { linux } = await inside();
  t.after(() => linux.shutdown());
  const puppet = await Puppet.start(linux);
  const [openat, lseek, AT_FDCWD, END] = [56, 62, -100, 2];
  // fopen(3) goes to the end to append.
  for (const [path, end] of [['/sys/fs/cgroup/cgroup.procs', 0], ['/proc/self/oom_score_adj', 0], ['/proc/sys/vm/swappiness', 0], ['/sys/class/net/lo/mtu', 4096], ['/proc/self/uid_map', -22]] as const) {
    const fd = await puppet.call(openat, [AT_FDCWD, `${path}\0`, 1, 0]);
    assert.ok(fd >= 0, path);
    assert.equal(await puppet.call(lseek, [fd, 0, END]), end, path);
  }
  await puppet.end();
});
