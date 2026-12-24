import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import type { Linux } from '../../src/api.ts';
import { inside, online } from '../library/support.ts';
import { Puppet } from '../support/puppet.ts';

const [ENOMEM, EINVAL] = [-12, -22];
const PAGE = 4096;
const BASE = 0x4000_0000;
const [NONE, READ, RW, RWX] = [0, 1, 3, 7];
const [BIND, LOCAL, PREFERRED, INTERLEAVE] = [2, 4, 1, 3];
const u64 = (n: number): Uint8Array => new Uint8Array(new BigUint64Array([BigInt(n)]).buffer);

// The answers are those of a real 6.18 system.
describe('neighbouring maps', { skip: !(await online()) && 'Docker Hub cannot be reached' }, () => {
  let linux: Linux;
  let puppet: Puppet;
  let pid = 0;
  const file = async (name: string): Promise<string> => (await linux.exec(['cat', `/proc/${pid}/${name}`])).stdout;
  const map = async (page: number, pages: number, prot = RW, flags = 0x32): Promise<void> => {
    assert.equal(await puppet.call(222, [BASE + page * PAGE, pages * PAGE, prot, flags, -1, 0]), BASE + page * PAGE);
  };
  const protect = async (page: number, pages: number, prot: number): Promise<void> => assert.equal(await puppet.call(226, [BASE + page * PAGE, pages * PAGE, prot]), 0);
  const move = async (from: number, to: number, pages: number): Promise<void> => {
    assert.equal(await puppet.call(216, [BASE + from * PAGE, pages * PAGE, pages * PAGE, 3, BASE + to * PAGE]), BASE + to * PAGE);
  };
  /** getrandom(2) writes there. */
  const touch = async (page: number): Promise<void> => assert.equal(await puppet.call(278, [BASE + page * PAGE, 1, 0]), 1);
  const bind = (page: number, pages: number, mode: number, nodes: number | null = 1): Promise<number> =>
    puppet.call(235, [BASE + page * PAGE, pages * PAGE, mode, nodes === null ? 0 : u64(nodes), nodes === null ? 0 : 64, 0]);
  /** The pages of each map from the base up. */
  const shape = async (): Promise<string> => {
    const sizes: number[] = [];
    for (const line of (await file('maps')).split('\n')) {
      const [, from, to, rights] = /^(\w+)-(\w+) (\S+)/.exec(line) ?? [];
      const start = parseInt(from ?? '0', 16);
      if (start >= BASE && start < BASE + 64 * PAGE && rights !== '---p') sizes.push((parseInt(to!, 16) - start) / PAGE);
    }
    return sizes.join();
  };
  const fresh = (): Promise<void> => map(0, 64, NONE);

  before(async () => {
    ({ linux } = await inside());
    puppet = await Puppet.start(linux);
    pid = await puppet.call(172, []);
  });
  after(async () => {
    await puppet?.end();
    await linux?.shutdown();
  });

  test('two that were written apart stay apart', async () => {
    await fresh();
    await map(0, 2);
    await touch(0);
    await map(4, 2);
    await map(2, 2);
    assert.equal(await shape(), '6');

    await fresh();
    await map(0, 2);
    await touch(0);
    await map(4, 2);
    await touch(4);
    assert.equal(await shape(), '2,2');
    await map(2, 2);
    assert.equal(await shape(), '4,2');
  });

  test('a map that was split becomes one again', async () => {
    await fresh();
    await map(0, 3);
    for (const page of [0, 1, 2]) await touch(page);
    await protect(1, 1, READ);
    assert.equal(await shape(), '1,1,1');
    await protect(1, 1, RW);
    assert.equal(await shape(), '3');
    // Neighbours that differ in their rights only can share what they wrote from the start.
    await fresh();
    await map(0, 2);
    await map(2, 2, RWX);
    await touch(0);
    await touch(2);
    await protect(2, 2, RW);
    assert.equal(await shape(), '4');
  });

  test('a map that moves next to another', async () => {
    for (const [first, second, expected] of [[false, false, '4'], [false, true, '2,2'], [true, false, '4'], [true, true, '2,2']] as const) {
      await fresh();
      await map(0, 2);
      if (first) await touch(0);
      await map(9, 2);
      if (second) await touch(9);
      await move(9, 2, 2);
      assert.equal(await shape(), expected, `${first} ${second}`);
    }
    // Away and back again.
    await fresh();
    await map(0, 4);
    for (const page of [0, 1, 2, 3]) await touch(page);
    await move(2, 20, 2);
    await move(20, 2, 2);
    assert.equal(await shape(), '4');
  });

  test('memory policies', async () => {
    const answers: [number, number | null, number, string][] = [
      [BIND, 1, 0, 'bind:0'], [BIND, 0, EINVAL, ''], [BIND, null, EINVAL, ''],
      [PREFERRED, 1, 0, 'prefer:0'], [PREFERRED, 0, 0, 'local'], [PREFERRED, null, 0, 'local'],
      [INTERLEAVE, 1, 0, 'interleave:0'], [LOCAL, null, 0, 'local'], [LOCAL, 1, EINVAL, ''], [0, 1, EINVAL, ''],
      [0x8000 | BIND, 1, 0, 'bind=static:0'],
    ];
    for (const [mode, nodes, result, name] of answers) {
      await fresh();
      await map(0, 6);
      assert.equal(await bind(2, 2, mode, nodes), result, `${mode} ${nodes}`);
      assert.equal(await shape(), result === 0 ? '2,2,2' : '6');
      const line = (await file('numa_maps')).split('\n').find((l) => l.startsWith((BASE + 2 * PAGE).toString(16)));
      assert.equal(line?.split(' ')[1] ?? '', name);
    }
    await fresh();
    await map(0, 6);
    await bind(0, 2, BIND);
    await bind(2, 2, BIND);
    assert.equal(await shape(), '4,2');
    assert.equal(await bind(0, 6, 0, null), 0);
    assert.equal(await shape(), '6');
  });

  test('vm.max_map_count is the most that a program gets', async () => {
    await fresh();
    await linux.exec('echo 200 > /proc/sys/vm/max_map_count');
    let error = 0;
    while (error >= 0) error = await puppet.call(222, [0, PAGE, READ, 0x21, -1, 0]);
    assert.equal(error, ENOMEM);
    assert.equal((await file('maps')).trimEnd().split('\n').length, 201);
  });
});
