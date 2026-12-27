import assert from 'node:assert/strict';
import { test } from 'node:test';
import { PAGE_SIZE } from '../../src/cpu/layout.ts';
import { nodeHost } from '../../src/host/node.ts';
import { createKernel, memoryRoot, startInit } from '../../src/kernel/boot.ts';
import { E2BIG } from '../../src/kernel/errno.ts';
import { Exec } from '../../src/kernel/exec.ts';
import { RLIMIT_STACK } from '../../src/kernel/limits.ts';
import { writeWhole } from '../../src/kernel/outside.ts';
import { fromBytes } from '../../src/lib/bytes.ts';
import { asm } from '../cpu/support/asm.ts';
import { programOf } from '../support/puppet.ts';

test('exec lays out arguments, environment and auxiliary data across stack pages', () => {
  const kernel = createKernel({ host: nodeHost(), memoryMB: 64, interpretOnly: true });
  const task = startInit(kernel, memoryRoot(kernel), { mounts: false });
  const path = '/program';
  assert.ok(writeWhole(task, path, programOf([asm.ecall()]), 0o755).next().done);
  const bytes = (n: number) => Uint8Array.from({ length: n }, (_, i) => i + 1);
  kernel.random = bytes;
  const run = (argv: string[], envp: string[]) => new Exec().run(task, { path, argv, envp }).next();
  for (const mode of [0, 1, 2]) {
    kernel.settings.randomizeVaSpace = mode;
    const argv = mode ? ['name', '', '\xff', 'x'.repeat(PAGE_SIZE + 7)] : [];
    if (mode === 2) argv.push(...Array.from({ length: 600 }, (_, i) => String(i)));
    const envp = mode ? ['A=1', 'B='] : [];
    assert.ok(run(argv, envp).done);
    const space = task.space!;
    let p = space.stackStart;
    assert.equal(p % 16, 0);
    const next = () => {
      const word = space.readU64(p);
      p += 8;
      return word;
    };
    const args = argv.length ? argv : [''];
    assert.equal(next(), args.length);
    let at = space.argStart;
    const check = (list: string[]) => {
      for (const value of list) {
        assert.equal(next(), at);
        assert.equal(fromBytes(space.read(at, value.length + 1)), value + '\0');
        at += value.length + 1;
      }
      assert.equal(next(), 0);
    };
    check(args);
    assert.equal(space.argEnd, at);
    assert.equal(space.envStart, at);
    check(envp);
    assert.equal(space.envEnd, at);
    const aux = new Map<number, number>();
    const start = p;
    while (p < start + space.auxv.length) aux.set(next(), next());
    assert.deepEqual(space.read(start, p - start), space.auxv);
    assert.equal(space.readU64(p - 16), 0);
    assert.equal(space.readU64(p - 8), 0);
    const random = aux.get(25)!; // AT_RANDOM
    assert.equal(random % 16, 0);
    assert.ok(random >= p && random + 16 <= space.argStart);
    assert.deepEqual(space.read(random, 16), bytes(16));
    assert.equal(aux.get(31), at); // AT_EXECFN
    assert.equal(fromBytes(space.read(at, path.length + 1)), path + '\0');
  }
  assert.throws(() => run(['x'.repeat(131072)], []), { errno: E2BIG });
  // Empty arguments still need a pointer and a terminator in the 128 KiB allowance.
  task.process.limits[RLIMIT_STACK]!.soft = 512 * 1024;
  assert.throws(() => run(Array<string>(15000).fill(''), []), { errno: E2BIG });
});
