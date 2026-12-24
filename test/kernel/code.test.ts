import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import type { Linux } from '../../src/api.ts';
import { A0, A1, A2, A3, A4, A5, A7, asm, li, RA, S0, S1, T0, T1 } from '../cpu/support/asm.ts';
import { inside, online } from '../library/support.ts';
import { programOf } from '../support/puppet.ts';

const [EXIT_GROUP, MMAP, FLUSH_ICACHE] = [94, 222, 259];

describe('programs that make code', { skip: !(await online()) && 'Docker Hub cannot be reached' }, () => {
  let linux: Linux;
  before(async () => {
    ({ linux } = await inside());
  });
  after(() => linux?.shutdown());

  test('riscv_flush_icache(2) makes new instructions count', async () => {
    const write = (n: number): number[] => [
      // The code is: li a0, n; ret
      ...li(T0, asm.addi(A0, 0, n)), asm.sw(T0, S0, 0), ...li(T0, asm.jalr(0, RA, 0)), asm.sw(T0, S0, 4),
      ...li(A7, FLUSH_ICACHE), asm.addi(A0, S0, 0), asm.addi(A1, S0, 8), ...li(A2, 0), asm.ecall(),
      asm.jalr(RA, S0, 0), ...li(T1, 5), asm.mul(S1, S1, T1), asm.add(S1, S1, A0),
    ];
    const words = [
      ...li(A7, MMAP), ...li(A0, 0), ...li(A1, 4096), ...li(A2, 7), ...li(A3, 0x22), ...li(A4, -1), ...li(A5, 0), asm.ecall(),
      asm.addi(S0, A0, 0), ...li(S1, 0), ...write(1), ...write(2), ...write(3),
      asm.addi(A0, S1, 0), ...li(A7, EXIT_GROUP), asm.ecall(),
    ];
    await linux.files.write('/rewrite', programOf(words), { mode: 0o755 });
    assert.equal((await linux.exec(['/rewrite'])).exitCode, (1 * 5 + 2) * 5 + 3);
  });
});
