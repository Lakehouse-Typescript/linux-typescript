import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import type { Linux } from '../../src/api.ts';
import { A0, A1, A2, A3, A4, A5, A7, asm, li, RA, S0, S1, T0, T1 } from '../cpu/support/asm.ts';
import { inside, online } from '../library/support.ts';
import { CODE, programOf } from '../support/puppet.ts';

const [EXIT_GROUP, KILL, SIGACTION, GETPID, MMAP, FLUSH_ICACHE] = [94, 129, 134, 172, 222, 259];
const [FRM, UPWARD, SIGUSR1] = [2, 3, 10];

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

  test('the rounding mode is back after a signal handler changed it', async () => {
    const handler = [asm.csrrw(0, 0, FRM), asm.jalr(0, RA, 0)];
    const third = [asm.fcvt_d_w(0, T0), asm.fcvt_d_w(1, T1), asm.fdiv_d(2, 0, 1), asm.fmv_x_d(S1, 2)];
    const words = [
      ...handler,
      // A struct sigaction on the stack: handler, flags, mask.
      asm.addi(2, 2, -32), ...li(T0, CODE), asm.sd(T0, 2, 0), asm.sd(0, 2, 8), asm.sd(0, 2, 16),
      ...li(A7, SIGACTION), ...li(A0, SIGUSR1), asm.addi(A1, 2, 0), ...li(A2, 0), ...li(A3, 8), asm.ecall(),
      ...li(T0, UPWARD), asm.csrrw(0, T0, FRM),
      ...li(A7, GETPID), asm.ecall(), ...li(A7, KILL), ...li(A1, SIGUSR1), asm.ecall(),
      ...li(T0, 1), ...li(T1, 3), ...third,
      // 1/3 ends in 55, and in 56 when it is rounded up.
      asm.andi(A0, S1, 0xff), ...li(A7, EXIT_GROUP), asm.ecall(),
    ];
    await linux.files.write('/round', programOf(words, handler.length * 4), { mode: 0o755 });
    assert.equal((await linux.exec(['/round'])).exitCode, 0x56);
  });
});
