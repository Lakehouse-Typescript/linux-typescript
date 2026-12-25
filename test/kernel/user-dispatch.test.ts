import assert from 'node:assert/strict';
import { test } from 'node:test';
import { inside, online } from '../library/support.ts';
import { A0, A1, A2, A3, A4, A5, A7, asm, li } from '../cpu/support/asm.ts';
import { CODE, programOf } from '../support/puppet.ts';

const DATA = 0x20000;
const [WRITE, EXIT_GROUP, RT_SIGACTION, PRCTL] = [64, 94, 134, 167];
const [SET_USER_DISPATCH, ALL_BUT_RANGE] = [59, 1];
const [SIGSYS, SA_SIGINFO] = [31, 4];
const UNKNOWN = 1234;
const call = (nr: number, ...args: number[]): number[] => [...args.flatMap((a, i) => li([A0, A1, A2, A3, A4, A5][i]!, a)), ...li(A7, nr), asm.ecall()];

test('a program handles its own system calls', { skip: !(await online()) && 'Docker Hub cannot be reached' }, async (t) => {
  const { linux } = await inside();
  t.after(() => linux.shutdown());
  /** One call outside of the range, and all others inside of it. The byte at the selector says what happens to the one. */
  const run = async (selector: number): Promise<{ stdout: Uint8Array; signal: unknown; exitCode: unknown }> => {
    const outside = call(UNKNOWN, 1, 2);
    const back = asm.jal(0, 0);
    const handler = [asm.addi(10, 0, 1), ...li(A2, 128), ...li(A7, WRITE), asm.ecall(), ...call(EXIT_GROUP, 5)];
    const size = outside.length + 1;
    const start = [
      ...li(A1, CODE + size * 4), ...li(A2, DATA), asm.sd(A1, A2, 0), ...li(A1, SA_SIGINFO), asm.sd(A1, A2, 8), ...li(A1, selector), asm.sb(A1, A2, 256),
      ...call(RT_SIGACTION, SIGSYS, DATA, 0, 8), ...call(PRCTL, SET_USER_DISPATCH, ALL_BUT_RANGE, CODE + size * 4, 0x1000, DATA + 256),
    ];
    const end = call(EXIT_GROUP, 0);
    const words = [...outside, back, ...handler, ...start];
    words.push(asm.jal(0, -words.length * 4), ...end);
    words[outside.length] = asm.jal(0, (words.length - end.length - outside.length) * 4);
    await linux.files.write('/own', programOf(words, (size + handler.length) * 4), { mode: 0o755 });
    const p = linux.spawn(['/own']);
    const stdout = new Uint8Array(await new Response(p.stdout).arrayBuffer());
    return { stdout, ...(await p.done) } as never;
  };

  const blocked = await run(1);
  const v = new DataView(blocked.stdout.buffer);
  assert.equal(blocked.stdout.length, 128);
  assert.deepEqual([v.getInt32(0, true), v.getInt32(8, true), v.getInt32(24, true)], [SIGSYS, 2, UNKNOWN]);
  assert.equal(blocked.exitCode, 5);

  const allowed = await run(0);
  assert.deepEqual([allowed.stdout.length, allowed.exitCode], [0, 0]);

  // Any other value is a mistake, which the handler does not hear of.
  const wrong = await run(9);
  assert.deepEqual([wrong.stdout.length, wrong.signal], [0, 'SIGSYS']);
});
