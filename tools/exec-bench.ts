/** Time to start and reap a small static program. Run with node tools/exec-bench.ts. */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { boot } from '../src/node.ts';
import { A0, A7, asm, li, SP } from '../test/cpu/support/asm.ts';
import { programOf } from '../test/support/puppet.ts';

function now(): number {
  try {
    return Number(readFileSync('/proc/thread-self/schedstat', 'utf8').split(' ')[0]) / 1e6;
  } catch {
    return performance.now();
  }
}

const linux = await boot({ memory: 128, network: false });
try {
  // Return argc so the timed path reads the stack we just built.
  const program = programOf([asm.ld(A0, SP, 0), ...li(A7, 94), asm.ecall()]);
  await linux.files.write('/argc', program, { mode: 0o755 });
  for (const extra of [0, 1000]) {
    const argv = ['/argc', ...Array.from({ length: extra }, (_, i) => 'word' + i)];
    const launch = async () => assert.equal((await linux.exec(argv)).exitCode, argv.length & 255);
    const times: number[] = [];
    const count = 512;
    for (let run = 0; run < 8; run++) {
      const start = now();
      for (let i = 0; i < count; i += 32) await Promise.all(Array.from({ length: 32 }, launch));
      if (run > 0) times.push((now() - start) * 1000 / count);
    }
    times.sort((a, b) => a - b);
    console.log(`${extra} extra arguments, ${times[3]!.toFixed(1)} us per launch (median)`);
  }
} finally {
  await linux.shutdown();
}
