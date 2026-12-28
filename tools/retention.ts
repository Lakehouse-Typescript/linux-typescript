/** Local GC check. Run with node --expose-gc tools/retention.ts [cycles]. */
import assert from 'node:assert/strict';
import { setImmediate } from 'node:timers/promises';
import { inside } from '../test/library/support.ts';

const cycles = Number(process.argv[2] ?? 20);
assert.ok(Number.isSafeInteger(cycles) && cycles > 0);
assert.ok(global.gc, 'run with node --expose-gc');

async function exercise() {
  const { linux, machine } = await inside({ network: true });
  const memory = new WeakRef(machine.kernel.phys.memory);
  try {
    const child = linux.spawn(['true']);
    assert.equal((await child.done).exitCode, 0);
    const missing = await linux.exec(['/missing']).catch((error) => error);
    assert.equal(missing.code, 'ENOENT');
    const limit = await linux.exec(['yes'], { maxOutput: 8 }).catch((error) => error);
    assert.equal(limit.code, 'OUTPUT_LIMIT');
    const tcp = await linux.forward({ host: 0, guest: 80 });
    tcp.close();
    const udp = await linux.forward({ host: 0, guest: 53, protocol: 'udp' });
    return { memory, linux, child, missing, limit, tcp, udp };
  } finally {
    await linux.shutdown();
  }
}

// Keep all public handles live and catch regressions before they exhaust memory.
const kept = [];
for (let i = 1; i <= cycles; i++) {
  kept.push(await exercise());
  if (i % 4 && i < cycles) continue;
  for (let attempt = 0; attempt < 5; attempt++) {
    await setImmediate();
    global.gc();
    if (kept.every((k) => !k.memory.deref())) break;
  }
  assert.equal(kept.filter((k) => k.memory.deref()).length, 0, `guest memory retained after ${i} cycles`);
}
console.log(`Released guest memory across ${kept.length} shutdowns with handles and errors retained.`);
