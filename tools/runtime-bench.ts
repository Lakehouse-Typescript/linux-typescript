/** Local workload and retention check. Run with node --expose-gc tools/runtime-bench.ts [batches] [MiB]. */
import assert from 'node:assert/strict';
import { monitorEventLoopDelay } from 'node:perf_hooks';
import { boot } from '../src/node.ts';

const batches = Number(process.argv[2] ?? 16);
const mib = Number(process.argv[3] ?? 16);
assert.ok(Number.isSafeInteger(batches) && batches > 0 && Number.isSafeInteger(mib) && mib > 0);
const delay = monitorEventLoopDelay();
const started = performance.now();
const linux = await boot({ memory: 128, network: false });
console.log({ bootMs: performance.now() - started });
delay.enable();
try {
  const sample = async (jobs: number) => {
    global.gc?.();
    const { rss, external, heapUsed } = process.memoryUsage();
    console.log(JSON.stringify({ jobs, host: { rss, external, heapUsed, delayP99Ms: delay.percentile(99) / 1e6 }, guest: await linux.stats() }));
    delay.reset();
  };
  await sample(0);
  const begin = performance.now();
  for (let batch = 1; batch <= batches; batch++) {
    await Promise.all(Array.from({ length: 64 }, async (_, i) => {
      const id = (batch - 1) * 64 + i;
      const r = await linux.exec(`echo ${id} >> /log; echo ${id} | cat`);
      assert.equal(r.exitCode, 0);
      assert.equal(r.stdout, id + '\n');
    }));
    if (batch % 16 === 0) await sample(batch * 64);
  }
  console.log({ jobsPerSecond: batches * 64000 / (performance.now() - begin) });
  const ids = (await linux.files.readText('/log')).trim().split('\n').map(Number).sort((a, b) => a - b);
  assert.equal(ids.length, batches * 64);
  ids.forEach((id, i) => assert.equal(id, i));
  const cpu = performance.now();
  const sum = await linux.exec("seq 100000 | awk '{s+=$1} END {print NR,s}'");
  assert.equal(sum.stdout.trim(), '100000 5000050000');
  console.log({ awkMs: performance.now() - cpu });
  const pipe = linux.spawn(['cat']);
  const writer = pipe.stdin.getWriter();
  const reader = pipe.stdout.getReader();
  const start = performance.now();
  const block = Buffer.alloc(1 << 20);
  const feed = async () => {
    for (let i = 0; i < mib; i++) await writer.write(block.fill(i & 255));
    await writer.close();
  };
  const receive = async () => {
    let offset = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      for (let i = 0; i < value.length; i++) if (value[i] !== (((offset + i) >>> 20) & 255)) assert.fail(`wrong byte at ${offset + i}`);
      offset += value.length;
    }
    assert.equal(offset, mib * 2 ** 20);
  };
  await Promise.all([feed(), receive()]);
  assert.equal((await pipe.done).exitCode, 0);
  console.log({ roundTripMiBPerSecond: mib * 1000 / (performance.now() - start) });
  await sample(batches * 64);
} finally {
  delay.disable();
  await linux.shutdown();
}
