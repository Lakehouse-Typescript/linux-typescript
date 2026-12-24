import assert from 'node:assert/strict';
import { test } from 'node:test';
import { WaitQueue } from '../../src/kernel/wait.ts';
import type { Blocking } from '../../src/kernel/wait.ts';
import { FakeKernel, FakeTask } from './fake.ts';

test('sleeping routines wake by event, timeout and signal', () => {
  const k = new FakeKernel(8);
  const t = new FakeTask(k);
  const q = new WaitQueue();
  const seen: string[] = [];
  function* routine(): Blocking<number> {
    seen.push(yield* t.sleep(q, { deadline: k.now() + 5e9 }));
    seen.push(yield* t.sleep(q, { deadline: k.now() + 5e9 }));
    seen.push(yield* t.sleep(q));
    return 7;
  }
  const job = k.spawn(routine());
  k.addTimer(k.now() + 1e9, () => q.wakeAll());
  k.addTimer(k.now() + 30e9, () => t.interrupt());
  k.run();
  assert.deepEqual(seen, ['event', 'timeout', 'signal']);
  assert.equal(job.value, 7);
});
