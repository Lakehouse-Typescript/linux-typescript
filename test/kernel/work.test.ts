import assert from 'node:assert/strict';
import { test } from 'node:test';
import { nodeHost } from '../../src/host/node.ts';
import { Kernel } from '../../src/kernel/kernel.ts';

function setup() {
  const turns: (() => void)[] = [];
  let now = 0;
  const host = {
    ...nodeHost(),
    soon: (fn: () => void) => turns.push(fn),
    later: () => () => {},
    steady: () => now,
  };
  const kernel = new Kernel({ host, memoryMB: 64, interpretOnly: true });
  function turn() {
    assert.equal(turns.length, 1);
    turns.pop()!();
  }
  return { kernel, turns, turn, advance: () => { now += 10; } };
}

test('posted work runs before timers, then deferred work, including new callbacks in order', () => {
  const { kernel, turn, turns } = setup();
  const seen: string[] = [];
  kernel.defer(() => {
    seen.push('defer');
    kernel.post(() => seen.push('next pass'));
    kernel.defer(() => seen.push('last'));
  });
  kernel.addTimer(0, () => {
    seen.push('timer');
    kernel.defer(() => seen.push('from timer'));
  });
  kernel.post(() => {
    seen.push('first');
    kernel.post(() => seen.push('nested'));
    kernel.defer(() => seen.push('from post'));
  });
  kernel.post(() => seen.push('second'));
  turn();
  assert.deepEqual(seen, ['first', 'second', 'nested', 'timer', 'defer', 'from post', 'from timer', 'last', 'next pass']);
  assert.equal(turns.length, 0);
});

test('deferred work yields after 1000 callbacks and resumes in order across turns', () => {
  const { kernel, turn, turns, advance } = setup();
  let done = 0;
  function enqueue(i: number): void {
    kernel.defer(() => {
      assert.equal(done++, i);
      if (i === 0) advance();
      if (i < 4096) enqueue(i + 4096);
      if (i === 1000) kernel.post(() => assert.equal(done, 2000));
    });
  }
  for (let i = 0; i < 4096; i++) enqueue(i);
  turn();
  assert.equal(done, 1000);
  turn();
  assert.equal(done, 8192);
  assert.equal(turns.length, 0);
  enqueue(8192);
  turn();
  assert.equal(done, 8193);
});

for (const kind of ['post', 'defer'] as const) {
  test(`a throwing ${kind} callback leaves later work queued and is never replayed`, () => {
    const { kernel, turn } = setup();
    const seen: number[] = [];
    kernel[kind](() => {
      seen.push(1);
      throw new Error('stop');
    });
    kernel[kind](() => seen.push(2));
    assert.throws(turn, /stop/);
    kernel[kind](() => seen.push(3));
    turn();
    assert.deepEqual(seen, [1, 2, 3]);
  });
}
