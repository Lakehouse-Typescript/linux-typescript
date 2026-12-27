import assert from 'node:assert/strict';
import { test } from 'node:test';
import { chunksOf } from '../../src/host/browser.ts';

test('browser streams release their reader at EOF and on early return', async () => {
  for (const stop of [false, true]) {
    let canceled = 0;
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(Uint8Array.of(42));
        if (!stop) controller.close();
      },
      cancel() {
        canceled++;
        throw new Error('transport is closed');
      },
    });
    const chunks = chunksOf(stream);
    assert.deepEqual((await chunks.next()).value, Uint8Array.of(42));
    if (stop) await chunks.return(undefined);
    else assert.equal((await chunks.next()).done, true);
    assert.equal(stream.locked, false);
    assert.equal(canceled, Number(stop));
  }
});
