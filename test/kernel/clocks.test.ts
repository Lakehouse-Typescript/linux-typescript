import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import type { Linux } from '../../src/api.ts';
import { inside, online } from '../library/support.ts';
import { Puppet } from '../support/puppet.ts';

const [TIMERFD_CREATE, TIMERFD_SETTIME, TIMERFD_GETTIME] = [85, 86, 87];
const [TIMER_CREATE, TIMER_GETTIME, TIMER_SETTIME, CLOCK_SETTIME] = [107, 108, 110, 112];
const [REALTIME, ABSTIME] = [0, 1];

describe('clocks', { skip: !(await online()) && 'Docker Hub cannot be reached' }, () => {
  let linux: Linux;
  let puppet: Puppet;
  before(async () => {
    ({ linux } = await inside());
    puppet = await Puppet.start(linux);
  });
  after(async () => {
    await puppet?.end();
    await linux?.shutdown();
  });

  // clock_settime(2): only timers for a time of the clock notice.
  test('setting the clock leaves relative timers alone', async () => {
    const seconds = (...n: number[]): Uint8Array => new Uint8Array(new BigUint64Array(n.map(BigInt)).buffer);
    const start = 2_000_000_000;
    const left = async (call: number, timer: number): Promise<number> => {
      const out = new Uint8Array(32);
      assert.equal(await puppet.call(call, [timer, out]), 0);
      return Number(new DataView(out.buffer).getBigInt64(16, true));
    };
    assert.equal(await puppet.call(CLOCK_SETTIME, [REALTIME, seconds(start, 0)]), 0);
    const fds: number[] = [];
    for (const [flags, value] of [[0, 1000], [ABSTIME, start + 1000]] as const) {
      const fd = await puppet.call(TIMERFD_CREATE, [REALTIME, 0]);
      assert.equal(await puppet.call(TIMERFD_SETTIME, [fd, flags, seconds(0, 0, value, 0), 0]), 0);
      fds.push(fd);
    }
    const id = new Uint8Array(4);
    assert.equal(await puppet.call(TIMER_CREATE, [REALTIME, 0, id]), 0);
    assert.equal(await puppet.call(TIMER_SETTIME, [id[0]!, 0, seconds(0, 0, 1000, 0), 0]), 0);

    assert.equal(await puppet.call(CLOCK_SETTIME, [REALTIME, seconds(start + 500, 0)]), 0);
    const near = (n: number, wanted: number): void => assert.ok(n > wanted - 60 && n <= wanted, `${n} instead of ${wanted}`);
    near(await left(TIMERFD_GETTIME, fds[0]!), 1000);
    near(await left(TIMERFD_GETTIME, fds[1]!), 500);
    near(await left(TIMER_GETTIME, id[0]!), 1000);
  });
});
