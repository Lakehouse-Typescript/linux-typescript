import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import type { Linux } from '../../src/api.ts';
import { inside, online } from '../library/support.ts';
import { Puppet } from '../support/puppet.ts';

const SCHED_SETSCHEDULER = 119;
const SCHED_FIFO = 1;

describe('real-time programs', { skip: !(await online()) && 'Docker Hub cannot be reached' }, () => {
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

  /** What part of the time a normal program gets beside one that never sleeps. */
  const share = async (seconds: number): Promise<number> => {
    const { stdout } = await linux.exec(`for i in 1 2; do sh -c 'while :; do :; done' >/dev/null 2>&1 & echo $!; done`);
    const pids = stdout.trim().split('\n').map(Number);
    assert.equal(await puppet.call(SCHED_SETSCHEDULER, [pids[0]!, SCHED_FIFO, Uint8Array.of(50, 0, 0, 0)]), 0);
    const ticks = async (): Promise<number[]> =>
      (await linux.exec(`cat /proc/${pids[0]}/stat /proc/${pids[1]}/stat`)).stdout.trim().split('\n').map((l) => Number(l.split(' ')[13]));
    const from = await ticks();
    await new Promise((done) => setTimeout(done, seconds * 1000));
    const [busy, normal] = (await ticks()).map((n, i) => n - from[i]!);
    await linux.exec(`kill -9 ${pids.join(' ')}`);
    return normal! / (busy! + normal!);
  };

  test('leave the others the share that sched_rt_runtime_us sets', async () => {
    const usual = await share(4);
    assert.ok(usual > 0.01 && usual < 0.15, `${usual}`);
    await linux.exec('echo 500000 > /proc/sys/kernel/sched_rt_runtime_us');
    const half = await share(4);
    assert.ok(half > 0.3 && half < 0.7, `${half}`);
  });
});
