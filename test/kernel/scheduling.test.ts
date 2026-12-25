import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import type { Linux } from '../../src/api.ts';
import { inside, online } from '../library/support.ts';
import { Puppet } from '../support/puppet.ts';

const [OPENAT, FTRUNCATE, FUTEX, SET_ROBUST_LIST, SCHED_SETSCHEDULER, GETPID, MMAP, EXECVE] = [56, 46, 98, 99, 119, 172, 222, 221];
const SCHED_FIFO = 1;
const [LOCK_PI, UNLOCK_PI] = [6, 7];
const [EDEADLK, ETIMEDOUT] = [35, 110];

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

/** A struct timespec, that many seconds from now. */
const timeIn = (seconds: number): Uint8Array => {
  const at = Date.now() + seconds * 1000;
  return new Uint8Array(new BigInt64Array([BigInt(Math.floor(at / 1000)), BigInt((at % 1000) * 1e6)]).buffer);
};

// A test that fails can leave a lock behind, for which the next one would wait for ever.
describe('locks that lend priority', { timeout: 120_000, skip: !(await online()) && 'Docker Hub cannot be reached' }, () => {
  /** Memory that all puppets share, with one lock after the other. */
  const AT = 0x4000_0000;
  let linux: Linux;
  const puppets: { program: Puppet; pid: number }[] = [];
  before(async () => {
    ({ linux } = await inside());
    for (let i = 0; i < 3; i++) {
      const program = await Puppet.start(linux);
      const fd = await program.call(OPENAT, [-100, '/dev/shm/locks', 0o102, 0o600]);
      await program.call(FTRUNCATE, [fd, 4096]);
      assert.equal(await program.call(MMAP, [AT, 4096, 3, 0x11, fd, 0]), AT);
      puppets.push({ program, pid: await program.call(GETPID, []) });
    }
  });
  after(() => linux?.shutdown());

  const lock = (who: number, n: number, seconds = 0): Promise<number> =>
    puppets[who]!.program.call(FUTEX, [AT + 4 * n, LOCK_PI, 0, seconds ? timeIn(seconds) : 0, 0, 0]);
  const unlock = (who: number, n: number): Promise<number> => puppets[who]!.program.call(FUTEX, [AT + 4 * n, UNLOCK_PI, 0, 0, 0, 0]);
  const real = async (who: number, priority: number): Promise<void> => {
    const { program, pid } = puppets[who]!;
    assert.equal(await program.call(SCHED_SETSCHEDULER, [pid, priority ? SCHED_FIFO : 0, Uint8Array.of(priority, 0, 0, 0)]), 0);
  };
  /** What /proc shows after a moment: the priority that counts, for all three. */
  const priorities = async (): Promise<number[]> => {
    const { stdout } = await linux.exec(`sleep 0.05; cat ${puppets.map(({ pid }) => `/proc/${pid}/stat`).join(' ')}`);
    return stdout.trim().split('\n').map((l) => Number(l.split(' ')[17]));
  };
  const word = async (who: number, n: number): Promise<number> => new DataView((await puppets[who]!.program.peek(AT + 4 * n, 4)).buffer).getUint32(0, true);

  test('the owner gets the priority of who waits, also along a row', async () => {
    await real(1, 20);
    await real(2, 30);
    await lock(0, 0);
    await lock(1, 1);
    const first = lock(1, 0);
    assert.deepEqual(await priorities(), [-21, -21, -31]);
    const second = lock(2, 1, 3);
    assert.deepEqual(await priorities(), [-31, -31, -31]);
    assert.equal(await second, -ETIMEDOUT);
    assert.deepEqual(await priorities(), [-21, -21, -31]);
    assert.equal(await unlock(0, 0), 0);
    assert.equal(await first, 0);
    assert.deepEqual(await priorities(), [20, -21, -31]);
    await unlock(1, 0);
    await unlock(1, 1);
  });

  test('a circle is an error', async () => {
    await lock(0, 0);
    await lock(1, 1);
    const waiting = lock(0, 1);
    await priorities();
    assert.equal(await lock(1, 0), -EDEADLK);
    await unlock(1, 1);
    assert.equal(await waiting, 0);
    await unlock(0, 0);
    await unlock(0, 1);
  });

  test('a lock of a program that ends goes to the next', async () => {
    const DIED = 0x4000_0000;
    await lock(1, 0);
    const next = lock(0, 0);
    await priorities();
    await puppets[1]!.program.end();
    assert.equal(await next, 0);
    assert.equal(((await word(0, 0)) & DIED) !== 0, true);
    // The new program does not know about a robust lock that the old one held.
    const { program, pid } = puppets[2]!;
    const list = Puppet.at(0);
    await program.poke(AT + 64, new Uint8Array(new Uint32Array([pid]).buffer));
    await program.call(SET_ROBUST_LIST, [list, 24], [new Uint8Array(new BigInt64Array([BigInt(list + 32), BigInt(AT + 64 - list - 32), 0n, 0n, BigInt(list)]).buffer)]);
    void program.call(EXECVE, ['/bin/sleep', 0, 0], [new Uint8Array(new BigInt64Array([BigInt(list + 32), BigInt(AT + 64 - list - 32), 0n, 0n, BigInt(list)]).buffer)]).catch(() => {});
    await priorities();
    assert.equal(((await word(0, 16)) & DIED) !== 0, true);
  });
});
