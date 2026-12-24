import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import type { Linux } from '../../src/api.ts';
import { inside, online } from '../library/support.ts';
import { Puppet } from '../support/puppet.ts';

const PAGE = 4096;
const BASE = 0x4000_0000;
const [MMAP, WRITE, OPENAT, GETRANDOM, MADVISE, SWAPON, SWAPOFF] = [222, 64, 56, 278, 233, 224, 225];
const [FREE, PAGEOUT, POPULATE_READ] = [8, 21, 22];

describe('memory that runs short', { skip: !(await online()) && 'Docker Hub cannot be reached' }, () => {
  let linux: Linux;
  const sh = async (script: string): Promise<string> => {
    const { stdout, stderr } = await linux.exec(script);
    assert.equal(stderr, '');
    return stdout;
  };

  before(async () => {
    ({ linux } = await inside());
    await sh(`cd /root; dd if=/dev/zero of=swap bs=1M count=64 2>/dev/null; chmod 600 swap; mkswap swap >/dev/null
      echo +memory > /sys/fs/cgroup/cgroup.subtree_control; head -c 32m /dev/urandom > /root/data`);
  });
  after(() => linux?.shutdown());

  test('a mapped file can be larger than memory', async () => {
    await sh('mkdir /sys/fs/cgroup/file; echo 8M > /sys/fs/cgroup/file/memory.max; dd if=/dev/zero of=/root/large bs=1M count=24 2>/dev/null');
    const puppet = await Puppet.start(linux);
    await sh(`echo ${await puppet.call(172, [])} > /sys/fs/cgroup/file/cgroup.procs`);
    const fd = await puppet.call(OPENAT, [-100, '/root/large', 0, 0]);
    assert.equal(await puppet.call(MMAP, [BASE, 24 << 20, 1, 0x11, fd, 0]), BASE);
    assert.equal(await puppet.call(MADVISE, [BASE, 24 << 20, POPULATE_READ]), 0);
    await puppet.end();
    assert.equal(await sh('grep "^oom " /sys/fs/cgroup/file/memory.events'), 'oom 0\n');
  });

  // The answers are those of a real 6.18 system.
  test('what swapon(2) puts to use stays as it is', async () => {
    const out = await linux.exec(`cd /root; swapon swap; cat /proc/swaps; dmesg | tail -n 1 | sed 's/^[^]]*] //; s/extents.*//'
      swapon swap; rm swap; mv swap other; echo x >> swap; (: > swap); truncate -s 0 swap; mount -t tmpfs none /mnt; cp swap /mnt/; swapon /mnt/swap; umount /mnt
      swapoff swap; swapoff swap; cat /proc/swaps`);
    assert.equal(out.stdout, `Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority
/root/swap                              file\t\t65532\t\t0\t\t-2
Adding 65532k swap on /root/swap.  Priority:-2${' '}
Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority
`);
    const reasons = out.stderr.trim().split('\n').map((l) => l.split(': ').at(-1));
    assert.deepEqual(reasons, [
      'Resource busy', 'Operation not permitted', 'Operation not permitted', 'Text file busy', 'Text file busy', 'Text file busy', 'Invalid argument', 'Invalid argument',
    ]);
  });

  test('areas that swapon(2) refuses', async () => {
    const puppet = await Puppet.start(linux);
    const tryOn = async (header: Record<number, number>, size: number, more = 'true'): Promise<string> => {
      const page = new Uint8Array(PAGE);
      const v = new DataView(page.buffer);
      page.set(new TextEncoder().encode('SWAPSPACE2'), 4086);
      for (const [at, value] of Object.entries({ 1024: 1, 1028: 255, ...header })) v.setUint32(Number(at), value, true);
      await linux.files.write('/root/try', page);
      await sh(`cd /root; chmod 600 try; ${more}; truncate -s ${size} try`);
      const result = await puppet.call(SWAPON, ['/root/try', 0]);
      if (result === 0) await puppet.call(SWAPOFF, ['/root/try']);
      return `${result} ${(await sh("dmesg | tail -n 1 | sed 's/^[^]]*] //; s/ extents:.*//'")).trim()}`;
    };
    const filled = 'dd if=/dev/zero of=try bs=4k seek=1 count=255 2>/dev/null';
    assert.equal(await tryOn({}, 1 << 20, filled), '0 Adding 1020k swap on /root/try.  Priority:-2');
    assert.equal(await tryOn({}, 1 << 20, 'fallocate -l 1048576 try'), '0 Adding 1020k swap on /root/try.  Priority:-2');
    assert.equal(await tryOn({}, 1 << 20), '-22 swapon: file /root/try has unallocated extents');
    assert.equal(await tryOn({ 1024: 2 }, 1 << 20, filled), '-22 Unable to handle swap header version 2');
    assert.equal(await tryOn({ 1028: 0 }, 1 << 20, filled), '-22 Empty swap-file');
    assert.equal(await tryOn({ 1028: 256 }, 1 << 20, filled), '-22 Swap area shorter than signature indicates');
    assert.equal(await tryOn({ 4088: 0 }, 1 << 20, filled), '-22 Unable to find swap-space signature');
    assert.equal(await puppet.call(SWAPON, ['/root/try', 0x80000]), -22);
    assert.equal(await puppet.call(SWAPON, ['/root', 0]), -21);
    assert.equal(await puppet.call(SWAPON, ['/dev/null', 0]), -22);
    assert.equal(await puppet.call(SWAPOFF, ['/none']), -2);
    await puppet.end();
  });

  test('a program larger than its limit goes to swap and comes back whole', async () => {
    const out = await sh(`cd /sys/fs/cgroup; swapon /root/swap; mkdir a; echo 16M > a/memory.max
      md5sum < /root/data; cat /root/data | sh -c 'echo 0 > a/cgroup.procs; exec tail -c 32m' | md5sum
      [ $(cat a/memory.swap.peak) -gt $((8 << 20)) ] && echo swapped; cat a/memory.swap.current; grep '^oom_kill ' a/memory.events
      exec 2>/dev/null; echo 4M > a/memory.swap.max; cat /root/data | sh -c 'echo 0 > a/cgroup.procs; exec tail -c 32m' | wc -c; grep '^oom_kill ' a/memory.events; cat a/memory.swap.current
      grep -c '^max 0$' a/memory.swap.events; swapoff /root/swap`);
    const [plain, through, ...rest] = out.trim().split('\n');
    assert.equal(through, plain);
    assert.deepEqual(rest, ['swapped', '0', 'oom_kill 0', '0', 'oom_kill 1', '0', '0']);
  });

  test('files in memory go to swap', async () => {
    const out = await sh(`cd /sys/fs/cgroup; swapon /root/swap; mkdir b; echo 8M > b/memory.max; mount -t tmpfs none /mnt
      md5sum < /root/data; sh -c 'echo 0 > b/cgroup.procs; cat /root/data > /mnt/f; md5sum < /mnt/f'
      stat -c %s:%b /mnt/f; [ $(cat b/memory.swap.current) -gt $((8 << 20)) ] && echo swapped; umount /mnt; cat b/memory.swap.current; grep '^oom ' b/memory.events
      mount -t tmpfs -o noswap none /mnt; grep -c noswap /proc/mounts; exec 2>/dev/null; sh -c 'echo 0 > b/cgroup.procs; exec cat /root/data > /mnt/f'; grep '^oom_kill ' b/memory.events; umount /mnt; swapoff /root/swap`);
    const [plain, through, ...rest] = out.trim().split('\n');
    assert.equal(through, plain);
    assert.deepEqual(rest, ['33554432:65536', 'swapped', '0', 'oom 0', '1', 'oom_kill 1']);
  });

  test('pages that a program gives away', async () => {
    await sh('swapon /root/swap');
    const puppet = await Puppet.start(linux);
    const pid = await puppet.call(172, []);
    const shown = async (): Promise<string> => sh(`grep VmSwap /proc/${pid}/status | tr -s ' \t' ' '; sed -n '/^${BASE.toString(16)}-/,/^VmFlags/p' /proc/${pid}/smaps | grep -E '^(Rss|Swap|SwapPss|LazyFree):' | tr -s ' ' | tr '\n' ' '`);
    const save = async (name: string): Promise<void> => {
      const fd = await puppet.call(OPENAT, [-100, name, 0o101, 0o600]);
      assert.equal(await puppet.call(WRITE, [fd, BASE, 16 * PAGE]), 16 * PAGE);
    };
    assert.equal(await puppet.call(MMAP, [BASE, 16 * PAGE, 3, 0x22, -1, 0]), BASE);
    for (let i = 0; i < 256; i++) assert.equal(await puppet.call(GETRANDOM, [BASE + i * 256, 256, 0]), 256);
    await save('/root/before');
    assert.equal(await puppet.call(MADVISE, [BASE, 16 * PAGE, PAGEOUT]), 0);
    assert.equal(await shown(), 'VmSwap: 64 kB\nRss: 0 kB LazyFree: 0 kB Swap: 64 kB SwapPss: 64 kB ');
    await save('/root/after');
    assert.equal(await shown(), 'VmSwap: 0 kB\nRss: 64 kB LazyFree: 0 kB Swap: 0 kB SwapPss: 0 kB ');
    assert.equal(await puppet.call(MADVISE, [BASE, 16 * PAGE, PAGEOUT]), 0);
    await sh('cmp /root/before /root/after; swapoff /root/swap');
    await save('/root/off');
    // Freed pages keep their content until somebody needs the memory.
    assert.equal(await puppet.call(MADVISE, [BASE, 16 * PAGE, FREE]), 0);
    assert.equal(await shown(), 'VmSwap: 0 kB\nRss: 64 kB LazyFree: 64 kB Swap: 0 kB SwapPss: 0 kB ');
    assert.equal(await puppet.call(GETRANDOM, [BASE, 1, 0]), 1);
    assert.equal(await shown(), 'VmSwap: 0 kB\nRss: 64 kB LazyFree: 60 kB Swap: 0 kB SwapPss: 0 kB ');
    await puppet.end();
    await sh('cmp /root/before /root/off');
  });
});
