import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import type { Linux } from '../../src/api.ts';
import { inside, online } from '../library/support.ts';
import { Puppet } from '../support/puppet.ts';

const PAGE = 4096;
const BASE = 0x4000_0000;
const [OPENAT, FTRUNCATE, FSYNC, CLOSE, WRITE, READ, LSEEK] = [56, 46, 82, 57, 64, 63, 62];
const [MMAP, MUNMAP, MREMAP, MPROTECT, MSYNC, MLOCK, MUNLOCK, MADVISE] = [222, 215, 216, 226, 227, 228, 229, 233];
const [ENOMEM, EINVAL, EOPNOTSUPP] = [-12, -22, -95];
const [SHARED, PRIVATE, VALIDATE, FIXED, ANONYMOUS, HUGE, SYNC] = [1, 2, 3, 0x10, 0x20, 0x40000, 0x80000];
const WILLNEED = 3;
const LAST = 2n ** 64n - 1n;

// The answers are those of a real 6.18 system.
describe('memory calls', { skip: !(await online()) && 'Docker Hub cannot be reached' }, () => {
  let linux: Linux;
  let puppet: Puppet;
  const map = (flags: number, fd = -1): Promise<number> => puppet.call(MMAP, [BASE, 2 * PAGE, 3, flags, fd, 0]);
  const open = async (name: string): Promise<number> => puppet.call(OPENAT, [-100, name, 0o102, 0o600]);

  before(async () => {
    ({ linux } = await inside());
    puppet = await Puppet.start(linux);
  });
  after(async () => {
    await puppet?.end();
    await linux?.shutdown();
  });

  test('sizes that wrap around are 0, and ranges that wrap around are refused', async () => {
    await map(PRIVATE | FIXED | ANONYMOUS);
    const all = async (length: bigint): Promise<number[]> => {
      const out: number[] = [];
      for (const [nr, more] of [[MLOCK, 0], [MUNLOCK, 0], [MPROTECT, 3], [MSYNC, 4], [MADVISE, WILLNEED]] as const) out.push(await puppet.call(nr, [BASE, length, more]));
      return out;
    };
    assert.deepEqual(await all(0n), [0, 0, 0, 0, 0]);
    assert.deepEqual(await all(LAST), [0, 0, ENOMEM, 0, EINVAL]);
    assert.deepEqual(await all(LAST - 4095n), [EINVAL, EINVAL, ENOMEM, ENOMEM, EINVAL]);
    assert.deepEqual(await all(2n ** 63n), [ENOMEM, ENOMEM, ENOMEM, ENOMEM, ENOMEM]);
    assert.equal(await puppet.call(MUNMAP, [BASE, 2n ** 63n]), EINVAL);
    assert.equal(await puppet.call(MREMAP, [BASE, PAGE, 2n ** 47n, 1, 0]), EINVAL);
  });

  test('locking stops at a gap, advice goes on behind it', async () => {
    await puppet.call(MMAP, [BASE, 5 * PAGE, 3, PRIVATE | FIXED | ANONYMOUS, -1, 0]);
    await puppet.call(MUNMAP, [BASE + 2 * PAGE, PAGE]);
    const pid = await puppet.call(172, []);
    const flags = async (): Promise<string> =>
      (await linux.exec(`grep -A30 '^400' /proc/${pid}/smaps | grep VmFlags | head -n 2 | sed 's/VmFlags: rd wr mr mw me//; s/ac//'`)).stdout.replace(/ +/g, ' ');
    assert.equal(await puppet.call(MLOCK, [BASE, 5 * PAGE]), ENOMEM);
    assert.equal(await flags(), ' lo \n \n');
    assert.equal(await puppet.call(MUNLOCK, [BASE, 2 * PAGE]), 0);
    assert.equal(await puppet.call(MADVISE, [BASE, 5 * PAGE, 10]), ENOMEM);
    assert.equal(await flags(), ' dc \n dc \n');
  });

  test('flags that a mapping cannot have are refused', async () => {
    const fd = await open('/root/flags');
    await puppet.call(FTRUNCATE, [fd, 2 * PAGE]);
    assert.equal(await map(PRIVATE | SYNC, fd), EOPNOTSUPP);
    assert.equal(await map(SHARED | SYNC, fd), EOPNOTSUPP);
    assert.equal(await map(PRIVATE | SYNC | ANONYMOUS | FIXED), BASE);
    assert.equal(await map(VALIDATE | 0x200000, fd), EOPNOTSUPP);
    assert.equal(await map(0xf, fd), EINVAL);
    assert.equal(await map(PRIVATE | HUGE, fd), EINVAL);
    assert.equal(await map(PRIVATE | HUGE | ANONYMOUS), ENOMEM);
    assert.equal(await map(PRIVATE | HUGE | ANONYMOUS | (16 << 26)), EINVAL);
    await puppet.call(CLOSE, [fd]);
  });

  test('mapping a file and running a program count as access', async () => {
    const accessed = async (name: string): Promise<number> => Number((await linux.exec(['stat', '-c', '%X', name])).stdout);
    await linux.exec("cd /root; cp /bin/busybox true; printf '#!/root/true' > script; chmod +x script; touch -d 2001-01-01 flags true script");
    const fd = await open('/root/flags');
    assert.equal(await map(PRIVATE | FIXED, fd), BASE);
    assert.equal((await linux.exec(['/root/script'])).exitCode, 0);
    for (const name of ['flags', 'true', 'script']) assert.ok((await accessed(`/root/${name}`)) > 1e9, name);
    await puppet.call(CLOSE, [fd]);
  });

  test('what is written behind the end of a file goes when the file is saved', async () => {
    const fd = await open('/root/tail');
    await puppet.call(WRITE, [fd, '0123456789', 10]);
    assert.equal(await map(SHARED | FIXED, fd), BASE);
    const behind = async (): Promise<number> => (await puppet.peek(BASE + 20, 1))[0]!;
    await puppet.poke(BASE + 20, Uint8Array.of(7));
    assert.equal(await puppet.call(MSYNC, [BASE, PAGE, 1]), 0);
    assert.equal(await behind(), 7);
    assert.equal(await puppet.call(MSYNC, [BASE, PAGE, 4]), 0);
    assert.equal(await behind(), 0);
    await puppet.poke(BASE + 20, Uint8Array.of(7));
    assert.equal(await puppet.call(FSYNC, [fd]), 0);
    assert.equal(await behind(), 0);

    await puppet.poke(BASE + 20, Uint8Array.of(7));
    await puppet.call(FTRUNCATE, [fd, 100]);
    await puppet.call(LSEEK, [fd, 0, 0]);
    const bytes = new Uint8Array(200);
    assert.equal(await puppet.call(READ, [fd, bytes, 200]), 100);
    assert.equal(bytes[20], 0);
  });

  test('secret memory is for those who mapped it, and for nobody else', async () => {
    const fd = await puppet.call(447, [0]);
    const mapped = await puppet.call(MMAP, [BASE, 2 * PAGE, 3, SHARED | FIXED, fd, 0]);
    assert.deepEqual([mapped, await puppet.call(FTRUNCATE, [fd, 2 * PAGE]), await puppet.call(FTRUNCATE, [fd, 2 * PAGE])], [BASE, 0, EINVAL]);
    assert.equal(await puppet.call(MMAP, [0, PAGE, 3, PRIVATE, fd, 0]), EINVAL);
    assert.equal(await puppet.call(278, [BASE, 16, 0]), 16);
    assert.deepEqual([await puppet.call(READ, [fd, BASE, 1]), await puppet.call(LSEEK, [fd, 0, 0])], [EINVAL, -29]);

    const pid = await puppet.call(172, []);
    const outside = await linux.exec(`dd if=/proc/${pid}/mem bs=4096 skip=$((0x${BASE.toString(16)} / 4096)) count=1 of=/dev/null 2>&1 | head -n 1; grep -c 'secretmem (deleted)' /proc/${pid}/maps`);
    assert.match(outside.stdout, /I\/O error\n1\n$/);
    // It stays in memory, whatever anybody says.
    assert.deepEqual([await puppet.call(MUNLOCK, [BASE, PAGE]), await puppet.call(MADVISE, [BASE, PAGE, 4])], [0, EINVAL]);
    assert.match((await linux.exec(`grep VmLck /proc/${pid}/status`)).stdout, / 8 kB/);
    await puppet.call(MUNMAP, [BASE, 2 * PAGE]);
    await puppet.call(CLOSE, [fd]);
  });
});

test('out of memory at process creation fails only the request', { skip: !(await online()) && 'Docker Hub cannot be reached' }, async () => {
  const { machine, linux } = await inside();
  const { phys } = machine.kernel;
  const held: number[] = [];
  const reclaim = phys.reclaim;
  try {
    phys.reclaim = null;
    try {
      assert.throws(() => {
        for (;;) held.push(phys.alloc(false));
      }, { errno: -ENOMEM });
      await assert.rejects(linux.exec(['/bin/true']), { code: 'ENOMEM' });
      const child = linux.spawn(['/bin/true']);
      await assert.rejects(child.pid, { code: 'ENOMEM' });
      await assert.rejects(child.done, { code: 'ENOMEM' });

      // Return one frame per attempt until the program can start.
      let started = false;
      for (let i = 0; i < 64; i++) {
        phys.put(held.pop()!);
        try {
          const result = await linux.exec(['/bin/true']);
          assert.ok(result.exitCode === 0 || result.signal === 'SIGKILL');
          started = true;
          break;
        } catch (e) {
          assert.equal((e as { code: string }).code, 'ENOMEM');
        }
      }
      assert.ok(started);
    } finally {
      for (const frame of held) phys.put(frame);
      phys.reclaim = reclaim;
    }
    assert.equal((await linux.exec('echo alive')).stdout, 'alive\n');
  } finally {
    await linux.shutdown();
  }
});
