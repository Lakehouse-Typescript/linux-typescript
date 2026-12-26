import assert from 'node:assert/strict';
import { test } from 'node:test';
import { MemoryDisk } from '../../src/fs/block.ts';
import { formatExt4 } from '../../src/fs/ext4/index.ts';
import { EIO, Errno } from '../../src/kernel/errno.ts';
import { CrashDisk } from './crash.ts';
import { MB, ROOT, check, get, mount, noTools, pattern, read, write } from './support.ts';

for (const [operation, at] of [['write', 1], ['write', 2], ['flush', 1], ['flush', 2]] as const) {
  test(`ext4 keeps synced data after EIO at ${operation} ${at}`, () => {
    const image = new MemoryDisk('disk', 8 * MB);
    formatExt4(image, { journalBlocks: 1024 });
    const disk = new CrashDisk(image, 4096);
    const fs = mount(disk);
    const saved = pattern(5000, 41);
    write(fs.root.create('saved', 0o100644, ROOT, 0), 0, saved);
    fs.sync();
    const next = fs.root.create('next', 0o100644, ROOT, 0);
    write(next, 0, pattern(8192, 42));
    let calls = 0;
    disk.onEvent = (what) => {
      if (what === operation && ++calls === at) throw new Errno(EIO);
    };
    assert.throws(() => fs.sync(), { errno: EIO });
    assert.ok(calls >= at);
    const durable = disk.durable();
    const again = mount(durable);
    assert.deepEqual(read(get(again, 'saved')), saved);
    again.shutdown();
    if (!noTools) check(durable);
  });
}
