/** Damage metadata at random. Whatever happens then, it must end with an error number, and it must end. */
import assert from 'node:assert/strict';
import { MemoryDisk } from '../../src/fs/block.ts';
import type { Ext4Super } from '../../src/fs/ext4/filesystem.ts';
import { isDir, isLink } from '../../src/fs/vfs.ts';
import type { Inode } from '../../src/fs/vfs.ts';
import { Errno } from '../../src/kernel/errno.ts';
import { FLAVOURS, Fuzzer } from './fuzz.ts';
import { ROOT, Random, contents, fallocate, fsync, messages, mount, pattern, read, truncate, write } from './support.ts';

/** Run something that may fail, but only in the agreed way. */
function attempt<T>(fn: () => T): T | null {
  try {
    return fn();
  } catch (e) {
    if (e instanceof Errno) return null;
    throw e;
  }
}

/** An image with some history. */
function usedImage(flavour: string, seed: number): MemoryDisk {
  const f = new Fuzzer(FLAVOURS[flavour]!(), seed, { steps: 0, maxFile: 200_000, burst: 400 });
  for (let i = 0; i < 500; i++) f.step();
  f.close();
  return f.disk as MemoryDisk;
}

function metadataBlocks(disk: MemoryDisk): { blocks: number[]; size: number } {
  const fs = mount(disk, { readOnly: true });
  contents(fs);
  const { cache } = fs.store as unknown as { cache: Map<number, unknown> };
  return { blocks: [...cache.keys()], size: fs.blockSize };
}

function hurt(disk: MemoryDisk, blocks: readonly number[], size: number, random: Random): string {
  const done: string[] = [];
  for (let n = 1 + random.below(random.pick([1, 5, 50])); n > 0; n--) {
    const nr = random.pick(blocks);
    const data = new Uint8Array(size);
    disk.read(nr * size, data);
    const v = new DataView(data.buffer);
    const at = random.below(size / 4) * 4;
    const kind = random.below(8);
    if (kind < 3) data[at + random.below(4)]! ^= 1 << random.below(8);
    else if (kind < 5) v.setUint32(at, random.pick([0, 1, 0xffffffff, random.below(20000), random.below(2 ** 32), random.pick(blocks)]), true);
    else if (kind < 6) v.setUint16(at, random.pick([0, 0xffff, random.below(65536), random.below(20)]), true);
    else if (kind < 7) data.fill(random.pick([0, 0xff, random.below(256)]), at, at + random.below(200));
    // Also swap whole blocks, whose content makes sense, but not here.
    else if (n === 1) disk.read(random.pick(blocks) * size, data);
    disk.write(nr * size, data);
    done.push(`${nr}+${at} kind ${kind}`);
  }
  return done.slice(0, 5).join(', ');
}

/** Look at everything, but not forever: damaged directories can contain themselves. */
function wander(fs: Ext4Super, random: Random): Inode[] {
  const found: Inode[] = [];
  const queue: Inode[] = [fs.root];
  const seen = new Set<Inode>([fs.root]);
  while (queue.length > 0 && found.length < 3000) {
    const inode = queue.pop()!;
    found.push(inode);
    attempt(() => inode.listXattr().map((n) => attempt(() => inode.getXattr(n))));
    if (isLink(inode.mode)) attempt(() => inode.readlink());
    if (inode.pages && random.chance(0.3)) attempt(() => read(inode, 0, 50_000));
    if (inode.pages && random.chance(0.1) && inode.size > 100_000) attempt(() => read(inode, inode.size - 10_000, 10_000));
    if (!isDir(inode.mode)) continue;
    const names: string[] = [];
    attempt(() => inode.iterate(2, (name) => names.push(name) < 2000));
    for (const name of names) {
      const child = attempt(() => inode.lookup(name));
      if (!child || seen.has(child)) continue;
      child.pin();
      seen.add(child);
      queue.push(child);
    }
  }
  return found;
}

function disturb(fs: Ext4Super, found: readonly Inode[], random: Random): void {
  const dirs = found.filter((i) => isDir(i.mode));
  const files = found.filter((i) => i.pages);
  for (let i = 0; i < 80; i++) {
    const dir = random.pick(dirs);
    const file = files.length > 0 ? random.pick(files) : null;
    const name = `new${i}`;
    attempt(() => {
      switch (random.below(10)) {
        case 0: case 1: return void dir.create(name, 0o100600, ROOT, 0);
        case 2: return void dir.mkdir(name, 0o755, ROOT);
        case 3: return void (file && write(file, random.below(400_000), pattern(20_000, i)));
        case 4: return void (file && truncate(file, random.below(file.size + 1)));
        case 5: return void (file && fallocate(file, random.pick([0, 1, 3, 0x10, 8, 0x20]), random.below(20) * 16384, 65536));
        case 6: return void random.pick(found).setXattr('user.new', pattern(random.below(300), 1), 0);
        case 7: case 8: {
          const names: string[] = [];
          dir.iterate(2, (n) => names.push(n) < 50);
          if (names.length === 0) return;
          const victim = random.pick(names);
          const inode = dir.lookup(victim);
          if (!inode) return;
          inode.pin();
          try {
            if (random.chance(0.3)) dir.rename(victim, inode, random.pick(dirs), name, null, false);
            else if (isDir(inode.mode)) dir.rmdir(victim, inode);
            else dir.unlink(victim, inode);
          } finally {
            inode.unpin();
          }
          return;
        }
        default: return void (file && random.chance(0.3) ? fsync(file) : fs.sync());
      }
    });
  }
}

export function damageTest(flavour: string, seed: number, cases: number): { mounted: number; slowest: number } {
  const clean = usedImage(flavour, seed);
  const { blocks, size } = metadataBlocks(clean);
  const content = clean.toBytes();
  let mounted = 0;
  let slowest = 0;
  for (let i = 0; i < cases; i++) {
    const random = new Random(seed * 100_003 + i);
    const disk = new MemoryDisk('damaged', clean.size, content);
    const what = hurt(disk, blocks, size, random);
    const start = Date.now();
    let fs: Ext4Super | null = null;
    try {
      fs = attempt(() => mount(disk, { options: random.pick(['', 'errors=remount-ro', 'errors=continue']) }));
      if (fs) {
        mounted++;
        const found = wander(fs, random);
        disturb(fs, found, random);
        for (const inode of found.slice(1)) inode.unpin();
        fs.shutdown();
        assert.equal(fs.kernel.phys.caches.size, 0);
      }
    } catch (e) {
      throw new Error(`${flavour}, seed ${seed}, case ${i} (${what}): ${String((e as Error).stack)}\nkernel:\n${fs ? messages(fs).slice(-10).join('\n') : ''}`);
    }
    slowest = Math.max(slowest, Date.now() - start);
  }
  return { mounted, slowest };
}
