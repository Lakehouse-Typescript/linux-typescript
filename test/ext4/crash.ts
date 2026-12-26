/** Pull the plug at random moments, then look at what is left. */
import assert from 'node:assert/strict';
import { MemoryDisk } from '../../src/fs/block.ts';
import type { BlockDevice } from '../../src/fs/block.ts';
import { FLAVOURS, Fuzzer } from './fuzz.ts';
import type { Node } from './fuzz.ts';
import { Random, check, contents, find, messages, mount, read, recovered } from './support.ts';
import type { Ext4Super } from '../../src/fs/ext4/filesystem.ts';

/** A disk with a write cache. What was not flushed can get lost, in any order and combination. */
export class CrashDisk implements BlockDevice {
  readonly name = 'crash';
  readonly size: number;
  readonly sectorSize = 512;
  readonly readOnly = false;
  private readonly now: MemoryDisk;
  /** What survives in any case. */
  private readonly stable: MemoryDisk;
  private cached: { offset: number; data: Uint8Array }[] = [];
  /** Writes are cut into pieces of this size, each of which arrives or not. */
  private readonly piece: number;
  onEvent: ((operation: 'write' | 'flush') => void) | null = null;

  constructor(content: BlockDevice, piece: number) {
    this.size = content.size;
    this.piece = piece;
    this.now = copy(content);
    this.stable = copy(content);
  }
  read(offset: number, dst: Uint8Array): void {
    this.now.read(offset, dst);
  }
  write(offset: number, src: Uint8Array): void {
    this.onEvent?.('write');
    this.now.write(offset, src);
    this.cached.push({ offset, data: src.slice() });
  }
  flush(): void {
    this.onEvent?.('flush');
    for (const { offset, data } of this.cached) this.stable.write(offset, data);
    this.cached = [];
  }

  /** Only writes acknowledged by a completed flush. */
  durable(): MemoryDisk {
    return copy(this.stable);
  }

  /** The disk after a crash right now. */
  crash(random: Random): MemoryDisk {
    const disk = copy(this.stable);
    const share = random.pick([0, 0.1, 0.5, 0.9, 1]);
    for (const { offset, data } of this.cached)
      for (let at = 0; at < data.length; at += this.piece)
        if (random.next() < share) disk.write(offset + at, data.subarray(at, at + this.piece));
    return disk;
  }
}

function copy(from: BlockDevice): MemoryDisk {
  const to = new MemoryDisk('copy', from.size);
  const buffer = new Uint8Array(65536);
  const words = new BigUint64Array(buffer.buffer);
  for (let at = 0; at < from.size; at += buffer.length) {
    const part = buffer.subarray(0, Math.min(buffer.length, from.size - at));
    from.read(at, part);
    if (words.some((w) => w !== 0n)) to.write(at, part);
  }
  return to;
}

/** Something that was synced. */
interface Safe {
  node: Node;
  chain: readonly Node[];
  version: number;
  data: Uint8Array;
  /** The name was synced as well. */
  named: boolean;
}

/** Changes of a file and of the directories above it. */
const versionOf = (chain: readonly Node[]): number => chain.reduce((n, c) => n + c.version, 0);

export function crashTest(flavour: string, seed: number, steps: number, chance: number, mountOptions = ''): number {
  const random = new Random(seed * 7919);
  const image = FLAVOURS[flavour]!();
  const disk = new CrashDisk(image, 1024);
  const f = new Fuzzer(disk, seed, { steps, maxFile: 300_000, burst: 60, mountOptions, forgetful: seed % 2 === 0, hasty: seed % 3 !== 0 });
  /** What has to be there after a crash, unless it was changed again. */
  let promised = new Map<string, Safe>();
  let crashed: { disk: MemoryDisk; promised: Map<string, Safe> }[] = [];
  let count = 0;
  disk.onEvent = () => {
    if (random.chance(chance)) crashed.push({ disk: disk.crash(random), promised });
  };

  try {
    for (let i = 0; i < steps; i++) {
      f.synced = null;
      f.step();
      if (random.chance(chance)) crashed.push({ disk: disk.crash(random), promised });
      const states = crashed;
      crashed = [];
      for (const c of states) {
        examine(c.disk, c.promised, random, flavour.startsWith('bigalloc'));
        count++;
      }
      if (!f.synced) continue;
      promised = f.synced === 'all' ? new Map() : new Map(promised);
      f.forEachNode((node, path, chain) => {
        if (f.synced === 'all' || path === f.synced) promised.set(path, { node, chain, version: versionOf(chain), data: node.data.slice(), named: f.synced === 'all' || f.syncedName });
      });
    }
    disk.onEvent = null;
    f.verify();
    f.close();
  } catch (e) {
    throw new Error(`${flavour}, seed ${seed}, step ${f.log.length}\nlast steps:\n  ${f.log.slice(-8).join('\n  ')}\n${String((e as Error).stack)}`);
  }
  return count;
}

/** Crash again while the first crash is repaired. */
function crashWhileRecovering(disk: MemoryDisk, random: Random): MemoryDisk {
  const again = new CrashDisk(disk, 1024);
  let moments = 0;
  let result = disk;
  again.onEvent = () => {
    if (random.below(++moments) === 0) result = again.crash(random);
  };
  mount(again);
  return result;
}

function examine(disk: MemoryDisk, promised: Map<string, Safe>, random: Random, bigalloc: boolean): void {
  const twice = crashWhileRecovering(disk, random);
  // Once with the recovery of e2fsck, once with ours. Both must lead to the same files.
  const other = recovered(disk);
  // Version 1.47.0 leaves these things behind, after a crash of the real system as well.
  check(other, bigalloc ? /orphan_present is set|orphan file|Free blocks count wrong/i : /orphan_present is set|orphan file/i);
  const fs = mount(disk);
  try {
    keepsPromises(fs, promised);
    const tree = contents(fs);
    fs.shutdown();
    assert.deepEqual(messages(fs).filter((m) => /error|damaged/.test(m)), []);
    check(disk);
    const fsOther = mount(other);
    assert.deepEqual(Object.keys(contents(fsOther)).sort(), Object.keys(tree).sort(), 'e2fsck recovers other files');
    assert.deepEqual(contents(fsOther), tree, 'e2fsck recovers other content');
    fsOther.shutdown();
    const fsTwice = mount(twice);
    assert.deepEqual(contents(fsTwice), tree, 'a second crash during the recovery changes something');
    fsTwice.shutdown();
    check(twice);
  } catch (e) {
    throw new Error(`after the crash: ${messages(fs).join('\n')}\n${String((e as Error).stack)}`);
  }
}

function keepsPromises(fs: Ext4Super, promised: Map<string, Safe>): void {
  for (const [path, p] of promised) {
    if (versionOf(p.chain) !== p.version) continue;
    const inode = find(fs, path);
    if (!inode && !p.named) continue;
    assert.ok(inode, `${path} was synced, but is gone`);
    if (p.node.kind === 'file') assert.ok(Buffer.compare(read(inode), p.data) === 0, `${path} was synced, but has other content`);
    if (p.node.kind === 'link') assert.equal(inode.readlink(), p.node.target);
  }
}
