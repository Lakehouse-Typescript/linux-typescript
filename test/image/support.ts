import { nodeHost } from '../../src/host/node.ts';
import { MemoryFile, SparseDisk } from '../../src/fs/sparse-disk.ts';
import type { Inode } from '../../src/fs/vfs.ts';
import { packTree } from '../../src/image/pack.ts';
import { createKernel, memoryRoot } from '../../src/kernel/boot.ts';
import { concat } from '../../src/lib/bytes.ts';

/** An empty directory in memory. */
export function emptyRoot(): Inode {
  const kernel = createKernel({ host: nodeHost(), memoryMB: 64, interpretOnly: true });
  const sb = memoryRoot(kernel);
  kernel.filesystems.adopt(sb);
  return sb.root;
}
export const pack = (root: Inode): Uint8Array => concat(Array.from(packTree(root), (p) => p.slice()));
export const memoryDisk = (size: number): SparseDisk => SparseDisk.create('test', new MemoryFile(), size);
export const bytes = (text: string): Uint8Array => new TextEncoder().encode(text);

/** Numbers that are the same in every run. */
export function random(seed: number): (below: number) => number {
  let x = seed;
  return (below) => {
    x = (Math.imul(x, 1103515245) + 12345) >>> 0;
    return Math.floor((x / 2 ** 32) * below);
  };
}
