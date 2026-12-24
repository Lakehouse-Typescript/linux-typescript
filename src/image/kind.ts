import { isSparseDisk } from '../fs/sparse-disk.ts';

/** Does a file with these first 4096 bytes hold a disk, with or without partitions? */
export function isDiskImage(head: Uint8Array): boolean {
  if (isSparseDisk(head)) return true;
  // The magic number of ext2 and its successors.
  if (head[1080] === 0x53 && head[1081] === 0xef) return true;
  return head[510] === 0x55 && head[511] === 0xaa;
}
