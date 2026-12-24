/** What name_to_handle_at(2) and fanotify(7) call a file by, whatever its names are. */
import { StructWriter } from '../lib/struct.ts';
import type { Inode } from './vfs.ts';

export const HANDLE_SIZE = 12;
export const HANDLE_TYPE = 1;

export function fileHandle(inode: { ino: number; generation: number }): Uint8Array {
  return new StructWriter(HANDLE_SIZE).u64(inode.ino).u32(inode.generation).bytes;
}

/** Whether a handle leads back to the file. Files that come and go by themselves have none that lasts. */
export const hasHandles = (inode: Inode): boolean => !inode.sb.volatile;
