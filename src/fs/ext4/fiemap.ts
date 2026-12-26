/** Where the content of a file is on the device, see Documentation/filesystems/fiemap. */
import type { StoredExtent } from '../vfs.ts';
import { LOGICAL_LIMIT } from './extents.ts';
import type { Ext4Inode } from './inode.ts';
import { FL, INO } from './layout.ts';
import { Ranges } from './ranges.ts';

const PAGE = 4096;
const LAST = 0x1;
const UNKNOWN = 0x2;
const DELALLOC = 0x4;
const NOT_ALIGNED = 0x100;
const INLINE = 0x200;
const UNWRITTEN = 0x800;
/** What Linux says about files without extents: put together from single blocks. */
const MERGED = 0x1000;

/** Blocks with content that is only in memory so far. */
function waiting(inode: Ext4Inode, from: number, to: number): Ranges {
  const out = new Ranges();
  const { pages } = inode;
  if (!pages || pages.dirtyCount === 0) return out;
  const size = inode.fs.geo.blockSize;
  const end = Math.ceil(inode.size / size);
  const dirty = pages.dirtyIn(Math.floor(from / PAGE), Math.ceil(to / PAGE));
  for (const i of dirty) out.add((i * PAGE) / size, Math.min(end, ((i + 1) * PAGE) / size));
  return out;
}

/** Where the extended attributes are. Only the first place counts: the inode record, else the extra block. */
export function attributeExtentsOf(inode: Ext4Inode, startInRecord: number | null): StoredExtent[] {
  const { fs, xattrBlock, raw } = inode;
  if (startInRecord !== null) {
    const { nr, at } = fs.place(inode.ino);
    return [{ logical: 0, physical: nr * fs.geo.blockSize + at + startInRecord, length: raw.length - startInRecord, flags: LAST | NOT_ALIGNED | INLINE }];
  }
  return xattrBlock === 0 ? [] : [{ logical: 0, physical: xattrBlock * fs.geo.blockSize, length: fs.geo.blockSize, flags: LAST }];
}

/**
 * The first `most` extents in [from, to), in bytes. As on Linux they are cut
 * to whole blocks of that range, and the last one of the range is marked as
 * the last, even if the file goes on.
 */
export function extentsOf(inode: Ext4Inode, from: number, to: number, most: number): StoredExtent[] {
  const { fs, map } = inode;
  if (inode.flags & FL.INLINE_DATA) {
    if (inode.size === 0 || from >= inode.size || to <= from || most < 1) return [];
    const { nr, at } = fs.place(inode.ino);
    return [{ logical: 0, physical: nr * fs.geo.blockSize + at + INO.map, length: inode.size, flags: LAST | NOT_ALIGNED | INLINE }];
  }
  if (!map) return [];

  const size = fs.geo.blockSize;
  const end = Math.min(LOGICAL_LIMIT, Math.ceil(to / size));
  const dirty = waiting(inode, from, to);
  const found: StoredExtent[] = [];
  for (let pos = Math.floor(from / size); pos < end && found.length <= most; ) {
    const run = map.lookup(pos);
    let until = Math.min(end, run.logical + run.count);
    if (run.physical !== 0) {
      let physical = (run.physical + pos - run.logical) * size;
      let flags = inode.flags & FL.EXTENTS ? 0 : MERGED;
      if (run.unwritten) {
        const written = inode.pending.at(pos);
        const changed = dirty.at(pos);
        until = Math.min(until, written.until, changed.until);
        if (!written.inside) flags = changed.inside ? UNKNOWN | DELALLOC : UNWRITTEN;
        // Linux calls new content in reserved space unwritten, and programs that
        // copy files took that for a hole. This says that it is still on its way.
        if (flags & UNKNOWN) physical = 0;
      }
      const before = found[found.length - 1];
      const length = (until - pos) * size;
      const joins = before !== undefined && before.flags === flags && before.logical + before.length === pos * size &&
        (flags & UNKNOWN || before.physical + before.length === physical);
      if (joins) before.length += length;
      else found.push({ logical: pos * size, physical, length, flags });
    }
    pos = until;
  }
  if (found.length > most) found.length = most;
  else if (found.length > 0) found[found.length - 1]!.flags |= LAST;
  return found;
}
