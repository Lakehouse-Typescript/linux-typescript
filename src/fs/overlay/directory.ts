/** Listing directories of an overlay. */
import type { TaskContext } from '../../kernel/context.ts';
import type { ByteString } from '../../lib/bytes.ts';
import { DirectoryFile } from '../regular.ts';
import type { EntryEmit } from '../regular.ts';
import { dirType, S_IFCHR, S_IFREG } from '../vfs.ts';
import type { DirEmit } from '../vfs.ts';
import type { OverlayInode } from './inode.ts';
import { OPAQUE } from './layers.ts';
import type { Part } from './layers.ts';

interface Entry {
  name: ByteString;
  ino: number;
  type: number;
}

/** What several directories show together: the lowest one sets the order, the topmost one says what a name is. */
export function mergedEntries(dir: OverlayInode): Entry[] {
  const { sb, parts } = dir;
  const seen = new Map<ByteString, Entry | null>();
  const lists = parts.map((part) => {
    const names: ByteString[] = [];
    // Whiteouts that are regular files are only looked for where the directory says so.
    const files = sb.noteOf(part.dentry.inode, OPAQUE)?.[0] === 0x78;
    part.dentry.inode.iterate(2, (name, ino, type) => {
      names.push(name);
      if (seen.has(name)) return true;
      const suspect = type === dirType(S_IFCHR) || (files && type === dirType(S_IFREG));
      const d = suspect ? part.dentry.child(name) : null;
      seen.set(name, d && sb.isWhiteout(d.inode) ? null : { name, ino: sb.entryNumber(dir, name, part, ino), type });
      return true;
    });
    return names;
  });
  const out: Entry[] = [];
  for (const names of [lists.at(-1)!, ...lists.slice(0, -1)]) {
    for (const name of names) {
      const e = seen.get(name);
      if (e) out.push(e);
      seen.delete(name);
    }
  }
  return out;
}

export function listPart(dir: OverlayInode, part: Part, cookie: number, emit: DirEmit): void {
  part.dentry.inode.iterate(cookie, (name, ino, type, next) => emit(name, dir.sb.entryNumber(dir, name, part, ino), type, next));
}

export class OverlayDirectory extends DirectoryFile {
  declare readonly inode: OverlayInode;
  /** What is being listed, from the start of the directory on: one directory, or all names of several. */
  private source: Part | Entry[] | null = null;

  protected override get end(): number | null {
    const { parts } = this.inode;
    return parts.length > 1 ? null : parts[0]!.dentry.inode.sb.directoryEnd;
  }
  override seek(task: TaskContext, offset: number, whence: number): number {
    const at = super.seek(task, offset, whence);
    if (at === 0) this.source = null;
    return at;
  }

  override list(parentIno: number, emit: EntryEmit): void {
    const { inode } = this;
    const { parts } = inode;
    const merged = parts.length > 1;
    this.source ??= merged ? mergedEntries(inode) : parts[0]!;
    const { source } = this;
    const top = parts[0]!.dentry;
    const above = (top.parent ?? top).inode.ino;
    const { ownNumbers } = inode.sb;
    const self = ownNumbers ? inode.ino : top.inode.ino;
    if (!Array.isArray(source)) {
      this.each(self, ownNumbers ? parentIno : above, emit, (give) => listPart(inode, source, this.pos, give));
      return;
    }
    this.each(self, above, emit, (give) => {
      for (let i = this.pos - 2; i < source.length; i++) {
        const e = source[i]!;
        if (!give(e.name, e.ino, e.type, i + 3)) return;
      }
    });
  }
}
