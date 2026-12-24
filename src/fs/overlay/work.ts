/** The work directory of an overlay: files are put together here before they get their place in the upper layer. */
import { Errno, fail } from '../../kernel/errno.ts';
import type { ByteString } from '../../lib/bytes.ts';
import type { DentryNode } from '../dentry.ts';
import type { FileOps } from '../ops.ts';
import { isDir, S_IFCHR } from '../vfs.ts';
import type { Inode, Owner } from '../vfs.ts';
import { isWhiteoutDevice } from './layers.ts';

export function namesIn(dir: Inode): ByteString[] {
  const out: ByteString[] = [];
  dir.iterate(2, (name) => out.push(name) > 0);
  return out;
}

/** Remove a file, or a directory with all that is in it. */
export function removeTree(files: FileOps, d: DentryNode): void {
  if (isDir(d.inode.mode)) {
    for (const name of namesIn(d.inode)) {
      const c = d.child(name);
      if (c) removeTree(files, c);
    }
  }
  files.remove(d);
}

export class Workshop {
  private readonly files: FileOps;
  /** Where files are put together. */
  readonly dir: DentryNode;
  /** Upper files by the lower file that they come from, or null without `index=on`. The same directory. */
  readonly index: DentryNode | null;
  /** Owns the whiteouts. */
  readonly owner: Owner;
  private count = 0;
  /** All whiteouts are links to one inode. This name keeps it. */
  private spare: DentryNode | null = null;

  constructor(files: FileOps, dir: DentryNode, index: DentryNode | null, owner: Owner) {
    this.files = files;
    this.dir = (index ?? dir).pin();
    this.index = index;
    this.owner = owner;
  }

  nextName(): ByteString {
    for (;;) {
      const name = `#${(this.count++).toString(16)}`;
      if (!this.dir.child(name)) return name;
    }
  }

  private whiteout(): DentryNode {
    this.spare ??= this.files.addFile(this.dir, this.nextName(), S_IFCHR, this.owner).pin();
    try {
      return this.files.addLink(this.dir, this.nextName(), this.spare.inode);
    } catch (e) {
      if (!(e instanceof Errno)) throw e;
      // It has as many links as it can have. The next one starts anew.
      const last = this.spare;
      last.unpin();
      this.spare = null;
      return last.gone ? fail(e.errno) : last;
    }
  }

  /** Put a whiteout in place of whatever is called `name` in a directory of the upper layer. */
  hide(dir: DentryNode, name: ByteString): void {
    const there = dir.child(name);
    if (!there || !isWhiteoutDevice(there.inode)) this.place(this.whiteout(), dir, name);
  }

  /** Move something from the work directory to its place. What was there before is gone. */
  place(made: DentryNode, dir: DentryNode, name: ByteString): void {
    try {
      const there = dir.child(name);
      const trade = there !== null && (isDir(made.inode.mode) || isDir(there.inode.mode));
      this.files.move(made, dir, name, there, trade);
      if (trade) this.discard(there);
    } catch (e) {
      if (made.parent === this.dir) this.discard(made);
      throw e;
    }
  }
  discard(d: DentryNode): void {
    removeTree(this.files, d);
  }

  close(): void {
    this.spare?.unpin();
    this.dir.unpin();
  }
}
