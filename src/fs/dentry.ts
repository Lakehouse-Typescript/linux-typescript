import type { ByteString } from '../lib/bytes.ts';
import { ENOENT, fail } from '../kernel/errno.ts';
import type { Dentry, Inode } from './vfs.ts';

/** A cached name in a directory. Mount points, working directories and open files hold on to these. */
export class DentryNode implements Dentry {
  name: ByteString;
  parent: DentryNode | null;
  readonly inode: Inode;
  children: Map<ByteString, DentryNode> | null = null;
  /** Open files, working directories and mounts that use it. */
  private pins = 0;
  /** The name is gone from its directory. */
  gone = false;
  /** Number of mounts, in any namespace, that sit on top of it. */
  covered = 0;

  constructor(name: ByteString, parent: DentryNode | null, inode: Inode) {
    this.name = name;
    this.parent = parent;
    this.inode = inode;
    inode.pin();
  }

  /** The entry called `name`, from the cache or the filesystem. */
  child(name: ByteString): DentryNode | null {
    if (this.gone) return null;
    const have = this.children?.get(name);
    if (have !== undefined) {
      if (!this.inode.sb.volatile || this.inode.sb.revalidate(this.inode, name, have.inode)) return have;
      have.forget();
    }
    const inode = this.inode.lookup(name);
    return inode === null ? null : this.adopt(name, inode);
  }

  /** Remember a name that the filesystem just created or found. */
  adopt(name: ByteString, inode: Inode): DentryNode {
    if (this.gone) fail(ENOENT);
    const d = new DentryNode(name, this, inode);
    (this.children ??= new Map()).set(name, d);
    return d;
  }

  /** The name does not exist any more, or not in this form. */
  forget(): void {
    if (this.gone) return;
    this.gone = true;
    if (this.children) for (const c of [...this.children.values()]) c.forget();
    if (this.parent?.children?.get(this.name) === this) this.parent.children.delete(this.name);
    if (this.pins === 0) this.inode.unpin();
  }

  /** Follow a rename. */
  moveTo(parent: DentryNode, name: ByteString): void {
    if (this.parent?.children?.get(this.name) === this) this.parent.children.delete(this.name);
    this.parent = parent;
    this.name = name;
    (parent.children ??= new Map()).set(name, this);
  }

  pin(): this {
    if (this.pins++ === 0 && this.gone) this.inode.pin();
    return this;
  }
  unpin(): void {
    if (--this.pins === 0 && this.gone) this.inode.unpin();
  }
  get used(): boolean {
    return this.pins > 0 || this.covered > 0;
  }

  isBelow(top: DentryNode): boolean {
    for (let d: DentryNode | null = this; d; d = d.parent) if (d === top) return true;
    return false;
  }

  /** Drop cached names below that nobody uses. Returns how many. */
  prune(): number {
    if (!this.children) return 0;
    let n = 0;
    for (const c of [...this.children.values()]) {
      n += c.prune();
      if (c.used || (c.children && c.children.size > 0)) continue;
      this.children.delete(c.name);
      c.gone = true;
      c.inode.unpin();
      n++;
    }
    return n;
  }
}
