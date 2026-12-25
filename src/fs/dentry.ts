import type { ByteString } from '../lib/bytes.ts';
import { ENOENT, fail } from '../kernel/errno.ts';
import type { MountNode } from './mount.ts';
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
  /** The mounts, in any namespace, that sit on top of it. */
  covers: Set<MountNode> | null = null;
  /** In remote filesystems: how long nobody has to be asked about it. */
  until = 0;

  constructor(name: ByteString, parent: DentryNode | null, inode: Inode) {
    this.name = name;
    this.parent = parent;
    this.inode = inode;
    inode.pin();
  }

  /**
   * It has no names in it any more, and gets none. A remote directory can be
   * alive while its own name is not known.
   */
  get lost(): boolean {
    return this.inode.sb.remote ? this.inode.removed : this.gone;
  }

  /** The entry called `name`, from the cache or the filesystem. `creating` when the caller wants to make it. */
  child(name: ByteString, creating = false): DentryNode | null {
    if (this.lost) return null;
    if (this.inode.sb.findName) return this.inode.sb.findName(this, name, creating);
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
    if (this.lost) fail(ENOENT);
    let d = this.children?.get(name);
    if (d && d.inode !== inode) d.forget();
    if (!d || d.gone) {
      d = new DentryNode(name, this, inode);
      (this.children ??= new Map()).set(name, d);
    }
    inode.sb.named?.(d);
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
    if (this.gone) return;
    if (this.parent?.children?.get(this.name) === this) this.parent.children.delete(this.name);
    this.parent = parent;
    this.name = name;
    const other = parent.children?.get(name);
    (parent.children ??= new Map()).set(name, this);
    // Somebody may have found it in the meantime.
    if (other && other !== this && other.parent === parent && other.name === name) other.forget();
  }

  /** Two names change places. */
  trade(other: DentryNode): void {
    const [a, b] = [this, other].map(({ parent, name }) => ({ parent: parent!, name }));
    for (const d of [this, other]) if (d.parent!.children?.get(d.name) === d) d.parent!.children.delete(d.name);
    this.moveTo(b!.parent, b!.name);
    other.moveTo(a!.parent, a!.name);
  }

  pin(): this {
    if (this.pins++ === 0 && this.gone) this.inode.pin();
    return this;
  }
  unpin(): void {
    if (--this.pins > 0 || !this.gone) return;
    if (this.children) for (const c of [...this.children.values()]) c.forget();
    this.inode.unpin();
  }
  get covered(): boolean {
    return this.covers !== null && this.covers.size > 0;
  }
  get used(): boolean {
    return this.pins > 0 || this.covered;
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
