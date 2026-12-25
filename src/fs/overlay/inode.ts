/** A file as an overlay shows it. */
import type { TaskContext } from '../../kernel/context.ts';
import { CAP_MKNOD } from '../../kernel/cred.ts';
import { EACCES, EEXIST, EIO, ENODATA, ENOENT, ENOSPC, ENOTEMPTY, EOPNOTSUPP, EPERM, Errno, EXDEV, fail } from '../../kernel/errno.ts';
import { KernelBuf } from '../../kernel/iobuf.ts';
import type { Maybe } from '../../kernel/wait.ts';
import { fromBytes, toBytes } from '../../lib/bytes.ts';
import type { ByteString } from '../../lib/bytes.ts';
import { ACL_ACCESS, ACL_DEFAULT } from '../acl.ts';
import { DentryNode } from '../dentry.ts';
import type { PageCache } from '../pagecache.ts';
import { readPages, writePages } from '../regular.ts';
import {
  FS_APPEND_FL, FS_IMMUTABLE_FL, FS_NOATIME_FL, Inode, isDir, isLink, isReg, S_IFBLK, S_IFCHR, S_IFMT, XATTR_CREATE, XATTR_REPLACE,
} from '../vfs.ts';
import type { AttrChange, DirEmit, FileHandle, OpenFile, Owner, Path, StoredExtent } from '../vfs.ts';
import { MAY_READ, MAY_WRITE } from '../walk.ts';
import { listPart, mergedEntries, OverlayDirectory } from './directory.ts';
import type { OverlayFs } from './fs.ts';
import { IMPURE, METACOPY, NLINK, OPAQUE, ORIGIN, pathIn, PROTATTR, REDIRECT } from './layers.ts';
import type { Part } from './layers.ts';

const YES = toBytes('y');
const NOTHING = new Uint8Array(0);
/** Longest path from the top that is noted down for something that moves. */
const REDIRECT_MAX = 256;
const PIECE = 65536;
const KEPT_FLAGS = FS_IMMUTABLE_FL | FS_APPEND_FL;

function copyContent(from: Inode, to: Inode, length: number): void {
  const size = Math.min(from.size, length);
  // The filesystem only knows about the holes of what was written out.
  from.pages!.writeOut();
  const piece = new Uint8Array(Math.min(PIECE, size));
  for (let at = 0; at < size; ) {
    const start = from.seekHole(at, false);
    if (start < 0 || start >= size) break;
    const end = Math.min(size, from.seekHole(start, true));
    for (at = start; at < end; ) {
      const n = readPages(from, new KernelBuf(piece.subarray(0, Math.min(piece.length, end - at))), at);
      if (n === 0) fail(EIO);
      for (let done = 0; done < n; ) {
        const wrote = writePages(to, new KernelBuf(piece.subarray(done, n)), at + done);
        if (wrote === 0) fail(ENOSPC);
        done += wrote;
      }
      at += n;
    }
  }
  if (to.size < size) to.resize(size);
}

export class OverlayInode extends Inode {
  declare readonly sb: OverlayFs;
  /**
   * Where it is in the layers, from the top down. All directories of that name,
   * or a single file, followed by the one with its content where that is another.
   */
  parts: Part[];
  /** A name of it. Null when that is gone. */
  dir: OverlayInode | null;
  name: ByteString;
  /** Files of the layers that lead to this one. */
  readonly known: Inode[] = [];
  /** st_dev, or 0 for that of the overlay. */
  private device: number;
  /** FS_IMMUTABLE_FL and FS_APPEND_FL of a file whose upper copy cannot have them. */
  private kept = 0;
  /** Number of names, where the file in the layer does not know it. */
  private names = -1;
  /** One upper file stands for all hard links of a lower one. */
  private indexed = false;
  private nameless = false;
  /** The content should be in a lower layer and is not there. */
  private readonly lost: boolean;

  constructor(sb: OverlayFs, parts: Part[], number: { ino: number; dev: number }, dir: OverlayInode | null, name: ByteString) {
    super(sb, number.ino, parts[0]!.dentry.inode.mode);
    this.parts = parts;
    this.dir = dir;
    this.name = name;
    this.device = number.dev;
    const { real } = this;
    if (this.upper) {
      this.kept = this.keptFlags(sb.noteOf(real, PROTATTR));
      const delta = sb.options.index && !isDir(real.mode) ? sb.noteOf(real, NLINK) : null;
      const by = delta && /^U([+-]\d+)$/.exec(fromBytes(delta));
      if (by) {
        this.indexed = true;
        this.names = Math.max(0, real.nlink + Number(by[1]));
      }
    }
    this.lost = isReg(real.mode) && parts.length === 1 && sb.splitsFiles && sb.noteOf(real, METACOPY) !== null;
  }

  // ---- the files behind it

  private get real(): Inode {
    return this.parts[0]!.dentry.inode;
  }
  /** The regular file with the content. */
  private get content(): Inode {
    return this.parts[this.parts.length > 1 ? 1 : 0]!.dentry.inode;
  }
  /** Its place in the upper layer, once it is there. */
  get upper(): DentryNode | null {
    const top = this.parts?.[0];
    return top && top.layer === this.sb.upper ? top.dentry : null;
  }
  override get behind(): Path {
    const { layer, dentry } = this.parts[0]!;
    return { mount: layer.mount, dentry };
  }
  private get merged(): boolean {
    return this.parts.length > 1;
  }
  private get below(): Part[] {
    return this.upper ? this.parts.slice(1) : this.parts;
  }

  override pin(): void {
    if (!this.pinned) {
      for (const p of this.parts) p.dentry.pin();
      this.dir?.pin();
      this.sb.enlist(this);
    }
    super.pin();
  }
  /** Nobody uses it any more. */
  letGo(): void {
    this.sb.delist(this);
    for (const p of this.parts) p.dentry.unpin();
    this.dir?.unpin();
  }
  private setParts(parts: Part[]): void {
    const old = this.parts;
    if (this.pinned) for (const p of parts) p.dentry.pin();
    this.parts = parts;
    if (this.pinned) for (const p of old) p.dentry.unpin();
  }
  private setPlace(dir: OverlayInode | null, name: ByteString): void {
    const old = this.dir;
    this.name = name;
    if (dir === old) return;
    this.dir = dir;
    if (!this.pinned) return;
    dir?.pin();
    old?.unpin();
  }
  /** Found under a name. */
  seenAs(dir: OverlayInode | null, name: ByteString): void {
    this.setPlace(dir, name);
  }

  // ---- attributes

  override get dev(): number {
    return this.device === 0 ? this.sb.dev : this.device;
  }
  override get mode(): number {
    return this.real.mode;
  }
  override set mode(v: number) {
    if (this.upper) this.real.mode = v;
  }
  override get uid(): number {
    const { ids } = this.parts[0]!.layer.mount;
    return ids ? ids.seenUid(this.real.uid) : this.real.uid;
  }
  override set uid(v: number) {
    if (this.upper) this.real.uid = this.sb.storedOwner({ uid: v, gid: this.gid }).uid;
  }
  override get gid(): number {
    const { ids } = this.parts[0]!.layer.mount;
    return ids ? ids.seenGid(this.real.gid) : this.real.gid;
  }
  override set gid(v: number) {
    if (this.upper) this.real.gid = this.sb.storedOwner({ uid: this.uid, gid: v }).gid;
  }
  override get nlink(): number {
    if (this.names >= 0) return this.names;
    // Counting the directories of all layers would take too long.
    return this.merged && isDir(this.mode) ? 1 : this.real.nlink;
  }
  override set nlink(v: number) {}
  override get removed(): boolean {
    return this.nameless || (!isDir(this.mode) && this.nlink === 0);
  }
  override get rdev(): number {
    return this.real.rdev;
  }
  override set rdev(v: number) {}
  override get size(): number {
    return this.real.size;
  }
  override set size(v: number) {
    if (this.upper) this.real.size = v;
  }
  override get blocks(): number {
    return isDir(this.mode) ? this.real.blocks : this.content.blocks;
  }
  override set blocks(v: number) {}
  override get atime(): bigint {
    return this.real.atime;
  }
  override set atime(v: bigint) {
    if (this.upper) this.real.atime = v;
  }
  override get mtime(): bigint {
    return this.real.mtime;
  }
  override set mtime(v: bigint) {
    if (this.upper) this.real.mtime = v;
  }
  override get ctime(): bigint {
    return this.real.ctime;
  }
  override set ctime(v: bigint) {
    if (this.upper) this.real.ctime = v;
  }
  override get btime(): bigint {
    return this.real.btime;
  }
  override set btime(v: bigint) {}
  override get attributes(): number {
    return this.real.attributes | this.kept;
  }
  override set attributes(v: number) {}
  override get generation(): number {
    return this.real.generation;
  }
  override set generation(v: number) {}
  override get pages(): PageCache | null {
    return this.content.pages;
  }
  override set pages(v: PageCache | null) {}

  override markDirty(): void {
    if (this.upper) this.real.markDirty();
  }
  override setAttributes(change: AttrChange): void {
    this.copyUp();
    const stored = { ...change };
    if (change.uid !== undefined || change.gid !== undefined) {
      const owner = this.sb.storedOwner({ uid: change.uid ?? this.uid, gid: change.gid ?? this.gid });
      if (change.uid !== undefined) stored.uid = owner.uid;
      if (change.gid !== undefined) stored.gid = owner.gid;
    }
    this.real.setAttributes(stored);
  }

  private keptFlags(note: Uint8Array | null): number {
    const text = note ? fromBytes(note) : '';
    return (text.includes('i') ? FS_IMMUTABLE_FL : 0) | (text.includes('a') ? FS_APPEND_FL : 0);
  }
  private keepFlags(on: Inode, flags: number): void {
    const text = (flags & FS_APPEND_FL ? 'a' : '') + (flags & FS_IMMUTABLE_FL ? 'i' : '');
    if (text === '') this.sb.dropNote(on, PROTATTR);
    else if (!this.sb.setNote(on, PROTATTR, toBytes(text))) fail(EPERM);
  }
  override setFlags(flags: number): void {
    this.copyUp();
    this.real.setFlags(flags & ~KEPT_FLAGS);
    this.keepFlags(this.real, flags & KEPT_FLAGS);
    this.kept = flags & KEPT_FLAGS;
  }
  override get project(): number {
    return this.real.project;
  }
  override setProject(project: number): void {
    this.copyUp();
    this.real.setProject(project);
  }

  /** Attributes in the layers with the name of a note get another name here, so that overlays can lie on overlays. */
  private innerName(name: ByteString): ByteString {
    const { prefix } = this.sb;
    return name.startsWith(prefix) ? `${prefix}overlay.${name.slice(prefix.length)}` : name;
  }
  override getXattr(name: ByteString): Uint8Array {
    const value = this.real.getXattr(this.innerName(name));
    return name === ACL_ACCESS || name === ACL_DEFAULT ? this.sb.aclFrom(this.parts[0]!.layer, value) : value;
  }
  override listXattr(): ByteString[] {
    const { prefix } = this.sb;
    const escaped = `${prefix}overlay.`;
    const out: ByteString[] = [];
    for (const n of this.real.listXattr()) {
      if (n.startsWith(escaped)) out.push(prefix + n.slice(escaped.length));
      else if (!n.startsWith(prefix)) out.push(n);
    }
    return out;
  }
  private hasXattr(name: ByteString): boolean {
    try {
      this.getXattr(name);
      return true;
    } catch (e) {
      if (e instanceof Errno && (e.errno === ENODATA || e.errno === EOPNOTSUPP)) return false;
      throw e;
    }
  }
  override setXattr(name: ByteString, value: Uint8Array, flags: number): void {
    if (!this.upper && flags & (XATTR_CREATE | XATTR_REPLACE)) {
      const have = this.hasXattr(name);
      if (flags & XATTR_CREATE && have) fail(EEXIST);
      if (flags & XATTR_REPLACE && !have) fail(ENODATA);
    }
    this.copyUp();
    this.real.setXattr(this.innerName(name), name === ACL_ACCESS || name === ACL_DEFAULT ? this.sb.aclForUpper(value) : value, flags);
  }
  override removeXattr(name: ByteString): void {
    if (!this.upper && !this.hasXattr(name)) fail(ENODATA);
    this.copyUp();
    this.real.removeXattr(this.innerName(name));
  }

  override permission(_task: TaskContext, mask: number): boolean | null {
    const { sb } = this;
    if (sb.mounterMayAll) return null;
    // Before something changes in a lower layer it is read and copied.
    if (!this.upper && mask & MAY_WRITE) mask = (mask & ~MAY_WRITE) | MAY_READ;
    return sb.mounterMay(this.parts[0]!, mask) ? null : false;
  }
  override handle(onlyToCompare = false): FileHandle | null {
    if (!onlyToCompare) return null;
    const { sb, real } = this;
    const upper = this.upper !== null;
    const origin = upper ? sb.noteOf(real, ORIGIN) : null;
    const id = origin && origin.length > 0 ? origin : sb.idOf(real, upper);
    if (!id) return null;
    const bytes = new Uint8Array(3 + id.length);
    bytes.set(id, 3);
    return { type: 0xf8, bytes };
  }

  // ---- content

  override prepareWrite(offset: number, length: number): void {
    this.real.prepareWrite(offset, length);
  }
  override resize(size: number): void {
    this.real.resize(size);
  }
  override allocate(mode: number, offset: number, length: number): void {
    this.real.allocate(mode, offset, length);
  }
  override seekHole(offset: number, hole: boolean): number {
    return this.content.seekHole(offset, hole);
  }
  override willChange(keep: number): void {
    this.copyUp(keep);
  }
  override sync(dataOnly: boolean): void {
    if (this.upper && this.sb.syncs) this.real.sync(dataOnly);
  }
  override extents(from: number, to: number, most?: number): StoredExtent[] {
    const { content } = this;
    return content.extents ? content.extents(from, to, most) : fail(EOPNOTSUPP);
  }
  override attributeExtents(): StoredExtent[] {
    return this.real.attributeExtents?.() ?? [];
  }
  override readlink(): ByteString {
    return this.real.readlink();
  }
  override open(_task: TaskContext, path: Path, flags: number): Maybe<OpenFile> | null {
    if (isDir(this.mode)) return new OverlayDirectory(this, path, flags);
    if (this.lost) this.missContent();
    return null;
  }
  private missContent(): never {
    const { layer, dentry } = this.parts[0]!;
    this.sb.kernel.log(4, `overlayfs: lazy lowerdata lookup failed (${pathIn(layer.root, dentry)}, err=${-ENOENT})`);
    return fail(ENOENT);
  }

  // ---- directories

  override lookup(name: ByteString): Inode | null {
    const found = this.sb.find(this.parts, name);
    return found.length === 0 ? null : this.sb.inodeFor(found, this, name);
  }
  override iterate(cookie: number, emit: DirEmit): void {
    if (!this.merged) {
      listPart(this, this.parts[0]!, cookie, emit);
      return;
    }
    const all = mergedEntries(this);
    for (let i = cookie - 2; i < all.length; i++) if (!emit(all[i]!.name, all[i]!.ino, all[i]!.type, i + 3)) return;
  }
  private get empty(): boolean {
    let none = true;
    this.iterate(2, () => (none = false));
    return none;
  }

  // ---- copies

  /**
   * Have the file in the upper layer. `keep` is the number of bytes at the start
   * that are needed, or -1 if the content can stay where it is for now.
   */
  copyUp(keep = -1): void {
    const { upper } = this;
    if (!upper) this.makeCopy(keep);
    else if (keep >= 0 && !isDir(this.mode) && this.merged) this.completeCopy(keep);
    if (this.lost) this.missContent();
    if (this.indexed) this.enterUpper();
  }

  private makeCopy(keep: number): void {
    const { sb, dir } = this;
    const work = sb.writable();
    if (this.lost) this.missContent();
    const index = isDir(this.mode) || this.real.nlink < 2 ? null : sb.indexName(this.real);
    if (index === null) {
      if (!dir) return fail(EEXIST);
      dir.copyUp();
    }
    const { files } = sb.kernel;
    const layer = sb.upper!;
    const lower = this.real;
    const split = isReg(lower.mode) && sb.options.metacopy && keep < 0;
    const made = this.duplicate(keep < 0 ? Infinity : keep, split);
    // Without a note about its origin it is a new file.
    const lasts = isDir(lower.mode) || lower.nlink === 1 || index !== null;
    try {
      if (lasts) sb.setNote(made.inode, ORIGIN, sb.idOf(lower, false) ?? NOTHING);
      if (split) sb.setNote(made.inode, METACOPY, NOTHING);
    } catch (e) {
      work.discard(made);
      throw e;
    }
    if (index !== null) {
      this.names = lower.nlink;
      this.indexed = true;
      files.move(made, work.index!, index, null);
      this.countNames(made.inode);
    } else {
      dir!.keepTimes((up) => work.place(made, up, this.name));
      if (lasts) dir!.markImpure();
    }
    this.setParts([{ layer, dentry: made }, ...(isDir(lower.mode) ? this.parts : split ? [this.parts.at(-1)!] : [])]);
    sb.learn(made.inode, this);
    if (!lasts) this.setNumber(sb.numberOf(this.parts));
  }

  private setNumber(n: { ino: number; dev: number }): void {
    this.device = n.dev;
    (this as { ino: number }).ino = n.ino;
  }

  /** A copy in the work directory. */
  private duplicate(length: number, split: boolean): DentryNode {
    const { sb } = this;
    const { files } = sb.kernel;
    const work = sb.writable();
    const from = this.real;
    const { mode } = from;
    const type = mode & S_IFMT;
    if ((type === S_IFCHR || type === S_IFBLK) && !sb.cred.capable(CAP_MKNOD, sb.kernel.initUserns)) fail(EPERM);
    if (isReg(mode) && !sb.mounterMay(this.parts[0]!, MAY_READ)) fail(EACCES);
    const owner = sb.storedOwner(this);
    const { atime, mtime, attributes } = from;
    const name = work.nextName();
    const made = isDir(mode)
      ? files.addDirectory(work.dir, name, mode, owner)
      : isLink(mode)
        ? files.addSymlink(work.dir, name, from.readlink(), owner)
        : files.addFile(work.dir, name, mode, owner, from.rdev);
    const to = made.inode;
    try {
      this.copyXattrs(from, to);
      const kept = attributes & KEPT_FLAGS;
      if (kept !== 0) this.keepFlags(to, kept);
      if (attributes & FS_NOATIME_FL) to.setFlags(to.attributes | FS_NOATIME_FL);
      if (isReg(mode)) {
        if (split) to.resize(from.size);
        else {
          copyContent(this.content, to, length);
          if (sb.syncs) {
            to.pages!.writeOut();
            to.sync(false);
          }
        }
      }
      to.setAttributes({ mode, atime, mtime });
      this.kept = kept;
      return made;
    } catch (e) {
      work.discard(made);
      throw e;
    }
  }
  private copyXattrs(from: Inode, to: Inode): void {
    const { sb } = this;
    for (const name of from.listXattr()) {
      if (name.startsWith(sb.prefix) && !name.startsWith(`${sb.prefix}overlay.`)) continue;
      if (name.startsWith('trusted.') && !sb.mounterMayTrust) continue;
      let value = from.getXattr(name);
      const acl = name === ACL_ACCESS || name === ACL_DEFAULT;
      if (acl) value = sb.aclForUpper(sb.aclFrom(this.parts[0]!.layer, value));
      try {
        to.setXattr(name, value, 0);
      } catch (e) {
        // The mode says enough where there are no access lists.
        if (!(acl && e instanceof Errno && e.errno === EOPNOTSUPP)) throw e;
      }
    }
  }

  private completeCopy(keep: number): void {
    const { sb, real } = this;
    copyContent(this.content, real, keep);
    if (sb.syncs) {
      real.pages!.writeOut();
      real.sync(false);
    }
    sb.dropNote(real, METACOPY);
    this.setParts([this.parts[0]!]);
  }

  /** Change something in the upper directory without showing it in the times of this one. */
  private keepTimes(change: (up: DentryNode) => void): void {
    const up = this.upper!;
    this.sb.demandWrite(up);
    const { atime, mtime } = up.inode;
    change(up);
    up.inode.atime = atime;
    up.inode.mtime = mtime;
    up.inode.markDirty();
  }
  /** Something in it has its number from elsewhere. */
  markImpure(): void {
    const { sb, real } = this;
    if (!sb.noteOf(real, IMPURE)) sb.setNote(real, IMPURE, YES);
  }

  /** Give an indexed file its current name in the upper layer too. */
  private enterUpper(): void {
    const { dir, name } = this;
    if (!dir) return;
    dir.copyUp();
    if (dir.upper!.child(name)) return;
    dir.keepTimes((up) => this.sb.kernel.files.addLink(up, name, this.real));
    dir.markImpure();
    this.countNames(this.real);
  }
  /** Note down the number of names, relative to those that the upper file has. */
  private countNames(on: Inode): void {
    const more = this.names - on.nlink;
    this.sb.setNote(on, NLINK, toBytes(`U${more < 0 ? '' : '+'}${more}`));
  }
  /** The number of names is about to change. For lower files with several names only the index can tell. */
  private beforeNames(): void {
    if (this.upper || isDir(this.mode) || this.real.nlink < 2 || this.sb.indexName(this.real) === null) return;
    const { dir } = this;
    // It need not get this name in the upper layer.
    this.dir = null;
    try {
      this.copyUp();
    } finally {
      this.dir = dir;
    }
  }
  /** `name` in `dir` does not lead here any more. */
  private lostName(dir: OverlayInode, name: ByteString): void {
    if (this.indexed) this.changeNames(-1);
    else if (isDir(this.mode) || !this.upper) this.nameless = true;
    if (this.dir === dir && this.name === name) this.setPlace(null, name);
  }
  private changeNames(by: number): void {
    const { sb, real } = this;
    this.names += by;
    if (this.names > 0) {
      this.countNames(real);
      return;
    }
    const entry = this.upper!;
    if (entry.parent === sb.work?.index && !entry.gone) sb.kernel.files.remove(entry);
  }

  // ---- changes of names

  private coveredBelow(name: ByteString): boolean {
    return this.sb.has(this.below, name);
  }
  /** The directory in the upper layer, to change something in it. */
  private toChange(): DentryNode {
    this.copyUp();
    const up = this.upper!;
    this.sb.demandWrite(up);
    return up;
  }

  /** Make something in the upper layer. Where a whiteout is in the way, make it elsewhere and trade it in. */
  private make(name: ByteString, how: (dir: DentryNode, name: ByteString) => DentryNode): DentryNode {
    const { sb } = this;
    const work = sb.writable();
    const up = this.toChange();
    if (!up.child(name)) return how(up, name);
    const made = how(work.dir, work.nextName());
    if (isDir(made.inode.mode) && !sb.setNote(made.inode, OPAQUE, YES)) {
      work.discard(made);
      fail(EIO);
    }
    work.place(made, up, name);
    return made;
  }
  private added(name: ByteString, dentry: DentryNode): Inode {
    return this.sb.inodeFor([{ layer: this.sb.upper!, dentry }], this, name);
  }
  override create(name: ByteString, mode: number, owner: Owner, rdev: number): Inode {
    if ((mode & S_IFMT) === S_IFCHR && rdev === 0) fail(EPERM);
    const stored = this.sb.storedOwner(owner);
    return this.added(name, this.make(name, (d, n) => this.sb.kernel.files.addFile(d, n, mode, stored, rdev)));
  }
  override mkdir(name: ByteString, mode: number, owner: Owner): Inode {
    const stored = this.sb.storedOwner(owner);
    return this.added(name, this.make(name, (d, n) => this.sb.kernel.files.addDirectory(d, n, mode, stored)));
  }
  override symlink(name: ByteString, target: ByteString, owner: Owner): Inode {
    const stored = this.sb.storedOwner(owner);
    return this.added(name, this.make(name, (d, n) => this.sb.kernel.files.addSymlink(d, n, target, stored)));
  }
  override tmpfile(mode: number, owner: Owner): Inode {
    const { sb } = this;
    const work = sb.writable();
    const inode = work.dir.inode.tmpfile(mode, sb.storedOwner(owner));
    const dentry = new DentryNode(`#${inode.ino}`, work.dir, inode);
    const made = sb.inodeFor([{ layer: sb.upper!, dentry }], null, '');
    // The new inode holds on to it once it is in use itself.
    sb.kernel.defer(() => dentry.forget());
    return made;
  }
  override link(name: ByteString, target: Inode): void {
    const file = target as OverlayInode;
    file.copyUp();
    if (file.merged) file.noteFormerPlace(true);
    this.make(name, (d, n) => this.sb.kernel.files.addLink(d, n, file.real));
    if (this.sb.noteOf(file.real, ORIGIN)) this.markImpure();
    if (file.indexed) file.changeNames(1);
    file.setPlace(this, name);
  }

  override unlink(name: ByteString, target: Inode): void {
    const file = target as OverlayInode;
    file.beforeNames();
    this.takeAway(name);
    file.lostName(this, name);
  }
  override rmdir(name: ByteString, target: Inode): void {
    const dir = target as OverlayInode;
    if (!dir.empty) fail(ENOTEMPTY);
    this.takeAway(name, dir.merged);
    dir.lostName(this, name);
  }
  /** `leftovers`: the directory can still have whiteouts in it. */
  private takeAway(name: ByteString, leftovers = false): void {
    const { sb } = this;
    const work = sb.writable();
    const up = this.toChange();
    if (this.coveredBelow(name)) {
      work.hide(up, name);
      return;
    }
    const there = up.child(name);
    if (!there) return;
    if (leftovers) work.discard(there);
    else sb.kernel.files.remove(there);
  }

  /** Where the parts in lower layers are, as a path from the top. */
  private formerPath(): ByteString {
    let path = '';
    for (let at: OverlayInode = this; at.dir; at = at.dir) {
      const note = at.upper && this.sb.noteOf(at.real, REDIRECT);
      const former = note ? fromBytes(note) : at.name;
      if (former.startsWith('/')) return former + path;
      path = `/${former}${path}`;
    }
    return path;
  }
  /** Before it goes elsewhere: how to find the rest of it from there. */
  private noteFormerPlace(fromTop: boolean): void {
    const { sb, real } = this;
    const have = sb.noteOf(real, REDIRECT);
    if (have && (!fromTop || have[0] === 0x2f)) return;
    const path = fromTop ? this.formerPath() : this.name;
    if (path.length > REDIRECT_MAX || !sb.setNote(real, REDIRECT, toBytes(path))) fail(EXDEV);
  }
  private beforeMove(from: OverlayInode, to: OverlayInode): void {
    const { sb } = this;
    if (!isDir(this.mode)) {
      if (this.merged) this.noteFormerPlace(from !== to || this.content.nlink !== 1);
    } else if (this.merged) {
      this.noteFormerPlace(from !== to);
    } else if (to.merged) {
      sb.setNote(this.real, OPAQUE, YES);
    }
  }

  override rename(name: ByteString, source: Inode, newDir: Inode, newName: ByteString, replaced: Inode | null, exchange: boolean): void {
    const { sb } = this;
    const { files } = sb.kernel;
    const work = sb.writable();
    const to = newDir as OverlayInode;
    const moving = source as OverlayInode;
    const other = replaced as OverlayInode | null;
    const movers = exchange ? [moving, other!] : [moving];
    for (const f of movers) {
      if (!isDir(f.mode)) continue;
      // Without a note the lower part would stay behind.
      if (!sb.notesAllowed || ((f.merged || !f.upper) && sb.options.redirect !== 'on')) fail(EXDEV);
    }
    if (other && !exchange) {
      if (isDir(other.mode) && !other.empty) fail(ENOTEMPTY);
      other.beforeNames();
    }
    for (const f of movers) f.copyUp();
    const up = this.toChange();
    const toUp = to.toChange();
    moving.beforeMove(this, to);
    if (exchange) other!.beforeMove(to, this);

    const mine = up.child(name) ?? fail(ENOENT);
    const there = toUp.child(newName);
    const covered = !exchange && this.coveredBelow(name);
    if (there && (exchange || isDir(moving.mode))) {
      files.move(mine, toUp, newName, there, true);
      if (covered) work.hide(up, name);
      else if (!exchange) work.discard(there);
    } else {
      files.move(mine, toUp, newName, there, false, covered ? work.owner : null);
    }
    if (sb.noteOf(moving.real, ORIGIN)) to.markImpure();
    moving.setPlace(to, newName);
    if (exchange) {
      if (sb.noteOf(other!.real, ORIGIN)) this.markImpure();
      other!.setPlace(this, name);
    } else {
      other?.lostName(to, newName);
    }
  }
}
