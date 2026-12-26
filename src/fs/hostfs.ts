/**
 * Shows a directory of the computer that runs this kernel, as `-v` of container
 * tools does. Others may change it at any time, so everything that is known
 * about a file is only good until the next time that somebody asks for it.
 */
import { PAGE_SIZE } from '../cpu/layout.ts';
import type { TaskContext } from '../kernel/context.ts';
import { EACCES, EILSEQ, EINVAL, EIO, ENOENT, ENOTDIR, ENXIO, EPERM, Errno, ESTALE, fail } from '../kernel/errno.ts';
import type { IoBuf } from '../kernel/iobuf.ts';
import type { Kernel } from '../kernel/kernel.ts';
import type { Maybe } from '../kernel/wait.ts';
import { decodeText, encodeText } from '../lib/bytes.ts';
import type { ByteString } from '../lib/bytes.ts';
import { PageCache } from './pagecache.ts';
import { RegularFile } from './regular.ts';
import { dirType, Inode, isDir, isLink, isReg, O_ACCMODE, O_RDONLY, S_IFMT, S_IFREG, SuperBlock } from './vfs.ts';
import type { AttrChange, DirEmit, FileSystemType, MountRequest, OpenFile, Owner, Path, StatFs } from './vfs.ts';

export interface HostStat {
  /** The same for all names of one file, and for no other file. */
  key: string;
  ino: number;
  mode: number;
  uid: number;
  gid: number;
  nlink: number;
  size: number;
  /** Units of 512 bytes. */
  blocks: number;
  atime: bigint;
  mtime: bigint;
  ctime: bigint;
  btime: bigint;
}
export interface HostHandle {
  readonly writable: boolean;
  /** Fills the rest with zeros when the file ends before. */
  read(at: number, dst: Uint8Array): void;
  write(at: number, src: Uint8Array): void;
  resize(size: number): void;
  stat(): HostStat;
  flush(): void;
  close(): void;
}
/**
 * The directory, or a single file. Paths are lists of names, an empty one is
 * the top. No method may follow a symbolic link at the end of a path. The
 * filesystem checks what leads there. Errors are those of the kernel.
 */
export interface HostFolder {
  /** The host's limit, independent of the current mount flags. */
  readonly readOnly: boolean;
  /** Whether owners can be changed, because this runs with all rights. */
  readonly privileged: boolean;
  /** Null when there is nothing with this name. */
  lstat(path: string[]): HostStat | null;
  list(path: string[]): string[];
  readlink(path: string[]): string;
  open(path: string[], writable: boolean): HostHandle;
  /** Fails when the name exists. */
  create(path: string[], mode: number): HostHandle;
  mkdir(path: string[], mode: number): void;
  symlink(path: string[], target: string): void;
  link(from: string[], to: string[]): void;
  unlink(path: string[]): void;
  rmdir(path: string[]): void;
  rename(from: string[], to: string[]): void;
  chmod(path: string[], mode: number): void;
  chown(path: string[], uid: number, gid: number): void;
  utimes(path: string[], atime: bigint, mtime: bigint): void;
  statfs(): { blockSize: number; blocks: number; free: number; available: number; files: number; filesFree: number };
}

/** statfs(2) */
const HOSTFS_SUPER_MAGIC = 0x00c0ffee;
/** Files of the host that stay open. */
const MOST_HANDLES = 64;
/** After so many nanoseconds, a program that reads asks again whether the file has changed. */
const FRESH = 50e6;
/** Nanoseconds within which two changes can look like one. */
const COARSE = 20_000_000n;
const NOBODY = 65534;
const SPECIAL = 0o6000;

/** Collects pages on their way out. */
const STAGE = new Uint8Array(1 << 18);

function hostName(name: ByteString): string {
  const text = decodeText(name);
  return encodeText(text) === name ? text : fail(EILSEQ);
}

export class HostFs extends SuperBlock {
  readonly kernel: Kernel;
  readonly folder: HostFolder;
  override volatile = true;
  override storesWhiteouts = false;
  override birthTimes = true;
  private readonly known = new Map<string, HostInode>();
  /** Files with an open handle, the one that was used last at the end. */
  private readonly handles = new Set<HostInode>();
  /** Owners and set-id bits that programs gave to files. The host does not hear about them. */
  readonly overrides = new Map<string, { uid?: number; gid?: number; special?: number }>();
  /** Who owns the files of the user that runs this. */
  private readonly self: { uid: number; gid: number };

  constructor(type: FileSystemType, kernel: Kernel, folder: HostFolder, self: { uid: number; gid: number }) {
    super(type);
    this.kernel = kernel;
    this.folder = folder;
    this.self = self;
    this.source = 'host';
    const top = folder.lstat([]) ?? fail(ENOENT);
    this.root = this.inodeFor(null, '', top);
    this.root.pin();
  }

  override remount(readOnly: boolean, options: ByteString): void {
    if (!readOnly && this.folder.readOnly) fail(EACCES);
    super.remount(readOnly, options);
  }

  inodeFor(parent: HostInode | null, name: string, stat: HostStat): HostInode {
    let inode = this.known.get(stat.key);
    // A number can be used again for something else.
    if (!inode || inode.dead || (inode.mode & S_IFMT) !== (stat.mode & S_IFMT)) {
      inode = new HostInode(this, stat);
      this.known.set(stat.key, inode);
    }
    inode.parent = parent;
    inode.name = name;
    inode.update(stat);
    return inode;
  }
  /** Files of whoever runs this belong to root of the machine. */
  ownerOf(stat: HostStat): Owner {
    const o = this.overrides.get(stat.key);
    const { privileged } = this.folder;
    const map = (id: number, own: number): number => (privileged ? id : id === own ? 0 : NOBODY);
    return { uid: o?.uid ?? map(stat.uid, this.self.uid), gid: o?.gid ?? map(stat.gid, this.self.gid) };
  }
  override revalidate(dir: Inode, name: ByteString, inode: Inode): boolean {
    const { parent, name: own } = inode as HostInode;
    // It may have more than one name. The others are looked up again.
    return parent === dir && own === decodeText(name) && (inode as HostInode).refresh();
  }

  use(inode: HostInode): void {
    this.handles.delete(inode);
    this.handles.add(inode);
    if (this.handles.size <= MOST_HANDLES) return;
    // A file without a name cannot be opened again, and one that is in use may have other rights by now.
    for (const old of this.handles) if (old !== inode && old.opens === 0 && old.nlink > 0 && !old.dead) return old.closeHandle();
  }
  unuse(inode: HostInode): void {
    this.handles.delete(inode);
  }
  override release(inode: Inode): void {
    const own = inode as HostInode;
    if (own.pages) own.store();
    own.pages?.drop();
    own.closeHandle();
    if (this.known.get(own.key) === own) this.known.delete(own.key);
  }
  override writeback(): void {
    for (const inode of this.known.values()) if (inode.pages) inode.store();
  }
  override sync(): void {
    this.writeback();
    for (const inode of this.handles) inode.sync();
  }
  override shutdown(): void {
    try {
      this.writeback();
    } finally {
      for (const inode of this.handles) inode.closeHandle();
    }
  }
  override statfs(): StatFs {
    const s = this.folder.statfs();
    return { type: HOSTFS_SUPER_MAGIC, ...s, id: [this.dev, 0], nameMax: 255, fragment: s.blockSize };
  }
}

export class HostInode extends Inode {
  declare readonly sb: HostFs;
  readonly key: string;
  /** Where it was found last. */
  parent: HostInode | null = null;
  name = '';
  /** Its last name was removed. */
  dead = false;
  private file: HostHandle | null = null;
  private asked = -Infinity;
  /** What the content of the page cache belongs to. */
  private seen: { size: number; mtime: bigint; sure: boolean } | null = null;
  /** Names of a directory have to keep their positions while somebody reads it. */
  private places: Map<string, number> | null = null;
  private lastPlace = 1;
  private staged: { at: number; length: number } | null = null;

  constructor(sb: HostFs, stat: HostStat) {
    super(sb, stat.ino, stat.mode);
    this.key = stat.key;
    if (isReg(stat.mode)) this.pages = new PageCache(sb.kernel.phys, this);
  }

  /** Where it is, after a look at every directory on the way: none of them may have become something else, like a link to another place. */
  path(): string[] {
    if (this.dead) fail(ESTALE);
    if (!this.parent) return [];
    return this.parent.within(this.name);
  }
  private within(name: string): string[] {
    const path = this.path();
    const stat = this.sb.folder.lstat(path);
    if (!stat || !isDir(stat.mode) || (this.parent && stat.key !== this.key)) fail(ESTALE);
    return [...path, name];
  }

  update(stat: HostStat): void {
    this.asked = this.sb.kernel.now();
    const { size, mtime } = stat;
    const { special = 0 } = this.sb.overrides.get(this.key) ?? {};
    // What programs changed through a mapping goes out first, like it would anywhere else.
    if (this.pages && this.seen && (this.seen.size !== size || this.seen.mtime !== mtime || !this.seen.sure)) {
      this.size = Math.max(size, this.size);
      this.store();
      this.pages.drop();
    }
    this.see(size, mtime);
    this.mode = isLink(stat.mode) ? stat.mode : (stat.mode & ~SPECIAL) | (isDir(stat.mode) ? stat.mode & SPECIAL : special);
    const owner = this.sb.ownerOf(stat);
    this.uid = owner.uid;
    this.gid = owner.gid;
    this.nlink = this.dead ? 0 : isDir(stat.mode) ? Math.max(2, stat.nlink) : stat.nlink;
    this.size = size;
    this.blocks = stat.blocks;
    this.atime = stat.atime;
    this.mtime = mtime;
    this.ctime = stat.ctime;
    this.btime = stat.btime;
  }
  /** Ask the host again. False when this file is not there any more. */
  refresh(): boolean {
    if (this.dead) return false;
    let stat: HostStat | null;
    try {
      stat = this.sb.folder.lstat(this.path());
    } catch (e) {
      if (e instanceof Errno) return false;
      throw e;
    }
    // Programs outside replace a file as a whole when they save it. For the top there is no other way to notice.
    if (!stat || (stat.key !== this.key && this.parent) || (stat.mode & S_IFMT) !== (this.mode & S_IFMT)) return false;
    if (stat.key !== this.key) {
      this.closeHandle();
      this.pages?.drop();
    }
    this.update(stat);
    return true;
  }
  /** The same for a file that is open, whatever happened to its name. */
  refreshContent(always: boolean): void {
    if (!always && this.sb.kernel.now() - this.asked < FRESH) return;
    if (this.file) this.update(this.file.stat());
    else this.refresh();
  }

  // ---- content

  /** The file on the host, opened if necessary. */
  content(writable: boolean): HostHandle {
    if (this.file && writable && !this.file.writable) this.closeHandle();
    if (!this.file) {
      const path = this.path();
      this.file = this.sb.folder.open(path, writable);
      if (this.parent && this.file.stat().key !== this.key) {
        this.closeHandle();
        fail(ESTALE);
      }
    }
    this.sb.use(this);
    return this.file;
  }
  closeHandle(): void {
    this.sb.unuse(this);
    this.file?.close();
    this.file = null;
  }
  /** Before its name goes: whoever uses it now may go on. */
  private keepContent(): void {
    if (!isReg(this.mode) || this.nlink > 1 || (this.opens === 0 && this.pages!.count === 0) || this.file) return;
    try {
      this.content(true);
    } catch (e) {
      if (!(e instanceof Errno)) throw e;
      try {
        this.content(false);
      } catch {
        // Then it cannot be read afterwards.
      }
    }
  }
  /** One name less. */
  private lostName(): void {
    if (isDir(this.mode) || this.nlink <= 1) {
      this.dead = true;
      this.nlink = 0;
      this.sb.overrides.delete(this.key);
    } else this.nlink--;
  }

  override readPage(index: number, dst: Uint8Array): void {
    this.content(this.file?.writable ?? false).read(index * PAGE_SIZE, dst);
  }
  override writePage(index: number, src: Uint8Array): void {
    const at = index * PAGE_SIZE;
    if (at >= this.size) return;
    const data = src.subarray(0, Math.min(PAGE_SIZE, this.size - at));
    if (!this.staged) {
      this.content(true).write(at, data);
      return this.own();
    }
    const { staged } = this;
    if (at !== staged.at + staged.length || staged.length + data.length > STAGE.length) this.writeStaged();
    if (staged.length === 0) staged.at = at;
    STAGE.set(data, staged.length);
    staged.length += data.length;
  }
  private writeStaged(): void {
    const { at, length } = this.staged!;
    this.staged!.length = 0;
    if (length > 0) this.content(true).write(at, STAGE.subarray(0, length));
  }
  /** Write what programs changed, pages that belong together in one go. */
  store(): void {
    if (this.pages!.dirtyCount === 0) return;
    this.staged = { at: 0, length: 0 };
    try {
      this.pages!.writeOut();
      this.writeStaged();
    } finally {
      this.staged = null;
      this.own();
    }
  }
  /** The change was made here, so what is in memory is still right. */
  private own(): void {
    if (!this.file) return;
    const { size, mtime } = this.file.stat();
    this.see(size, mtime);
  }
  private see(size: number, mtime: bigint): void {
    // The clock for these times is coarse: another change right after this one can carry the same time.
    this.seen = { size, mtime, sure: BigInt(Math.floor(this.sb.kernel.host.epoch() * 1e6)) - mtime > COARSE };
  }
  override resize(size: number): void {
    this.content(true).resize(size);
    this.size = size;
    this.own();
  }
  override sync(): void {
    if (this.file?.writable) this.file.flush();
  }

  override open(_task: TaskContext, _path: Path, flags: number): null {
    if (isDir(this.mode)) return null;
    // A socket, a pipe or a device of the host.
    if (!isReg(this.mode)) return fail(ENXIO);
    // The host may say no, whatever the mode bits look like.
    if (!this.parent) this.refresh();
    this.content((flags & O_ACCMODE) !== O_RDONLY || (this.file?.writable ?? false));
    this.refreshContent(true);
    return null;
  }
  override openContent(path: Path, flags: number): OpenFile {
    return new HostFile(this, path, flags);
  }

  // ---- names

  override lookup(name: ByteString): Inode | null {
    if (!isDir(this.mode)) fail(ENOTDIR);
    if (this.dead) return null;
    const own = hostName(name);
    const stat = this.sb.folder.lstat(this.within(own));
    return stat && this.sb.inodeFor(this, own, stat);
  }
  private made(name: string, owner: Owner): HostInode {
    const { folder, overrides } = this.sb;
    const path = this.within(name);
    const stat = folder.lstat(path) ?? fail(EIO);
    if (folder.privileged) folder.chown(path, owner.uid, owner.gid);
    // An older file with this number is no concern of the new one.
    overrides.delete(stat.key);
    if (!folder.privileged && (owner.uid !== 0 || owner.gid !== 0)) overrides.set(stat.key, { ...owner });
    this.refresh();
    return this.sb.inodeFor(this, name, folder.lstat(path) ?? stat);
  }
  override create(name: ByteString, mode: number, owner: Owner): Inode {
    // Pipes, sockets and devices of the machine mean nothing outside.
    if ((mode & S_IFMT) !== S_IFREG) fail(EPERM);
    const own = hostName(name);
    const handle = this.sb.folder.create(this.within(own), mode & 0o777);
    const inode = this.made(own, owner);
    inode.closeHandle();
    inode.file = handle;
    this.sb.use(inode);
    if (mode & SPECIAL) inode.setAttributes({ mode });
    return inode;
  }
  override mkdir(name: ByteString, mode: number, owner: Owner): Inode {
    const own = hostName(name);
    this.sb.folder.mkdir(this.within(own), mode & 0o1777);
    return this.made(own, owner);
  }
  override symlink(name: ByteString, target: ByteString, owner: Owner): Inode {
    const own = hostName(name);
    this.sb.folder.symlink(this.within(own), hostName(target));
    return this.made(own, owner);
  }
  override link(name: ByteString, target: Inode): void {
    this.sb.folder.link((target as HostInode).path(), this.within(hostName(name)));
    target.nlink++;
  }
  override unlink(name: ByteString, target: Inode): void {
    const own = hostName(name);
    (target as HostInode).keepContent();
    this.sb.folder.unlink(this.within(own));
    (target as HostInode).lostName();
  }
  override rmdir(name: ByteString, target: Inode): void {
    this.sb.folder.rmdir(this.within(hostName(name)));
    (target as HostInode).lostName();
    this.refresh();
  }
  override rename(name: ByteString, source: Inode, newDir: Inode, newName: ByteString, replaced: Inode | null, exchange: boolean): void {
    if (exchange) fail(EINVAL);
    const [own, from, to] = [hostName(newName), source as HostInode, newDir as HostInode];
    (replaced as HostInode | null)?.keepContent();
    this.sb.folder.rename(this.within(hostName(name)), to.within(own));
    (replaced as HostInode | null)?.lostName();
    from.parent = to;
    from.name = own;
    this.refresh();
    if (to !== this) to.refresh();
  }
  override iterate(cookie: number, emit: DirEmit): void {
    if (!isDir(this.mode)) fail(ENOTDIR);
    if (this.dead) return;
    const names = this.sb.folder.list(this.path());
    const old = this.places;
    if (!old || cookie <= 2) this.places = new Map();
    for (const name of names) this.places!.set(name, old?.get(name) ?? ++this.lastPlace);
    const list = names.map((name) => ({ name, at: this.places!.get(name)! })).filter((e) => e.at >= cookie).sort((a, b) => a.at - b.at);
    for (const { name, at } of list) {
      const stat = this.sb.folder.lstat([...this.path(), name]);
      if (stat && !emit(encodeText(name), stat.ino, dirType(stat.mode), at + 1)) return;
    }
  }
  override readlink(): ByteString {
    return isLink(this.mode) ? encodeText(this.sb.folder.readlink(this.path())) : fail(EINVAL);
  }

  // ---- attributes

  override examine(): void {
    this.refreshContent(false);
  }
  override setAttributes(change: AttrChange): void {
    const { folder, overrides } = this.sb;
    const { mode, uid, gid, atime, mtime } = change;
    const remember = (what: { uid?: number; gid?: number; special?: number }): void => void overrides.set(this.key, { ...overrides.get(this.key), ...what });
    if (!this.dead) {
      if (mode !== undefined && !isLink(this.mode) && (mode & 0o7777) !== (this.mode & 0o7777)) {
        // A program that runs with other rights is a matter of the machine, not of the host.
        const special = isDir(this.mode) ? 0 : mode & SPECIAL;
        folder.chmod(this.path(), mode & (isDir(this.mode) ? 0o7777 : 0o1777));
        if (special || overrides.get(this.key)?.special) remember({ special });
      }
      if ((uid !== undefined && uid !== this.uid) || (gid !== undefined && gid !== this.gid)) {
        if (folder.privileged) folder.chown(this.path(), uid ?? this.uid, gid ?? this.gid);
        else remember({ uid: uid ?? this.uid, gid: gid ?? this.gid });
      }
      if (mtime !== undefined && mtime !== this.mtime) {
        if (this.pages) this.store();
        folder.utimes(this.path(), atime ?? this.atime, mtime);
        if (this.seen) this.seen.mtime = folder.lstat(this.path())?.mtime ?? mtime;
      }
    }
    super.setAttributes(change);
  }
}

/** Passes on what is written at once, so that programs outside see it. */
class HostFile extends RegularFile {
  declare readonly inode: HostInode;

  override read(task: TaskContext, buf: IoBuf, at: number): Maybe<number> {
    this.inode.refreshContent(at >= this.inode.size);
    return super.read(task, buf, at);
  }
  override write(task: TaskContext, buf: IoBuf, at: number): Maybe<number> {
    const { inode } = this;
    const pages = inode.pages!;
    inode.refreshContent(false);
    const n = super.write(task, buf, at) as number;
    try {
      inode.store();
    } catch (e) {
      // The host has no room for it.
      pages.drop();
      inode.refreshContent(true);
      throw e;
    }
    return n;
  }
  protected override release(): void {
    try {
      this.inode.store();
    } catch (e) {
      if (!(e instanceof Errno)) throw e;
    }
    super.release();
  }
}

/** One kind of filesystem per folder: which one it is cannot be said with the options of mount(2). */
export function hostFsType(kernel: Kernel, folder: HostFolder, self: { uid: number; gid: number }): FileSystemType {
  const type: FileSystemType = {
    name: 'hostfs',
    nodev: true,
    userMountable: false,
    mount: (request: MountRequest) => {
      const fs = new HostFs(type, kernel, folder, self);
      fs.readOnly = folder.readOnly || request.readOnly;
      return fs;
    },
  };
  return type;
}
