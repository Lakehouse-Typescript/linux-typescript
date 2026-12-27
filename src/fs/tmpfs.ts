/** Files that live in memory: tmpfs(5), also used for /dev, shared memory and the first root. */
import { PAGE_SIZE } from '../cpu/layout.ts';
import {
  EEXIST, EINVAL, EISDIR, ENODATA, ENOSPC, ENOTDIR, ENOTEMPTY, EOPNOTSUPP, EPERM, fail,
} from '../kernel/errno.ts';
import type { KernelServices } from '../kernel/services.ts';
import type { ByteString } from '../lib/bytes.ts';
import { StructReader, StructWriter } from '../lib/struct.ts';
import { ACL_ACCESS, ACL_DEFAULT } from './acl.ts';
import { PageCache } from './pagecache.ts';
import {
  dirType, FS_APPEND_FL, FS_IMMUTABLE_FL, FS_NOATIME_FL, FS_NODUMP_FL, Inode, isDir, isReg, S_IFDIR, S_IFLNK, S_IFREG,
  SuperBlock, XATTR_CREATE, XATTR_REPLACE,
} from './vfs.ts';
import type { AttrChange, DirEmit, FileHandle, FileSystemType, MountRequest, Owner, StatFs } from './vfs.ts';

export const FALLOC_FL_KEEP_SIZE = 1;
export const FALLOC_FL_PUNCH_HOLE = 2;
export const FALLOC_FL_COLLAPSE_RANGE = 8;
export const FALLOC_FL_ZERO_RANGE = 16;
export const FALLOC_FL_INSERT_RANGE = 32;
export const FALLOC_FL_UNSHARE_RANGE = 64;

export const F_SEAL_SEAL = 1;
export const F_SEAL_SHRINK = 2;
export const F_SEAL_GROW = 4;
export const F_SEAL_WRITE = 8;
export const F_SEAL_FUTURE_WRITE = 16;
export const F_SEAL_EXEC = 32;

/** What one directory entry adds to the size of its directory. */
const ENTRY_SIZE = 20;
/** Above all positions that a directory can use up. */
const NEWEST = 2 ** 48;

interface MemEntry {
  name: ByteString;
  inode: Inode;
  cookie: number;
  slot: number;
}

class MemDirectory {
  readonly names = new Map<ByteString, MemEntry>();
  private lastCookie = 1;
  // Only listed directories need an index. A deleted name leaves just its cookie for seeks.
  private order: (MemEntry | number)[] | null = null;
  private readers = 0;

  put(name: ByteString, inode: Inode): void {
    const entry = { name, inode, cookie: ++this.lastCookie, slot: this.order?.length ?? 0 };
    this.names.set(name, entry);
    this.order?.push(entry);
  }

  take(name: ByteString): boolean {
    if (!this.order) return this.names.delete(name);
    const entry = this.names.get(name);
    if (!entry) return false;
    this.names.delete(name);
    // Leave a running callback its snapshot. Also rebuild once half the slots are empty.
    if (this.readers || this.order.length >= 2 * this.names.size) this.order = null;
    else this.order[entry.slot] = entry.cookie;
    return true;
  }

  /** Newest first, so a program adding names as it reads still gets to the end. */
  iterate(cookie: number, emit: DirEmit): void {
    if (!this.order) {
      const entries = [...this.names.values()];
      for (let i = 0; i < entries.length; i++) entries[i]!.slot = i;
      this.order = entries;
    }
    const order = this.order;
    // Positions decrease in insertion order. Find the last one the reader has yet to see.
    let lo = 0;
    let hi = order.length;
    while (lo < hi) {
      const mid = Math.floor((lo + hi) / 2);
      const e = order[mid]!;
      if (NEWEST - (typeof e === 'number' ? e : e.cookie) >= cookie) lo = mid + 1;
      else hi = mid;
    }
    this.readers++;
    try {
      for (let i = lo - 1; i >= 0; i--) {
        const e = order[i]!;
        if (typeof e === 'number') continue;
        if (!emit(e.name, e.inode.ino, dirType(e.inode.mode), NEWEST - e.cookie + 1)) return;
      }
    } finally {
      this.readers--;
    }
  }
}

export class MemInode extends Inode {
  declare readonly sb: MemFs;
  private directory: MemDirectory | null = null;
  parentIno = 0;
  private target: ByteString = '';
  private xattrs: Map<ByteString, Uint8Array> | null = null;
  private xattrBytes = 0;
  /** F_ADD_SEALS. Files that cannot be sealed carry F_SEAL_SEAL from the start. */
  seals = F_SEAL_SEAL;
  /** Pages from fallocate(2) that count as holes until something is written to them. */
  private readonly blank = new Set<number>();
  /** Pages charged to the filesystem. */
  private charged = 0;

  constructor(sb: MemFs, mode: number, owner: Owner, rdev = 0) {
    super(sb, sb.nextIno(), mode);
    this.uid = owner.uid;
    this.gid = owner.gid;
    this.rdev = rdev;
    const now = sb.kernel.realtime();
    this.atime = this.mtime = this.ctime = this.btime = now;
    this.generation = sb.kernel.random(4).reduce((n, b) => n * 256 + b, 0);
    sb.enlist(this);
    if (isDir(mode)) {
      this.directory = new MemDirectory();
      this.nlink = 2;
      this.size = 40;
    } else if (isReg(mode)) {
      this.pages = new PageCache(sb.kernel.phys, this, true);
      this.pages.swappable = sb.swappable;
    }
  }

  override handle(): FileHandle {
    return { type: 1, bytes: new StructWriter(12).u32(this.generation).u64(this.ino).bytes };
  }

  // ---- names

  private dir(): MemDirectory {
    return this.directory ?? fail(ENOTDIR);
  }
  get entryCount(): number {
    return this.directory?.names.size ?? 0;
  }
  override lookup(name: ByteString): Inode | null {
    return this.dir().names.get(name)?.inode ?? null;
  }
  put(name: ByteString, inode: Inode): void {
    this.dir().put(name, inode);
    this.size += ENTRY_SIZE;
  }
  take(name: ByteString): void {
    if (this.dir().take(name)) this.size -= ENTRY_SIZE;
  }
  private add(name: ByteString, inode: MemInode): MemInode {
    this.put(name, inode);
    return inode;
  }
  override create(name: ByteString, mode: number, owner: Owner, rdev: number): Inode {
    this.sb.claimInode();
    return this.add(name, this.sb.make(mode, owner, rdev));
  }
  override mkdir(name: ByteString, mode: number, owner: Owner): Inode {
    this.sb.claimInode();
    const d = this.sb.make(S_IFDIR | (mode & 0o7777), owner);
    d.parentIno = this.ino;
    this.nlink++;
    return this.add(name, d);
  }
  override symlink(name: ByteString, target: ByteString, owner: Owner): Inode {
    this.sb.claimInode();
    const l = this.sb.make(S_IFLNK | 0o777, owner);
    l.target = target;
    l.size = target.length;
    return this.add(name, l);
  }
  override link(name: ByteString, target: Inode): void {
    if (!(target instanceof MemInode)) fail(EPERM);
    target.nlink++;
    this.put(name, target);
  }
  override unlink(name: ByteString, target: Inode): void {
    this.take(name);
    target.nlink--;
    // Cached names pin inodes, so this is the moment for one that nobody looked at.
    if (!target.pinned && target.nlink === 0) this.sb.release(target);
  }
  override rmdir(name: ByteString, target: Inode): void {
    if ((target as MemInode).entryCount > 0) fail(ENOTEMPTY);
    this.take(name);
    this.nlink--;
    target.nlink = 0;
  }
  override rename(name: ByteString, source: Inode, newDir: Inode, newName: ByteString, replaced: Inode | null, exchange: boolean): void {
    const to = newDir as MemInode;
    const moving = source as MemInode;
    if (exchange && replaced) {
      const other = replaced as MemInode;
      this.take(name);
      to.take(newName);
      this.put(name, other);
      to.put(newName, moving);
      if (to !== this) {
        for (const [d, by] of [[moving, 1], [other, -1]] as const) {
          if (!isDir(d.mode)) continue;
          to.nlink += by;
          this.nlink -= by;
        }
        moving.parentIno = to.ino;
        other.parentIno = this.ino;
      }
      return;
    }
    if (replaced) {
      if (isDir(replaced.mode)) to.rmdir(newName, replaced);
      else to.unlink(newName, replaced);
    }
    this.take(name);
    to.put(newName, moving);
    if (isDir(moving.mode)) {
      this.nlink--;
      to.nlink++;
      moving.parentIno = to.ino;
    }
  }
  override tmpfile(mode: number, owner: Owner): Inode {
    this.sb.claimInode();
    const f = new MemInode(this.sb, mode, owner);
    f.nlink = 0;
    return f;
  }
  override iterate(cookie: number, emit: DirEmit): void {
    this.dir().iterate(cookie, emit);
  }
  *entries(): Generator<[ByteString, Inode]> {
    for (const [name, e] of this.dir().names) yield [name, e.inode];
  }
  override readlink(): ByteString {
    return isDir(this.mode) || isReg(this.mode) ? fail(EINVAL) : this.target;
  }

  // ---- content

  override prepareWrite(offset: number, length: number): void {
    if (this.seals & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE)) fail(EPERM);
    if (this.seals & F_SEAL_GROW && offset + length > this.size) fail(EPERM);
    const pages = this.pages!;
    let more = 0;
    for (let i = Math.floor(offset / PAGE_SIZE); i <= Math.floor((offset + length - 1) / PAGE_SIZE); i++) {
      if (!pages.has(i)) more++;
      if (this.blank.size > 0) this.blank.delete(i);
    }
    this.recount();
    if (more > 0) this.sb.claimPages(more);
    this.charged += more;
  }
  /** Settle the difference between what was announced and what is really there. */
  private recount(): void {
    const really = this.pages ? this.pages.count + this.pages.swappedCount : 0;
    this.blocks = really * 8;
    if (really === this.charged) return;
    this.sb.usedPages += really - this.charged;
    this.charged = really;
  }
  override markDirty(): void {
    this.recount();
  }
  override resize(size: number): void {
    if (this.seals & F_SEAL_SHRINK && size < this.size) fail(EPERM);
    if (this.seals & F_SEAL_GROW && size > this.size) fail(EPERM);
    super.resize(size);
    this.recount();
  }
  override allocate(mode: number, offset: number, length: number): void {
    const pages = this.pages ?? fail(EISDIR);
    const end = offset + length;
    if (mode & FALLOC_FL_PUNCH_HOLE) {
      if (this.seals & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE)) fail(EPERM);
      const from = Math.ceil(offset / PAGE_SIZE);
      const to = Math.floor(end / PAGE_SIZE);
      const clear = (a: number, b: number): void => {
        const index = Math.floor(a / PAGE_SIZE);
        if (b > a && pages.has(index)) pages.phys.page(pages.load(index)).fill(0, a % PAGE_SIZE, a % PAGE_SIZE + (b - a));
      };
      if (from > to) clear(offset, end);
      else {
        clear(offset, from * PAGE_SIZE);
        clear(to * PAGE_SIZE, end);
        pages.drop(from, to);
      }
      this.recount();
      return;
    }
    if (mode & ~FALLOC_FL_KEEP_SIZE) fail(EOPNOTSUPP);
    if (this.seals & F_SEAL_GROW && end > this.size) fail(EPERM);
    let more = 0;
    for (let i = Math.floor(offset / PAGE_SIZE); i < Math.ceil(end / PAGE_SIZE); i++) if (!pages.has(i)) more++;
    this.recount();
    this.sb.claimPages(more);
    this.sb.usedPages -= more;
    for (let i = Math.floor(offset / PAGE_SIZE); i < Math.ceil(end / PAGE_SIZE); i++) {
      if (pages.has(i)) continue;
      this.blank.add(i);
      pages.fresh(i);
    }
    if (!(mode & FALLOC_FL_KEEP_SIZE) && end > this.size) this.size = end;
    this.recount();
  }
  private isHole(pages: PageCache, index: number): boolean {
    if (!pages.has(index)) return true;
    if (!this.blank.has(index)) return false;
    // A mapping could have written to it.
    if (pages.phys.page(pages.load(index)).every((b) => b === 0)) return true;
    this.blank.delete(index);
    return false;
  }
  override seekHole(offset: number, hole: boolean): number {
    const pages = this.pages!;
    const first = Math.floor(offset / PAGE_SIZE);
    const end = Math.ceil(this.size / PAGE_SIZE);
    for (let i = first; i < end; i++) {
      // For nearby data, probing a few pages is cheaper than indexing the file.
      if (!hole && i >= first + 16) {
        i = pages.nextIndex(i, end);
        if (i === end) break;
      }
      if (this.isHole(pages, i) === hole) return Math.max(offset, i * PAGE_SIZE);
    }
    return hole ? this.size : -1;
  }

  // ---- attributes

  override setAttributes(change: AttrChange): void {
    if (change.mode !== undefined && this.seals & F_SEAL_EXEC && (change.mode ^ this.mode) & 0o111) fail(EPERM);
    super.setAttributes(change);
  }
  override getXattr(name: ByteString): Uint8Array {
    return this.xattrs?.get(name) ?? fail(ENODATA);
  }
  override setXattr(name: ByteString, value: Uint8Array, flags: number): void {
    const have = this.xattrs?.get(name);
    if (flags & XATTR_CREATE && have) fail(EEXIST);
    if (flags & XATTR_REPLACE && !have) fail(ENODATA);
    const bytes = this.xattrBytes + value.length - (have?.length ?? 0) + (have ? 0 : name.length);
    if (bytes > 131072) fail(ENOSPC);
    this.xattrBytes = bytes;
    (this.xattrs ??= new Map()).set(name, value.slice());
  }
  override removeXattr(name: ByteString): void {
    const have = this.xattrs?.get(name) ?? fail(ENODATA);
    this.xattrBytes -= have.length + name.length;
    this.xattrs!.delete(name);
  }
  override listXattr(): ByteString[] {
    if (!this.xattrs) return [];
    const acls = [ACL_ACCESS, ACL_DEFAULT].filter((n) => this.xattrs!.has(n));
    return [...acls, ...[...this.xattrs.keys()].filter((n) => !acls.includes(n)).sort().reverse()];
  }
  override setFlags(flags: number): void {
    const known = FS_APPEND_FL | FS_IMMUTABLE_FL | FS_NODUMP_FL | FS_NOATIME_FL;
    if (flags & ~known) fail(EOPNOTSUPP);
    this.attributes = flags & known;
  }

  /** Nobody can reach it any more. */
  dispose(): void {
    this.pages?.drop();
    this.recount();
  }
}

export interface MemFsOptions {
  /** Bytes, 0 for no limit. */
  size?: number;
  inodes?: number;
  mode?: number;
  uid?: number;
  gid?: number;
  magic?: number;
  /** The pages stay in memory. */
  noSwap?: boolean;
}

export class MemFs extends SuperBlock {
  readonly kernel: KernelServices;
  declare root: MemInode;
  private lastIno = 0;
  private readonly inodes = new Map<number, MemInode>();
  /** Pages may go to swap. */
  swappable: boolean;
  usedPages = 0;
  usedInodes = 0;
  maxPages: number;
  maxInodes: number;
  private readonly magic: number;
  /** Given at mount time, for /proc/mounts. */
  private shown: ByteString = '';

  constructor(type: FileSystemType, kernel: KernelServices, options: MemFsOptions = {}) {
    super(type);
    this.birthTimes = true;
    this.uuid = kernel.random(16);
    this.uuid[6] = (this.uuid[6]! & 0x0f) | 0x40;
    this.uuid[8] = (this.uuid[8]! & 0x3f) | 0x80;
    this.statxAttributes = 0x70;
    this.kernel = kernel;
    this.maxPages = options.size === undefined ? 0 : Math.ceil(options.size / PAGE_SIZE);
    this.maxInodes = options.inodes ?? 0;
    this.magic = options.magic ?? 0x01021994;
    this.swappable = !options.noSwap;
    this.root = this.make(S_IFDIR | (options.mode ?? 0o1777), { uid: options.uid ?? 0, gid: options.gid ?? 0 });
    this.root.parentIno = this.root.ino;
    this.usedInodes = 1;
    // The tree stays even if nobody has a name of it cached.
    this.root.pin();
  }

  /** Filesystems that are built on this one have their own kind of files. */
  make(mode: number, owner: Owner, rdev = 0): MemInode {
    return new MemInode(this, mode, owner, rdev);
  }
  nextIno(): number {
    return ++this.lastIno;
  }
  enlist(inode: MemInode): void {
    this.inodes.set(inode.ino, inode);
  }
  claimInode(): void {
    if (this.maxInodes > 0 && this.usedInodes >= this.maxInodes) fail(ENOSPC);
    this.usedInodes++;
  }
  claimPages(n: number): void {
    if (this.maxPages > 0 && this.usedPages + n > this.maxPages) fail(ENOSPC);
    this.usedPages += n;
  }

  override release(inode: Inode): void {
    if (inode.nlink > 0) return;
    this.usedInodes--;
    this.inodes.delete(inode.ino);
    (inode as MemInode).dispose();
  }
  override findInode(ino: number): Inode | null {
    return this.inodes.get(ino) ?? null;
  }
  override fromHandle(handle: FileHandle): Inode | null {
    if (handle.type !== 1 || handle.bytes.length !== 12) return null;
    const r = new StructReader(handle.bytes);
    const generation = r.u32();
    const inode = this.findInode(r.u64());
    return inode?.generation === generation ? inode : null;
  }
  override statfs(): StatFs {
    const blocks = this.maxPages;
    const free = Math.max(0, blocks - this.usedPages);
    return {
      type: this.magic, blockSize: PAGE_SIZE, blocks, free, available: free, files: this.maxInodes,
      filesFree: Math.max(0, this.maxInodes - this.usedInodes), id: [this.dev, 0], nameMax: 255, fragment: PAGE_SIZE,
    };
  }
  override shutdown(): void {
    const drop = (d: MemInode): void => {
      for (const [, i] of d.entries()) {
        if (isDir(i.mode)) drop(i as MemInode);
        else (i as MemInode).dispose();
      }
    };
    drop(this.root);
  }
  override remount(readOnly: boolean, options: ByteString): void {
    const o = parseMemOptions(options, this.kernel, null);
    if (o.size !== undefined) {
      const pages = Math.ceil(o.size / PAGE_SIZE);
      if (pages > 0 && pages < this.usedPages) fail(EINVAL);
      this.maxPages = pages;
    }
    if (o.inodes !== undefined) {
      if (o.inodes > 0 && o.inodes < this.usedInodes) fail(EINVAL);
      this.maxInodes = o.inodes;
    }
    if (options !== '') this.shown = shownOptions(o);
    super.remount(readOnly, options);
  }
  show(options: MemFsOptions): void {
    this.shown = shownOptions(options);
  }
  override showOptions(): ByteString {
    return this.shown;
  }
}

function shownOptions(o: MemFsOptions): ByteString {
  let s = '';
  if (o.size !== undefined) s += `,size=${Math.ceil(o.size / 1024)}k`;
  if (o.inodes !== undefined) s += `,nr_inodes=${o.inodes}`;
  if (o.mode !== undefined && o.mode !== 0o1777) s += `,mode=${o.mode.toString(8)}`;
  if (o.uid) s += `,uid=${o.uid}`;
  if (o.gid) s += `,gid=${o.gid}`;
  if (o.noSwap) s += ',noswap';
  return s;
}

const UNITS: Record<string, number> = { k: 1024, m: 1024 ** 2, g: 1024 ** 3, t: 1024 ** 4 };
/** "64m", "50%" of the machine's memory, or bytes. */
function parseSize(text: string, kernel: KernelServices): number {
  const m = /^(\d+)([kmgt%])?$/i.exec(text) ?? fail(EINVAL);
  if (m[2] === '%') return Math.floor((kernel.phys.total * PAGE_SIZE * Number(m[1])) / 100);
  return Number(m[1]) * (UNITS[(m[2] ?? '').toLowerCase()] ?? 1);
}

export interface IdConvert {
  uid(n: number): number;
  gid(n: number): number;
}

function parseMemOptions(options: ByteString, kernel: KernelServices, ids: IdConvert | null): MemFsOptions {
  const o: MemFsOptions = {};
  for (const part of options.split(',')) {
    if (part === '') continue;
    const eq = part.indexOf('=');
    const key = eq < 0 ? part : part.slice(0, eq);
    const value = eq < 0 ? '' : part.slice(eq + 1);
    const integer = (radix = 10): number => {
      const n = parseInt(value, radix);
      return Number.isNaN(n) || n < 0 ? fail(EINVAL) : n;
    };
    switch (key) {
      case 'size':
        o.size = parseSize(value, kernel);
        break;
      case 'nr_blocks':
        o.size = parseSize(value, kernel) * PAGE_SIZE;
        break;
      case 'nr_inodes':
        o.inodes = parseSize(value, kernel);
        break;
      case 'mode':
        if (!/^[0-7]+$/.test(value)) fail(EINVAL);
        o.mode = integer(8) & 0o7777;
        break;
      case 'uid':
        o.uid = ids ? ids.uid(integer()) : integer();
        break;
      case 'gid':
        o.gid = ids ? ids.gid(integer()) : integer();
        break;
      case 'huge':
      case 'mpol':
      case 'inode32':
      case 'inode64':
        break;
      case 'noswap':
        o.noSwap = true;
        break;
      default:
        fail(EINVAL);
    }
  }
  return o;
}

export class TmpFsType implements FileSystemType {
  readonly name: string;
  readonly nodev = true;
  readonly userMountable = true;
  readonly idMappable: boolean;
  private readonly kernel: KernelServices;
  constructor(kernel: KernelServices, name = 'tmpfs') {
    this.kernel = kernel;
    this.name = name;
    this.idMappable = name === 'tmpfs';
  }
  mount(r: MountRequest): MemFs {
    const { userns } = r.task.cred;
    const given = parseMemOptions(r.options, this.kernel, { uid: (n) => userns.needUid(n), gid: (n) => userns.needGid(n) });
    const half = Math.floor(this.kernel.phys.total / 2);
    const ram = this.name === 'ramfs';
    const fs = new MemFs(this, this.kernel, {
      uid: r.task.cred.fsuid,
      gid: r.task.cred.fsgid,
      ...(ram ? { mode: 0o755, magic: 0x858458f6, noSwap: true } : { size: half * PAGE_SIZE, inodes: half }),
      ...given,
    });
    fs.show(given);
    return fs;
  }
}

/** A file in memory without a name: memfd_create(2), shared anonymous mappings, SysV segments. */
export function memoryFile(fs: MemFs, size: number, mode: number, owner: Owner): MemInode {
  fs.usedInodes++;
  const f = new MemInode(fs, S_IFREG | mode, owner);
  f.nlink = 0;
  f.size = size;
  return f;
}


