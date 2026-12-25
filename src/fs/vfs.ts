/**
 * What a filesystem and an open file look like to the rest of the kernel.
 *
 * Division of work. The common code (namei.ts, ops.ts) walks paths, checks
 * permissions, applies the umask, keeps the name cache, updates timestamps and
 * sends inotify events. A filesystem only stores: it finds, adds and removes
 * names, keeps `nlink`, and moves pages between the page cache and its storage.
 *
 * All filesystem methods are synchronous and fail by calling `fail(errno)`.
 */
import type { TaskContext } from '../kernel/context.ts';
import type { UserNamespace } from '../kernel/cred.ts';
import { EINVAL, ENOTDIR, ENOTTY, EOPNOTSUPP, EPERM, ESPIPE, ENODEV, fail } from '../kernel/errno.ts';
import type { IoBuf } from '../kernel/iobuf.ts';
import { NO_QUEUES, POLLIN, POLLOUT, POLLRDNORM, POLLWRNORM } from '../kernel/wait.ts';
import type { Blocking, Maybe, WaitQueue } from '../kernel/wait.ts';
import type { ByteString } from '../lib/bytes.ts';
import { StructReader, StructWriter } from '../lib/struct.ts';
import type { DentryNode } from './dentry.ts';
import type { PageCache } from './pagecache.ts';

// File types and mode bits, see inode(7).
export const S_IFMT = 0o170000;
export const S_IFSOCK = 0o140000;
export const S_IFLNK = 0o120000;
export const S_IFREG = 0o100000;
export const S_IFBLK = 0o060000;
export const S_IFDIR = 0o040000;
export const S_IFCHR = 0o020000;
export const S_IFIFO = 0o010000;
export const S_ISUID = 0o4000;
export const S_ISGID = 0o2000;
export const S_ISVTX = 0o1000;

export const isDir = (mode: number): boolean => (mode & S_IFMT) === S_IFDIR;
export const isReg = (mode: number): boolean => (mode & S_IFMT) === S_IFREG;
export const isLink = (mode: number): boolean => (mode & S_IFMT) === S_IFLNK;

/** d_type of a directory entry. */
export const dirType = (mode: number): number => (mode & S_IFMT) >>> 12;

// Open flags, see open(2). Values of asm-generic.
export const O_ACCMODE = 3;
export const O_RDONLY = 0;
export const O_WRONLY = 1;
export const O_RDWR = 2;
export const O_CREAT = 0o100;
export const O_EXCL = 0o200;
export const O_NOCTTY = 0o400;
export const O_TRUNC = 0o1000;
export const O_APPEND = 0o2000;
export const O_NONBLOCK = 0o4000;
export const O_DSYNC = 0o10000;
export const O_ASYNC = 0o20000;
export const O_DIRECT = 0o40000;
export const O_LARGEFILE = 0o100000;
export const O_DIRECTORY = 0o200000;
export const O_NOFOLLOW = 0o400000;
export const O_NOATIME = 0o1000000;
export const O_CLOEXEC = 0o2000000;
export const O_SYNC = 0o4010000;
export const O_PATH = 0o10000000;
export const O_TMPFILE = 0o20200000;

/** Inode attributes that chattr(1) shows, as far as the common code acts on them. */
export const FS_SYNC_FL = 0x8;
export const FS_IMMUTABLE_FL = 0x10;
export const FS_APPEND_FL = 0x20;
export const FS_NODUMP_FL = 0x40;
export const FS_COMPR_FL = 0x4;

export const FS_IOC_GETFLAGS = 0x80086601;
export const FS_IOC_SETFLAGS = 0x40086602;
export const FS_IOC_FSGETXATTR = 0x801c581f;
export const FS_IOC_FSSETXATTR = 0x401c5820;
export const FS_NOATIME_FL = 0x80;
export const FS_DAX_FL = 0x2000000;
export const FS_PROJINHERIT_FL = 0x20000000;

export interface Owner {
  uid: number;
  gid: number;
}

/** Device number, major and minor packed the way stat(2) returns them. */
export const makeDev = (major: number, minor: number): number =>
  (((major & 0xfff) << 8) | (minor & 0xff)) + (minor >>> 8) * 0x100000;
export const devMajor = (dev: number): number => (dev >>> 8) & 0xfff;
export const devMinor = (dev: number): number => (dev & 0xff) | (Math.floor(dev / 0x100000) << 8);

/** Called for each entry of a directory. Return false to stop, the entry is then not consumed. */
export type DirEmit = (name: ByteString, ino: number, type: number, next: number) => boolean;

export interface AttrChange {
  mode?: number;
  uid?: number;
  gid?: number;
  atime?: bigint;
  mtime?: bigint;
  ctime?: bigint;
  /** The times are those of the moment and not chosen by somebody. */
  atimeNow?: boolean;
  mtimeNow?: boolean;
}

export const XATTR_CREATE = 1;
export const XATTR_REPLACE = 2;

/** A piece of a file on its device, in bytes. The flags are those of struct fiemap_extent. */
export interface StoredExtent {
  logical: number;
  physical: number;
  length: number;
  flags: number;
}

/** What a filesystem that keeps its files in others computes instead of storing it. */
export interface Inode {
  /** Type and permission bits. */
  mode: number;
  /** Host ids, see UserNamespace. */
  uid: number;
  gid: number;
  nlink: number;
  /** For device files. */
  rdev: number;
  /** Bytes. */
  size: number;
  /** Storage in use, in units of 512 bytes. */
  blocks: number;
  /** Nanoseconds since 1970. */
  atime: bigint;
  mtime: bigint;
  ctime: bigint;
  btime: bigint;
  /** FS_*_FL. */
  attributes: number;
  generation: number;
  /** Cached content of a regular file. */
  pages: PageCache | null;
  /** In use by swapon(2): the content belongs to the kernel, and the name stays. */
  swapping: boolean;
}

/** What name_to_handle_at(2) calls a file by, whatever its names are. */
export interface FileHandle {
  type: number;
  bytes: Uint8Array;
}

/** A file, directory, device, ... independent of its names. */
export abstract class Inode {
  readonly sb: SuperBlock;
  ino: number;
  /** Open files that refer to it. */
  opens = 0;
  /** State that common code attaches: file locks, watches, a bound socket, a FIFO's pipe. */
  readonly attached = new Map<symbol, unknown>();
  private pins = 0;
  /** Pins of those who only watch, see inotify.ts and fanotify.ts. They do not keep a deleted file alive. */
  watchPins = 0;
  /** Watchers were told that the file is gone. */
  departed = false;

  constructor(sb: SuperBlock, ino: number, mode: number) {
    this.sb = sb;
    this.ino = ino;
    this.mode = mode;
    this.uid = 0;
    this.gid = 0;
    this.nlink = 1;
    this.rdev = 0;
    this.size = 0;
    this.blocks = 0;
    this.atime = this.mtime = this.ctime = this.btime = 0n;
    this.attributes = 0;
    this.generation = 0;
    this.pages = null;
    this.swapping = false;
  }

  /** st_dev */
  get dev(): number {
    return this.sb.dev;
  }
  /** st_mode */
  get shownMode(): number {
    return this.mode;
  }
  /** st_blksize */
  get blockSize(): number {
    return this.sb.blockSize;
  }
  /**
   * A name for this file that lasts, or null. With `onlyToCompare` it need not
   * lead back to the file.
   */
  handle(onlyToCompare = false): FileHandle | null {
    if (this.sb.volatile) return null;
    return { type: 1, bytes: new StructWriter(8).u32(this.ino).u32(this.generation).bytes };
  }

  /** Someone in memory uses this inode: a cached name, an open file, a mapping. */
  pin(): void {
    this.pins++;
  }
  unpin(): void {
    const left = --this.pins;
    if (left > this.watchPins) return;
    this.sb.keeper?.unused(this);
    if (left === 0) this.sb.release(this);
  }
  get pinned(): boolean {
    return this.pins > 0;
  }
  /** The file of another filesystem that this one shows. Who watches that hears about its use here as well. */
  get behind(): Path | null {
    return null;
  }
  /** It has no name any more. */
  get removed(): boolean {
    return this.nlink === 0 || (isDir(this.mode) && this.nlink < 2);
  }

  // ---- names in a directory. Names never contain '/' and are not '.' or '..'.

  /** The inode called `name`, or null. The same file must give the same Inode object while it is pinned. */
  lookup(name: ByteString): Inode | null {
    return fail(ENOTDIR);
  }
  /**
   * Make a new entry. `mode` includes the file type: regular, FIFO, socket or
   * device. The name does not exist yet. `opening` are the flags when the file
   * is about to be opened as well.
   */
  create(name: ByteString, mode: number, owner: Owner, rdev: number, opening?: number): Inode {
    return fail(EPERM);
  }
  mkdir(name: ByteString, mode: number, owner: Owner): Inode {
    return fail(EPERM);
  }
  symlink(name: ByteString, target: ByteString, owner: Owner): Inode {
    return fail(EPERM);
  }
  link(name: ByteString, target: Inode): void {
    fail(EPERM);
  }
  unlink(name: ByteString, target: Inode): void {
    fail(EPERM);
  }
  /** Throws ENOTEMPTY when the directory has entries. */
  rmdir(name: ByteString, target: Inode): void {
    fail(EPERM);
  }
  /**
   * Move `source`, called `name` here, to `newName` in `newDir`. `replaced` is
   * what is called that now (already checked to be a legal replacement, except
   * that a directory must be empty). With `exchange` both trade places, with
   * `onlyNew` the caller insists that there was nothing.
   */
  rename(name: ByteString, source: Inode, newDir: Inode, newName: ByteString, replaced: Inode | null, exchange: boolean, onlyNew?: boolean): void {
    fail(EPERM);
  }
  /** A regular file without a name (O_TMPFILE). nlink is 0 until it is linked. */
  tmpfile(mode: number, owner: Owner, opening?: number): Inode {
    return fail(EOPNOTSUPP);
  }
  /**
   * List entries from `cookie` on, without '.' and '..'. Cookies are chosen by
   * the filesystem, at least 2, below 2**53, and stay valid while entries come
   * and go. The first call passes 2.
   */
  iterate(cookie: number, emit: DirEmit): void {
    fail(ENOTDIR);
  }
  readlink(): ByteString {
    return fail(EINVAL);
  }

  // ---- attributes

  /**
   * Somebody is about to look at the attributes. For filesystems whose files
   * change by themselves. `mask` says which of them, `sync` how fresh they have
   * to be, both as in statx(2).
   */
  examine(mask?: number, sync?: number): void {}
  /** FS_IOC_GETFLAGS and its relatives, where somebody else keeps the attributes. `room` is the length of the answer. */
  attributeCall?(request: number, room: number, input?: Uint8Array): Uint8Array;
  /** Before the owner changes: what else changes with it, such as set-user-ID bits. */
  beforeOwner?(change: AttrChange): void;
  /** Store changed attributes. The default keeps them in memory. */
  setAttributes(change: AttrChange): void {
    if (change.mode !== undefined) this.mode = (this.mode & S_IFMT) | (change.mode & 0o7777);
    if (change.uid !== undefined) this.uid = change.uid;
    if (change.gid !== undefined) this.gid = change.gid;
    if (change.atime !== undefined) this.atime = change.atime;
    if (change.mtime !== undefined) this.mtime = change.mtime;
    if (change.ctime !== undefined) this.ctime = change.ctime;
    this.markDirty();
  }
  /** Fields of this object changed (times, size, nlink, ...) and need to reach the storage at some point. */
  markDirty(): void {}

  /** `room` is how much the caller takes. Files that others keep only tell the length when it is 0. */
  getXattr(name: ByteString, room?: number): Uint8Array {
    return fail(EOPNOTSUPP);
  }
  /** Names outside of the usual classes that can be read all the same. */
  get ownXattrs(): readonly ByteString[] {
    return [];
  }
  /** flags: XATTR_CREATE fails with EEXIST, XATTR_REPLACE with ENODATA. */
  setXattr(name: ByteString, value: Uint8Array, flags: number): void {
    fail(EOPNOTSUPP);
  }
  removeXattr(name: ByteString): void {
    fail(EOPNOTSUPP);
  }
  listXattr(room?: number): ByteString[] {
    return [];
  }
  /** Length of the list, for files that others keep. */
  xattrListLength?(): number;
  /** For quotas by project, see file_getattr(2). */
  get project(): number {
    return 0;
  }
  setProject(project: number): void {
    fail(EOPNOTSUPP);
  }
  /** chattr(1). */
  setFlags(flags: number): void {
    fail(ENOTTY);
  }

  // ---- content of a regular file that uses the page cache

  /** Fill a page with the stored content. Holes and the part after the end are zeros. */
  readPage(index: number, dst: Uint8Array, order?: number): void {
    dst.fill(0);
  }
  /** Store a page. Only the part below `size` matters. Space was reserved before by prepareWrite. */
  writePage(index: number, src: Uint8Array): void {}
  /** Bytes [offset, offset + length) are about to change. Get the space now, so that running out fails here with ENOSPC. */
  prepareWrite(offset: number, length: number): void {}
  /**
   * Where the data is on the device, in order, for the FIEMAP ioctl. Only
   * extents that touch [from, to), and not more than `most`.
   */
  extents?(from: number, to: number, most?: number): StoredExtent[];
  /** The same for its extended attributes. */
  attributeExtents?(): StoredExtent[];
  /** Change the length. Cached pages beyond the new end are gone already. Sets `size`. `via` is the file it was done with. */
  resize(size: number, via?: OpenFile): void {
    this.size = size;
    this.markDirty();
  }
  /** Fails when the length has to stay as it is. */
  checkSize(): void {}
  /** fallocate(2). `mode` holds FALLOC_FL_* bits. Cached pages in the range were written out and dropped where needed. */
  allocate(mode: number, offset: number, length: number, via?: OpenFile): void {
    fail(EOPNOTSUPP);
  }
  /** Next position >= offset that is data (hole = false) or a hole (hole = true). Only called below `size`. -1 when there is no more data. */
  seekHole(offset: number, hole: boolean): number {
    return hole ? this.size : offset;
  }
  /**
   * Somebody with the right to do so is about to change the content. The first
   * `keep` bytes still matter, the rest will be cut off.
   */
  willChange(keep: number): void {}
  /** Return once attributes and content written so far are on stable storage. Dirty pages were passed to writePage before. */
  sync(dataOnly: boolean): void {}

  // ---- opening

  /**
   * Special open behaviour. Returning null means the usual thing for the type
   * (page cache file, directory, FIFO, device).
   */
  open(task: TaskContext, path: Path, flags: number): Maybe<OpenFile> | null {
    return null;
  }
  /** The open file for a regular file with a page cache, for filesystems that do more than usual with it. */
  openContent(path: Path, flags: number): OpenFile | null {
    return null;
  }
  /** A program got to a page that has a mark, see PageCache. */
  passMark(index: number): void {}
  /** Overrides the permission bits: return true or false to decide, null for the usual check. */
  permission(task: TaskContext, mask: number): boolean | null {
    return null;
  }
  /** The same for access(2) and chdir(2). */
  mayAccess(task: TaskContext, mask: number): boolean | null {
    return null;
  }
  /** Links such as /proc/PID/cwd that lead straight to an object. */
  followLink(task: TaskContext): Path | null {
    return null;
  }
}

export interface StatFs {
  type: number;
  blockSize: number;
  blocks: number;
  free: number;
  available: number;
  files: number;
  filesFree: number;
  /** f_fsid */
  id: [number, number];
  nameMax: number;
  fragment: number;
}

/** Who looks after filesystems and open files as a whole. */
export interface Keeper {
  /** Counts open files. */
  fileOpened(file: OpenFile): void;
  /** The last reference to an open file is gone. */
  fileClosed(file: OpenFile): void;
  /** The last mount is gone. */
  unmounted(sb: SuperBlock): void;
  /** One of several mounts is gone. */
  mountGone(mount: Mount): void;
  /** Nobody but watchers uses this file any more. */
  unused(inode: Inode): void;
  /** Stored data is damaged or cannot be reached. `inode` is the file it was found with. */
  damaged(sb: SuperBlock, errno: number, inode: Inode | null): void;
}

/** A mounted filesystem instance. */
export abstract class SuperBlock {
  readonly type: FileSystemType;
  /** st_dev of its files. */
  dev = 0;
  /** What /proc/mounts shows as the device. */
  source: ByteString = 'none';
  root!: Inode;
  blockSize = 4096;
  maxFileSize = 2 ** 53 - 1;
  nameMax = 255;
  readOnly = false;
  /** Never mounted where users see it: pipes, sockets, memfds. */
  internal = false;
  /** Programs cannot be started from it, whatever the mount says. */
  noExec = false;
  /** Accepts attributes of other filesystems in file_setattr(2) and drops them. */
  ignoresAttributes = false;
  /** For FS_IOC_GETFSUUID, 16 bytes. */
  uuid: Uint8Array | null = null;
  /** Its directory below /sys/fs, for FS_IOC_GETFSSYSFSPATH. */
  sysfsPath: string | null = null;
  /** Files know when they were made. */
  birthTimes = false;
  /** Which STATX_ATTR_* bits its files can have. */
  statxAttributes = 0;
  /** MS_SYNCHRONOUS, MS_DIRSYNC, MS_MANDLOCK and MS_LAZYTIME, as given to mount(2). */
  syncFlags = 0;
  /** Owner of the mount, decides about capabilities over it. */
  userns: UserNamespace | null = null;
  /** Names can come and go by themselves (/proc). The name cache then asks `revalidate`. */
  volatile = false;
  /** What SEEK_END means in a directory, or null where that makes no sense. */
  directoryEnd: number | null = null;
  /** Can hold the character devices 0:0 that overlays use to hide names. */
  storesWhiteouts = true;
  /** How many filesystems lie on top of each other here. */
  depth = 0;
  /** How often this instance is mounted. */
  mounts = 0;
  /** Set by the registry when it takes the filesystem in. */
  keeper: Keeper | null = null;
  /** Somebody else keeps the files: they look after times, owners of new files and access lists, and names may change. */
  remote = false;
  /** Only owners may change attributes. */
  checksOwners = true;
  /** Access lists count for permissions. */
  usesAcls = true;

  constructor(type: FileSystemType) {
    this.type = type;
  }

  /** What /proc/mounts calls the type. */
  get typeName(): string {
    return this.type.name;
  }
  /** `inode` is the file that somebody asks about. Without it only the type counts. */
  abstract statfs(inode?: Inode): StatFs;
  /** Finds names in remote filesystems. `creating` when it is about to be made. */
  findName?(dir: DentryNode, name: ByteString, creating: boolean): DentryNode | null;
  /** A name was found or made, or got its place. */
  named?(dentry: DentryNode): void;
  /** Give up on a filesystem that does not answer, see MNT_FORCE in umount2(2). */
  abort?(): void;

  /** Nobody uses this inode any more. Free its storage if nlink is 0, else write back what is dirty. */
  release(inode: Inode): void {}
  /** For volatile filesystems: is `inode` still what `name` in `dir` means? */
  revalidate(dir: Inode, name: ByteString, inode: Inode): boolean {
    return true;
  }
  /** The file with this number. */
  findInode(ino: number): Inode | null {
    return null;
  }
  /** The file with this handle, for open_by_handle_at(2). */
  fromHandle(handle: FileHandle): Inode | null {
    if (handle.type !== 1 || handle.bytes.length !== 8) return null;
    const r = new StructReader(handle.bytes);
    const inode = this.findInode(r.u32());
    return inode && inode.generation === r.u32() ? inode : null;
  }
  /** Path of the directory that `task` gets as the top when it mounts this. */
  rootFor(task: TaskContext): ByteString {
    return '/';
  }
  /** What mount tables call a directory where a mount begins, when that depends on who reads them. */
  rootSeenBy(_task: TaskContext, _root: Inode): ByteString | null {
    return null;
  }
  /** Bring everything to stable storage. */
  sync(): void {}
  /** Called now and then, so that written data does not stay in memory only. */
  writeback(): void {}
  /** Last mount is gone. */
  shutdown(): void {}
  remount(readOnly: boolean, options: ByteString): void {
    this.readOnly = readOnly;
  }
  /** Extra options for /proc/mounts, starting with a comma, or empty. */
  showOptions(): ByteString {
    return '';
  }
}

export interface MountRequest {
  task: TaskContext;
  /** The type as it was given, with what follows a dot. */
  typeName: string;
  /** First argument of mount(2). */
  source: ByteString;
  readOnly: boolean;
  /** Filesystem specific options, comma separated. */
  options: ByteString;
  /** The same for types with `configure`. */
  settings: MountSettings | null;
  /** Resolve a path to a block device. Fails with ENOENT, ENOTBLK, ... */
  blockDevice(path: ByteString): import('./block.ts').BlockDevice;
}

/** One setting from fsconfig(2). */
export interface MountSetting {
  key: ByteString;
  kind: 'flag' | 'string' | 'path' | 'file';
  value: ByteString;
  /** For kind 'file'. */
  place: Path | null;
}

/** Collects what a new filesystem is made of, for types that take more than text. */
export interface MountSettings {
  /** All options of mount(2). */
  parse(task: TaskContext, options: ByteString): void;
  set(task: TaskContext, setting: MountSetting): void;
  /** Let go of all files that it holds. A mount does so itself. */
  dispose(): void;
}

export interface FileSystemType {
  readonly name: string;
  /** Shows "nodev" in /proc/filesystems and takes any source. */
  readonly nodev: boolean;
  /** May be mounted by root of a user namespace that is not the initial one. */
  readonly userMountable: boolean;
  /** Its mounts can be ID-mapped, see mount_setattr(2). */
  readonly idMappable?: boolean;
  /** The name may go on after a dot. */
  readonly subtypes?: boolean;
  /** `complain` tells the caller what is wrong with a setting. */
  configure?(complain: (text: string) => void): MountSettings;
  mount(request: MountRequest): SuperBlock;
}

/** A cached name. */
export interface Dentry {
  readonly name: ByteString;
  readonly parent: Dentry | null;
  readonly inode: Inode;
}

/** A place in the tree: which mount, and which name in it. */
export interface Path {
  readonly mount: Mount;
  readonly dentry: Dentry;
}

export interface Mount {
  readonly sb: SuperBlock;
  readonly root: Dentry;
  readonly flags: number;
  readonly noExec: boolean;
}

export const SEEK_SET = 0;
export const SEEK_CUR = 1;
export const SEEK_END = 2;
export const SEEK_DATA = 3;
export const SEEK_HOLE = 4;

/** What mmap(2) puts into the address space for a file. */
export interface Mappable {
  /** The pages to show, or null for plain zero-filled private memory (/dev/zero). */
  pages: PageCache | null;
  /** False when mprotect(2) must not make them writable either. */
  mayWrite?: boolean;
  /** The mapping counts as locked from the start. */
  locked?: boolean;
  /** The offset that the mapping has in them, if not the one that was asked for. */
  offset?: number;
}

/** A lock that another program keeps. */
export interface ForeignLock {
  /** A process (its descriptors) or an open file. */
  owner: object;
  /** F_RDLCK, F_WRLCK or F_UNLCK. */
  type: number;
  start: number;
  /** First byte that is not locked any more, or Infinity. */
  end: number;
  pid: number;
  /** It is for flock(2). */
  whole: boolean;
}

/**
 * An open file: what a file descriptor points to. Shared by dup(2) and fork(2).
 * Subclasses override what they support.
 */
export abstract class OpenFile {
  readonly inode: Inode;
  readonly path: Path | null;
  /** O_* status flags and access mode. */
  flags: number;
  /** Position for files that have one. */
  pos = 0;
  private uses = 1;
  /** Who gets SIGIO, see fcntl(2) F_SETOWN. */
  owner: unknown = null;
  ownerSignal = 0;
  /** The open that made this also made the file. */
  created = false;
  /** What happens through this file is not reported: a listener looks at what it was told about. */
  quiet = false;
  /** Rights that landlock(7) denied when this was opened, for the calls that need them later. */
  denied = 0;

  constructor(inode: Inode, path: Path | null, flags: number) {
    this.inode = inode;
    this.path = path;
    this.flags = flags;
    inode.pin();
    inode.opens++;
    inode.sb.keeper?.fileOpened(this);
  }

  get readable(): boolean {
    return (this.flags & O_ACCMODE) !== O_WRONLY && (this.flags & O_PATH) === 0;
  }
  get writable(): boolean {
    return (this.flags & O_ACCMODE) !== O_RDONLY && (this.flags & O_PATH) === 0;
  }
  get nonBlocking(): boolean {
    return (this.flags & O_NONBLOCK) !== 0;
  }
  /** Whether a message can carry it to another process. */
  get travels(): boolean {
    return true;
  }
  /** One read or write moves one message, whatever its length. */
  get wholeMessages(): boolean {
    return false;
  }
  /** Whether what it reads are the pages of the inode, and not a copy. */
  get cached(): boolean {
    return false;
  }
  /** Whether it can be opened with O_DIRECT. */
  get direct(): boolean {
    return false;
  }

  hold(): this {
    this.uses++;
    return this;
  }
  /** Drop a reference. The last one closes the file. */
  drop(): void {
    if (--this.uses > 0) return;
    const { inode } = this;
    inode.sb.keeper?.fileClosed(this);
    this.release();
    inode.opens--;
    // The file first: the mount may be its last hold on the filesystem.
    inode.unpin();
    (this.path as { release?(): void } | null)?.release?.();
  }
  get useCount(): number {
    return this.uses;
  }

  /** True when reads and writes have a position (pread works, lseek works). */
  get seekable(): boolean {
    return false;
  }

  /**
   * Read into `buf`. `at` is the position for seekable files, others ignore it.
   * The caller moves `pos`. Returns the number of bytes, 0 at the end, or fails.
   * `nonBlocking` can be asked for per call (RWF_NOWAIT, MSG_DONTWAIT).
   */
  read(task: TaskContext, buf: IoBuf, at: number, nonBlocking: boolean): Maybe<number> {
    return fail(EINVAL);
  }
  write(task: TaskContext, buf: IoBuf, at: number, nonBlocking: boolean): Maybe<number> {
    return fail(EINVAL);
  }
  /** Which POLL* events hold right now. */
  poll(task: TaskContext): number {
    return POLLIN | POLLOUT | POLLRDNORM | POLLWRNORM;
  }
  /** Queues that are woken whenever the answer of `poll` may have changed. */
  pollQueues(task?: TaskContext): readonly WaitQueue[] {
    return NO_QUEUES;
  }
  /** Whether it sends signals when it is ready, see O_ASYNC in open(2). */
  announces(): boolean {
    return false;
  }
  /** Whether splice(2) can read from it. */
  get spliceable(): boolean {
    return true;
  }
  /** Whether splice(2) can write to it. */
  get takesSplices(): boolean {
    return true;
  }
  /** Regular files are always ready and cannot be added to epoll. */
  get pollable(): boolean {
    return true;
  }
  /** `exact` is the offset for those who use all 64 bits of it. */
  seek(task: TaskContext, offset: number, whence: number, exact?: bigint): number {
    return fail(ESPIPE);
  }
  ioctl(task: TaskContext, request: number, arg: number): Maybe<number> {
    return fail(ENOTTY);
  }
  /** The object to map, for mmap(2). Some devices only accept the range they have. */
  mappable(task: TaskContext, shared: boolean, writable: boolean, offset = 0, length = 0): Mappable {
    return fail(ENODEV);
  }
  sync(dataOnly: boolean): void {
    fail(EINVAL);
  }
  /** One descriptor was closed (not necessarily the last). */
  flush(task: TaskContext): void {}
  /** What every close(2) waits for, however many descriptors are left. Its result is that of the call. `ending` when the process ends. */
  flushing(task: TaskContext, ending?: boolean): Blocking<number> | null {
    return null;
  }
  /** Files that have to ask before `poll` knows the answer. `waits` when the caller will sleep until something happens. */
  askReady?(task: TaskContext, events: number, waits: boolean): Blocking<unknown> | null;
  /** Pages of the file will be needed soon. For files that others keep. */
  expect?(task: TaskContext, first: number, last: number): void;
  /** copy_file_range(2) without the bytes coming by. Null when they have to. */
  copyTo?(task: TaskContext, at: number, to: OpenFile, toAt: number, length: number): Blocking<number | null>;
  /** posix_fadvise(2) */
  advise?(advice: number): void;
  /** Something happened since `askReady` asked. */
  news?: boolean;
  /** Set, take away or look for a lock that somebody else keeps. Null when this kernel keeps it. A look finds the lock in the way. */
  lockElsewhere(task: TaskContext, how: 'get' | 'set' | 'wait', want: ForeignLock): Blocking<ForeignLock | null> | null {
    return null;
  }
  /** What close(2) waits for when it closes the last descriptor. */
  lingering(task: TaskContext): Blocking<void> | null {
    return null;
  }
  /** The last reference is gone. */
  protected release(): void {}
  /** fcntl(F_SETFL) changed flags that matter to the file. */
  flagsChanged(): void {}
  /** Lines for /proc/PID/fdinfo. */
  fdInfo(task: TaskContext): string {
    return '';
  }
  /** What /proc/PID/fd/N points to when there is no path, for example 'pipe:[12]'. */
  get label(): string {
    return '';
  }
}
