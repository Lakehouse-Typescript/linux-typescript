/** Files whose content is made when somebody reads them: the base of /proc, /sys and the cgroup tree. */
import type { TaskContext } from '../kernel/context.ts';
import { EACCES, EINVAL, EIO, ENODATA, ENXIO, EOPNOTSUPP, EPERM, fail } from '../kernel/errno.ts';
import type { IoBuf } from '../kernel/iobuf.ts';
import type { Kernel } from '../kernel/kernel.ts';
import type { Task } from '../kernel/task.ts';
import { after, POLLERR, POLLIN, POLLOUT, POLLPRI, POLLRDNORM, POLLWRNORM } from '../kernel/wait.ts';
import type { Maybe, WaitQueue } from '../kernel/wait.ts';
import { fromBytes, toBytes } from '../lib/bytes.ts';
import type { ByteString } from '../lib/bytes.ts';
import { dirType, Inode, O_ACCMODE, O_RDONLY, O_WRONLY, OpenFile, S_IFDIR, S_IFLNK, S_IFREG, SEEK_CUR, SEEK_DATA, SEEK_END, SEEK_HOLE, SEEK_SET, SuperBlock } from './vfs.ts';
import type { AttrChange, DirEmit, FileSystemType, Path, StatFs } from './vfs.ts';

export abstract class VirtualFs extends SuperBlock {
  readonly kernel: Kernel;
  override volatile = true;
  override directoryEnd = 0;
  /** Whether epoll(7) takes its files, and whether those count as changed until somebody reads them. */
  readonly polling: 'never' | 'ready' | 'unread' = 'never';
  /** Files can have attributes of the usual classes, though nobody sets any. */
  readonly takesXattrs: boolean = false;
  private readonly magic: number;
  private lastIno = 0;
  /** Time stamp of files that never change. */
  readonly made: bigint;

  constructor(type: FileSystemType, kernel: Kernel, magic: number) {
    super(type);
    this.kernel = kernel;
    this.magic = magic;
    this.made = kernel.realtime();
    this.source = type.name;
  }
  nextIno(): number {
    return ++this.lastIno;
  }
  override statfs(): StatFs {
    return {
      type: this.magic, blockSize: 4096, blocks: 0, free: 0, available: 0, files: 0, filesFree: 0, id: [this.dev, 0], nameMax: 255, fragment: 4096,
    };
  }
  override revalidate(_dir: Inode, _name: ByteString, inode: Inode): boolean {
    return !(inode instanceof VirtualInode) || inode.alive();
  }
  /** Who reads or writes right now. */
  get caller(): Task {
    return this.kernel.currentTask()!;
  }
}

/** What chmod(2) and chown(2) cannot change. */
export const FIXED_MODE = 1;
export const FIXED_OWNER = 2;

export abstract class VirtualInode extends Inode {
  declare readonly sb: VirtualFs;
  /** FIXED_* */
  fixed = 0;
  constructor(sb: VirtualFs, mode: number, ino = sb.nextIno()) {
    super(sb, ino, mode);
    this.atime = this.mtime = this.ctime = this.btime = sb.made;
  }
  /** Does what it shows still exist? Asked at every lookup, so also the place to refresh the owner. */
  alive(): boolean {
    return true;
  }
  override getXattr(name: ByteString): Uint8Array {
    return fail(this.sb.takesXattrs && !name.startsWith('system.') ? ENODATA : EOPNOTSUPP);
  }
  override setAttributes(change: AttrChange): void {
    if (this.fixed & FIXED_MODE && change.mode !== undefined) fail(EPERM);
    if (this.fixed & FIXED_OWNER && (change.uid !== undefined || change.gid !== undefined)) fail(EPERM);
    super.setAttributes(change);
  }
}

export class VirtualDir extends VirtualInode {
  protected readonly names = new Map<ByteString, Inode>();
  constructor(sb: VirtualFs, mode = 0o555, ino?: number) {
    super(sb, S_IFDIR | mode, ino);
    this.nlink = 2;
  }
  add<T extends Inode>(name: ByteString, inode: T): T {
    this.names.set(name, inode);
    if ((inode.mode & S_IFDIR) === S_IFDIR) this.nlink++;
    return inode;
  }
  remove(name: ByteString): void {
    const old = this.names.get(name);
    if (!old) return;
    this.names.delete(name);
    if ((old.mode & S_IFDIR) === S_IFDIR) this.nlink--;
  }
  /** The directory `name` below this one, made if needed. */
  dir(name: ByteString): VirtualDir {
    const have = this.names.get(name) as VirtualDir | undefined;
    if (have) return have;
    const made = this.add(name, new VirtualDir(this.sb));
    made.fixed = this.fixed;
    return made;
  }
  override lookup(name: ByteString): Inode | null {
    return this.names.get(name) ?? null;
  }
  override iterate(cookie: number, emit: DirEmit): void {
    let at = 2;
    for (const [name, inode] of this.names) {
      if (at >= cookie && !emit(name, inode.ino, dirType(inode.mode), at + 1)) return;
      at++;
    }
  }
}

export interface TextSpec {
  read?(t: Task): string | Uint8Array;
  /** Gets each write(2) as a whole, and where in the file it goes. Returns how much of it was used, if not all. */
  write?(t: Task, text: ByteString, at: number, file: TextFile): Maybe<void | number>;
  /** Checked when it is opened, on top of the permission bits. */
  open?(t: Task, flags: number): void;
  /** For files that poll(2) can watch for changes: the queue, and a number that grows with each change. */
  watch?: { queue: WaitQueue; version(): number };
  /** What poll(2) says besides that. */
  ready?(file: TextFile, changed: boolean): number;
  /** false for files that epoll(7) refuses, on a filesystem where it takes most. */
  pollable?: boolean;
  ioctl?(t: Task, request: number, arg: number): number;
  /** The largest position, for files where lseek(2) knows an end. Most of /proc has none. */
  positions?: number;
  /** false for files that splice(2) and sendfile(2) refuse. */
  spliceable?: boolean;
}
export const POSITIONS = 2 ** 31 - 1;
export const ALWAYS_READY = POLLIN | POLLRDNORM | POLLOUT | POLLWRNORM;
/** For files that are only there to be read. */
export const readyToRead = (): number => POLLIN | POLLRDNORM;
/** For files that even root may not open to write. */
export const writeOnly = (_t: Task, flags: number): void => void ((flags & O_ACCMODE) === O_WRONLY || fail(EACCES));
export const readOnly = (_t: Task, flags: number): void => void ((flags & O_ACCMODE) === O_RDONLY || fail(EACCES));

export class TextInode extends VirtualInode {
  readonly spec: TextSpec;
  constructor(sb: VirtualFs, mode: number, spec: TextSpec, ino?: number) {
    super(sb, S_IFREG | mode, ino);
    this.spec = spec;
  }
  override open(task: TaskContext, path: Path, flags: number): OpenFile {
    this.spec.open?.(task as Task, flags);
    return new TextFile(this, path, flags, this.spec);
  }
}

const MAX_WRITE = 1 << 20;

export class TextFile extends OpenFile {
  private readonly spec: TextSpec;
  private content: Uint8Array | null = null;
  /** Where the last read ended. Going on from there shows the same text, anything else what there is now. */
  private next = 0;
  private readonly unread: boolean;
  private readonly polling: VirtualFs['polling'];
  private seen: number;
  /** It waits for pressure, see pressure.ts. */
  armed = false;
  constructor(inode: Inode, path: Path, flags: number, spec: TextSpec) {
    super(inode, path, flags);
    this.spec = spec;
    this.polling = (inode as VirtualInode).sb.polling;
    this.unread = this.polling === 'unread';
    this.seen = this.unread && !spec.ready ? -1 : this.version;
  }
  private get version(): number {
    return this.spec.watch?.version() ?? 0;
  }
  override get seekable(): boolean {
    return true;
  }
  override get spliceable(): boolean {
    return this.spec.spliceable ?? true;
  }
  override read(task: TaskContext, buf: IoBuf, at: number): number {
    if (!this.spec.read) return fail(EINVAL);
    if (at === 0 || at !== this.next || !this.content) {
      const made = this.spec.read(task as Task);
      this.content = typeof made === 'string' ? toBytes(made) : made;
      if (this.unread) this.seen = this.version;
    }
    const part = this.content.subarray(at, at + buf.left);
    const n = part.length === 0 ? 0 : buf.put(part);
    this.next = at + n;
    return n;
  }
  override write(task: TaskContext, buf: IoBuf, at: number): Maybe<number> {
    if (!this.spec.write) return fail(EIO);
    if (buf.left > MAX_WRITE) fail(EINVAL);
    const data = buf.takeAll();
    this.content = null;
    return after(this.spec.write(task as Task, fromBytes(data), at, this), (used) => used ?? data.length);
  }
  override seek(_task: TaskContext, offset: number, whence: number): number {
    const { positions } = this.spec;
    const { size } = this.inode;
    if (whence === SEEK_CUR) offset += this.pos;
    else if (positions !== undefined && whence === SEEK_END) offset += size;
    else if (positions !== undefined && (whence === SEEK_DATA || whence === SEEK_HOLE)) {
      if (offset < 0 || offset >= size) fail(ENXIO);
      if (whence === SEEK_HOLE) offset = size;
    } else if (whence !== SEEK_SET) fail(EINVAL);
    if (offset < 0 || offset > (positions ?? Infinity)) fail(EINVAL);
    return (this.pos = offset);
  }
  override poll(): number {
    const { version } = this;
    const changed = version !== this.seen;
    const ready = this.spec.ready?.(this, changed) ?? ALWAYS_READY;
    if (!changed) return ready;
    // Most tell it once, others until it was read.
    if (!this.unread) this.seen = version;
    return ready | POLLERR | POLLPRI;
  }
  override pollQueues(): readonly WaitQueue[] {
    return this.spec.watch ? [this.spec.watch.queue] : [];
  }
  override get pollable(): boolean {
    return this.polling !== 'never' && this.spec.pollable !== false;
  }
  override ioctl(task: TaskContext, request: number, arg: number): Maybe<number> {
    return this.spec.ioctl ? this.spec.ioctl(task as Task, request, arg) : super.ioctl(task, request, arg);
  }
}

/** A symbolic link. With `follow` it leads straight to an object instead of being read. */
export class LinkInode extends VirtualInode {
  private readonly text: () => ByteString;
  private readonly target: ((t: Task) => Path) | null;
  constructor(sb: VirtualFs, text: () => ByteString, target: ((t: Task) => Path) | null = null, ino?: number, mode = 0o777) {
    super(sb, S_IFLNK | mode, ino);
    this.text = text;
    this.target = target;
  }
  /** Leads to an object and not to a name. */
  get magic(): boolean {
    return this.target !== null;
  }
  override readlink(): ByteString {
    return this.text();
  }
  override followLink(task: TaskContext): Path | null {
    return this.target ? this.target(task as Task) : null;
  }
}

/** What was written ends at the first zero byte. */
export const beforeZero = (text: ByteString): ByteString => text.replace(/\0.*$/s, '');

/** 0x and a leading zero name other bases, as in C. */
function fromDigits(digits: string): bigint {
  return BigInt(/^0[0-7]+$/.test(digits) ? `0o${digits.slice(1)}` : digits);
}
export interface NumberStyle {
  min?: number;
  max?: number;
  /** Only digits of base ten. */
  decimal?: boolean;
  /** Nothing around it but one newline at the end, and no minus. */
  bare?: boolean;
}
/** The number that was written to a file. */
export function parseNumber(text: ByteString, { min = -Infinity, max = Infinity, decimal = false, bare = false }: NumberStyle = {}): number {
  const s = beforeZero(text);
  const m = (bare ? /^(\+?)(0x[0-9a-f]+|\d+)\n?$/i : /^\s*([-+]?)(0x[0-9a-f]+|\d+)\s*$/i).exec(s) ?? fail(EINVAL);
  const digits = m[2]!;
  if (decimal ? !/^\d+$/.test(digits) : /^0\d*[89]/.test(digits)) fail(EINVAL);
  const n = Number(decimal ? digits : fromDigits(digits)) * (m[1] === '-' ? -1 : 1);
  return n < min || n > max ? fail(EINVAL) : n;
}
/**
 * Up to `most` numbers from the start of a text, and how much of it they are.
 * With white space between them, and anything behind that.
 */
export function takeNumbers(text: ByteString, most: number): { values: bigint[]; used: number; error: boolean } {
  const values: bigint[] = [];
  const next = /\s*(-?)(0x[0-9a-f]+|0[0-7]*|[1-9]\d*)(?:\s+|$)/iy;
  let used = 0;
  while (values.length < most && used < text.length) {
    next.lastIndex = used;
    const m = next.exec(text);
    if (!m) return { values, used, error: true };
    values.push(fromDigits(m[2]!) * (m[1] ? -1n : 1n));
    used = next.lastIndex;
  }
  return { values, used, error: false };
}
