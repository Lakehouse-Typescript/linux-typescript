/** Files whose content is made when somebody reads them: the base of /proc, /sys and the cgroup tree. */
import type { TaskContext } from '../kernel/context.ts';
import { EINVAL, EIO, ENXIO, fail } from '../kernel/errno.ts';
import type { IoBuf } from '../kernel/iobuf.ts';
import type { Kernel } from '../kernel/kernel.ts';
import type { Task } from '../kernel/task.ts';
import { after, POLLERR, POLLIN, POLLPRI, POLLRDNORM } from '../kernel/wait.ts';
import type { Maybe, WaitQueue } from '../kernel/wait.ts';
import { fromBytes, toBytes } from '../lib/bytes.ts';
import type { ByteString } from '../lib/bytes.ts';
import { dirType, Inode, OpenFile, S_IFDIR, S_IFLNK, S_IFREG, SEEK_CUR, SEEK_DATA, SEEK_END, SEEK_HOLE, SEEK_SET, SuperBlock } from './vfs.ts';
import type { DirEmit, FileSystemType, Path, StatFs } from './vfs.ts';

export abstract class VirtualFs extends SuperBlock {
  readonly kernel: Kernel;
  override volatile = true;
  override directoryEnd = 0;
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

export abstract class VirtualInode extends Inode {
  declare readonly sb: VirtualFs;
  constructor(sb: VirtualFs, mode: number, ino = sb.nextIno()) {
    super(sb, ino, mode);
    this.atime = this.mtime = this.ctime = this.btime = sb.made;
  }
  /** Does what it shows still exist? Asked at every lookup, so also the place to refresh the owner. */
  alive(): boolean {
    return true;
  }
}

export class VirtualDir extends VirtualInode {
  protected readonly fixed = new Map<ByteString, Inode>();
  constructor(sb: VirtualFs, mode = 0o555, ino?: number) {
    super(sb, S_IFDIR | mode, ino);
    this.nlink = 2;
  }
  add<T extends Inode>(name: ByteString, inode: T): T {
    this.fixed.set(name, inode);
    if ((inode.mode & S_IFDIR) === S_IFDIR) this.nlink++;
    return inode;
  }
  remove(name: ByteString): void {
    const old = this.fixed.get(name);
    if (!old) return;
    this.fixed.delete(name);
    if ((old.mode & S_IFDIR) === S_IFDIR) this.nlink--;
  }
  /** The directory `name` below this one, made if needed. */
  dir(name: ByteString): VirtualDir {
    return (this.fixed.get(name) as VirtualDir | undefined) ?? this.add(name, new VirtualDir(this.sb));
  }
  override lookup(name: ByteString): Inode | null {
    return this.fixed.get(name) ?? null;
  }
  override iterate(cookie: number, emit: DirEmit): void {
    let at = 2;
    for (const [name, inode] of this.fixed) {
      if (at >= cookie && !emit(name, inode.ino, dirType(inode.mode), at + 1)) return;
      at++;
    }
  }
}

export interface TextSpec {
  read?(t: Task): string | Uint8Array;
  /** Gets each write(2) as a whole, and where in the file it goes. Returns how much of it was used, if not all. */
  write?(t: Task, text: ByteString, at: number): Maybe<void | number>;
  /** Checked when it is opened, on top of the permission bits. */
  open?(t: Task, flags: number): void;
  /** For files that poll(2) can watch for changes: the queue, and a number that grows with each change. */
  watch?: { queue: WaitQueue; version(): number };
  ioctl?(t: Task, request: number, arg: number): number;
  /** The largest position, for files where lseek(2) knows an end. Most of /proc has none. */
  positions?: number;
  /** false for files that splice(2) and sendfile(2) refuse. */
  spliceable?: boolean;
}
export const POSITIONS = 2 ** 31 - 1;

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
  private seen: number;
  constructor(inode: Inode, path: Path, flags: number, spec: TextSpec) {
    super(inode, path, flags);
    this.spec = spec;
    this.seen = spec.watch?.version() ?? 0;
  }
  override get seekable(): boolean {
    return true;
  }
  override get spliceable(): boolean {
    return this.spec.spliceable ?? true;
  }
  override read(task: TaskContext, buf: IoBuf, at: number): number {
    if (!this.spec.read) return fail(EINVAL);
    if (at === 0 || !this.content) {
      const made = this.spec.read(task as Task);
      this.content = typeof made === 'string' ? toBytes(made) : made;
      this.seen = this.spec.watch?.version() ?? 0;
    }
    const part = this.content.subarray(at, at + buf.left);
    return part.length === 0 ? 0 : buf.put(part);
  }
  override write(task: TaskContext, buf: IoBuf, at: number): Maybe<number> {
    if (!this.spec.write) return fail(EIO);
    if (buf.left > MAX_WRITE) fail(EINVAL);
    const data = buf.takeAll();
    this.content = null;
    return after(this.spec.write(task as Task, fromBytes(data), at), (used) => used ?? data.length);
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
    const ready = POLLIN | POLLRDNORM;
    return this.spec.watch && this.spec.watch.version() !== this.seen ? ready | POLLERR | POLLPRI : ready;
  }
  override pollQueues(): readonly WaitQueue[] {
    return this.spec.watch ? [this.spec.watch.queue] : [];
  }
  override get pollable(): boolean {
    return this.spec.watch !== undefined;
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
