/** Files, directories and links of a filesystem that a program serves. */
import type { TaskContext } from '../../kernel/context.ts';
import { CAP_FSETID } from '../../kernel/cred.ts';
import { E2BIG, EACCES, EINTR, EINVAL, EIO, ENOENT, ENOSPC, ENOSYS, EOPNOTSUPP, Errno, fail } from '../../kernel/errno.ts';
import { AnswerNeeded } from '../../kernel/talk.ts';
import type { Question } from '../../kernel/talk.ts';
import type { Task } from '../../kernel/task.ts';
import { WaitQueue } from '../../kernel/wait.ts';
import type { Blocking } from '../../kernel/wait.ts';
import { PAGE_SIZE } from '../../cpu/layout.ts';
import { fromBytes } from '../../lib/bytes.ts';
import type { ByteString } from '../../lib/bytes.ts';
import { StructReader, StructWriter } from '../../lib/struct.ts';
import { forgetAcl } from '../acl.ts';
import { FILE_CAPS } from '../filecaps.ts';
import { PageCache } from '../pagecache.ts';
import {
  Inode, isDir, isReg, O_ACCMODE, O_CLOEXEC, O_CREAT, O_EXCL, O_NOCTTY, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY, S_IFMT, S_IFREG, S_ISGID, S_ISUID,
} from '../vfs.ts';
import type { AttrChange, DirEmit, FileHandle, OpenFile, Owner, Path } from '../vfs.ts';
import {
  ATTR_SIZE, CAN, ENTRY_SIZE, FATTR, FOPEN, GETATTR_FH, IOCTL_DIR, noFields, NOTHING, OP, OPEN_SIZE, readAttrOut, readEntry, readStatx, STATX_SIZE, withNames,
} from './abi.ts';
import type { Attributes } from './abi.ts';
import type { Ask, Asker, Request } from './connection.ts';
import { askControl, FuseDirectory, FuseFile, readList } from './file.ts';
import type { FuseFs } from './filesystem.ts';
import type { DentryNode } from '../dentry.ts';

/** O_LARGEFILE. Programs see it, but it means nothing any more. */
export const LARGE = 0o100000;
const NOT_SENT = O_CREAT | O_EXCL | O_NOCTTY | O_CLOEXEC;
/** Flags of an open file as the program sees them. */
export const sentFlags = (flags: number): number => (flags & ~NOT_SENT) | LARGE;
const MOST_XATTR = 65536;
const MODE_BITS = 0o7777;

const STATX_ATIME = 0x20;
const STATX_BASIC = 0x7ff;
const STATX_BTIME = 0x800;
const FORCE_SYNC = 0x2000;
const DONT_SYNC = 0x4000;

const RENAME_NOREPLACE = 1;
const RENAME_EXCHANGE = 2;

/** What the program calls an open file. */
export interface Handle {
  readonly fh: bigint;
  /** FOPEN_* */
  readonly flags: number;
  /** Whether the program knows it, and wants to hear when it is closed. */
  readonly known: boolean;
  /** An open file has it now and closes it. */
  taken: boolean;
}

/** Content that arrived. */
export interface Arrived {
  data: Uint8Array;
  /** What was known when it was asked for. */
  version: number;
}

/** Wait until everything that was handed to the program is there. */
class WritesDone implements Question {
  readonly errno = 0;
  readonly key: string;
  private readonly inode: FuseInode;
  constructor(inode: FuseInode) {
    this.inode = inode;
    this.key = `written ${inode.node}`;
  }
  *wait(t: Task): Blocking<void> {
    yield* this.inode.writesDone(t);
  }
  release(): void {}
}

/** A page that is on its way here. */
class PageComes implements Question {
  readonly key: string;
  request: Request<Arrived>;
  private readonly inode: FuseInode;
  private readonly index: number;
  constructor(key: string, inode: FuseInode, index: number, request: Request<Arrived>) {
    this.key = key;
    this.inode = inode;
    this.index = index;
    this.request = request;
  }
  get errno(): number {
    return this.request.errno === 0 ? 0 : EIO;
  }
  *wait(t: Task): Blocking<void> {
    yield* this.request.wait(t);
    if (this.request.errno === 0 || t.dying) return;
    // What came before or after it may be to blame.
    const alone = this.inode.askPage(this.index, t);
    if (!alone) return;
    this.request = alone;
    yield* alone.wait(t);
  }
  release(): void {}
}
/** Where the content starts that a READ asks for. */
const offsetOf = ({ body }: Ask<Arrived>): number => new StructReader(body!).at(8).u64();

/** What programs say about a mapping, see madvise(2). */
const RANDOM = 1;
const SEQUENTIAL = 2;

export class FuseInode extends Inode {
  declare readonly sb: FuseFs;
  readonly node: bigint;
  /** How often answers named it. The program keeps it that long. */
  lookups = 0;
  /** The attributes are good until then. */
  until = 0;
  /** How long the name is good that was found last. */
  nameUntil = 0;
  /** Attributes that were asked for before this change are old, and so is content. */
  private changed = 0;
  content = 0;
  /** Something was read, so the access time is not known any more. */
  staleAtime = false;
  /** It turned into something else, or never made sense. */
  bad = false;
  /** Its last name is gone. */
  deleted = false;
  private wantedBlockSize = 4096;
  /** Directories: names that do not exist, and how long that is good. */
  readonly missing = new Map<ByteString, number>();
  /** Directories: the entries of the name cache that stand for it. */
  readonly names = new Set<DentryNode>();
  /** Directories: what was listed, for programs that allow to keep it. */
  listing: { entries: { ino: number; type: number; name: ByteString; next: bigint }[]; end: bigint; whole: boolean; version: number } | null = null;
  private linkText: ByteString | null = null;
  /** It has no capabilities as a program. */
  private capless = false;

  /** Regular files that are open. */
  readonly files = new Set<FuseFile>();
  /** Pages on their way here. */
  readonly loading = new Map<number, Request<Arrived>>();
  /** Requests with content on their way to the program. */
  private writing = 0;
  private readonly written = new WaitQueue();
  private whenWritten: (() => void)[] = [];
  /** Neighbouring pages that go out together. */
  private run: { first: number; pages: Uint8Array[] } | null = null;
  /** The first write that failed since somebody asked. */
  private writeError = 0;
  /** Times that only this side knows, see FUSE_WRITEBACK_CACHE. */
  ownTimes = false;

  constructor(sb: FuseFs, node: bigint, generation: number, mode: number) {
    super(sb, Number(node), mode);
    this.node = node;
    this.generation = generation;
    if (isReg(mode)) this.pages = new PageCache(sb.kernel.phys, this);
  }
  override get blockSize(): number {
    return this.wantedBlockSize;
  }
  override get removed(): boolean {
    return this.deleted;
  }
  override handle(): FileHandle {
    const w = new StructWriter(12).u32(Number(this.node >> 32n)).u32(Number(this.node & 0xffffffffn)).u32(this.generation);
    return { type: 0x81, bytes: w.bytes };
  }

  // ---- asking

  private need<T>(ask: Omit<Ask<T>, 'node'>): T {
    if (this.bad) fail(EIO);
    return this.sb.conn.need({ node: this.node, ...ask });
  }
  /** Ask for something that the program may not know. Then nobody asks again. */
  private optional<T>(ask: Omit<Ask<T>, 'node'>, otherwise = EOPNOTSUPP): T {
    if (this.sb.conn.lacks(ask.op)) fail(otherwise);
    return this.need({ ...ask, failed: (errno) => fail(errno === ENOSYS ? otherwise : errno) });
  }

  // ---- attributes

  /** Attributes from an answer. */
  learn(a: Attributes, validFor: number, version: number): void {
    const { conn, kernel } = this.sb;
    if ((a.mode & S_IFMT) !== (this.mode & S_IFMT) || a.size >= 2 ** 63) {
      this.bad = true;
      fail(EIO);
    }
    const now = kernel.now();
    const old = version < this.changed;
    if (this.until <= now) forgetAcl(this);
    this.until = old || validFor === 0 ? 0 : now + validFor;
    this.staleAtime = false;
    const { userns } = conn;
    this.ino = a.ino;
    this.mode = a.mode & (S_IFMT | MODE_BITS);
    this.nlink = a.nlink;
    this.uid = userns.uidToHost(a.uid);
    this.gid = userns.gidToHost(a.gid);
    this.rdev = a.rdev;
    this.blocks = a.blocks;
    this.atime = a.atime;
    this.wantedBlockSize = a.blockSize === 0 ? 4096 : 2 ** Math.floor(Math.log2(a.blockSize));
    const ours = this.keepsWrites && (this.ownTimes || this.writing > 0 || this.pages!.dirtyCount > 0);
    if (ours) return;
    const newer = a.mtime !== this.mtime && conn.can(CAN.AUTO_INVAL_DATA) && !old;
    this.mtime = a.mtime;
    this.ctime = a.ctime;
    if (old || (a.size === this.size && !newer)) return;
    if (!this.pages) this.size = a.size;
    else this.replaced(a.size);
  }
  /** Somebody else changed the content. */
  private replaced(size: number): void {
    const pages = this.pages!;
    const { size: before } = this;
    this.size = size;
    this.contentChanged();
    if (size < before) pages.truncate(size);
    pages.writeOut();
    pages.drop();
  }
  /** Answers that are on their way do not know about this. */
  noteChange(): void {
    this.changed = ++this.sb.conn.version;
    this.until = 0;
  }
  contentChanged(): void {
    this.content = ++this.sb.conn.version;
  }
  /** The program itself wrote there. */
  changedElsewhere(at: number, length: number): void {
    this.contentChanged();
    this.noteChange();
    this.size = Math.max(this.size, at + length);
    this.pages!.drop(Math.floor(at / PAGE_SIZE), Math.ceil((at + length) / PAGE_SIZE));
  }
  /** Regular files whose writes stay here for a while. */
  get keepsWrites(): boolean {
    return this.pages !== null && this.sb.conn.can(CAN.WRITEBACK_CACHE);
  }

  /** Make sure that the attributes are good. */
  refresh(via: FuseFile | null = null, always = false): void {
    if (this.bad) fail(EIO);
    const { talk } = this.sb.conn;
    if (!talk) return;
    talk.once(`look ${this.node} ${always}`, () => {
      if (always || this.until <= talk.time) this.getAttributes(via);
      return null;
    });
  }
  private getAttributes(via: FuseFile | null): void {
    this.need<void>({
      op: OP.GETATTR,
      body: new StructWriter(16).u32(via ? GETATTR_FH : 0).skip(4).u64(via?.fh ?? 0n).bytes,
      reply: ATTR_SIZE,
      take: (r, { version }) => {
        const { attributes, attributesFor } = readAttrOut(r);
        this.learn(attributes, attributesFor, version);
      },
    });
  }
  private getBirth(sync: number): void {
    this.optional<void>({
      op: OP.STATX,
      body: new StructWriter(24).skip(16).u32(sync).u32(STATX_BASIC | STATX_BTIME).bytes,
      reply: STATX_SIZE,
      take: (r, { version }) => {
        const { attributes, attributesFor, born } = readStatx(r);
        this.learn(attributes, attributesFor, version);
        this.btime = born;
      },
    }, ENOSYS);
  }
  override examine(mask = STATX_BASIC, sync = 0): void {
    const { conn } = this.sb;
    if (!conn.talk) return;
    if (mask === 0) return;
    if (!this.sb.serves(conn.talk.task)) fail(EACCES);
    if (mask & STATX_BTIME && !conn.lacks(OP.STATX)) {
      try {
        return this.getBirth(sync);
      } catch (e) {
        if (!(e instanceof Errno) || e.errno !== ENOSYS) throw e;
      }
    }
    if (sync & DONT_SYNC) {
      if (this.bad) fail(EIO);
      return;
    }
    if (!(mask & STATX_BASIC)) return;
    this.refresh(null, (sync & FORCE_SYNC) !== 0 || (this.staleAtime && (mask & STATX_ATIME) !== 0));
  }

  /** SETATTR. The answer brings all attributes. */
  private change(valid: number, fill: (w: StructWriter) => void = noFields, via: FuseFile | null = null, took: () => void = noFields): void {
    const w = new StructWriter(88).u32(valid | (via ? FATTR.FH : 0)).skip(4).u64(via?.fh ?? 0n);
    fill(w);
    this.need<void>({
      op: OP.SETATTR,
      body: w.bytes,
      // Not the body: it can hold the time.
      key: String(valid),
      reply: ATTR_SIZE,
      take: (r) => {
        took();
        this.noteChange();
        const { attributes, attributesFor } = readAttrOut(r);
        this.learn(attributes, attributesFor, this.changed);
        forgetAcl(this);
      },
    });
  }
  override setAttributes(change: AttrChange): void {
    if (this.keepsWrites && (change.mode !== undefined || change.mtime !== undefined)) this.settle();
    const { userns } = this.sb.conn;
    const { atime, mtime } = change;
    let valid = 0;
    if (change.mode !== undefined) valid |= FATTR.MODE;
    if (change.uid !== undefined) valid |= FATTR.UID;
    if (change.gid !== undefined) valid |= FATTR.GID;
    if ((change.uid !== undefined || change.gid !== undefined) && this.dropsRights) valid |= FATTR.KILL_SUIDGID;
    if (atime !== undefined) valid |= FATTR.ATIME | (change.atimeNow ? FATTR.ATIME_NOW : 0);
    // With writes that stay here, this side also has the right time.
    if (mtime !== undefined) valid |= FATTR.MTIME | (change.mtimeNow && !this.keepsWrites ? FATTR.MTIME_NOW : 0);
    if (this.keepsWrites) valid |= FATTR.CTIME;
    this.change(valid, (w) => {
      this.putTimes(w, atime ?? 0n, mtime ?? 0n, change.ctime ?? 0n);
      w.at(68).u32((this.mode & S_IFMT) | ((change.mode ?? 0) & MODE_BITS)).skip(4);
      w.u32(change.uid === undefined ? 0 : userns.showUid(change.uid)).u32(change.gid === undefined ? 0 : userns.showGid(change.gid));
    }, null, () => {
      if (mtime !== undefined) this.ownTimes = false;
    });
  }
  private putTimes(w: StructWriter, ...times: [atime: bigint, mtime: bigint, ctime: bigint]): void {
    times.forEach((t, i) => {
      const s = t / 1000000000n;
      const seconds = t % 1000000000n < 0n ? s - 1n : s;
      w.at(32 + i * 8).u64(BigInt.asUintN(64, seconds)).at(56 + i * 4).u32(Number(t - seconds * 1000000000n));
    });
  }

  // ---- rights that a change of the content takes away

  /** The program takes away set-user-ID bits itself if it is told to. */
  private get dropsRights(): boolean {
    const { conn } = this.sb;
    return conn.can(CAN.HANDLE_KILLPRIV_V2) && !conn.talk?.task.capable(CAP_FSETID);
  }
  private get rights(): number {
    return this.mode & S_ISUID ? S_ISUID | (this.mode & 0o010 ? S_ISGID : 0) : this.mode & 0o010 ? this.mode & S_ISGID : 0;
  }
  /** Capabilities of a program do not survive a change of it. */
  private dropCaps(): void {
    const { conn } = this.sb;
    if (conn.lacks(OP.GETXATTR) || (this.capless && this.keepsWrites)) return;
    try {
      this.capless = this.getXattr(FILE_CAPS, 0).length === 0;
    } catch (e) {
      if (!(e instanceof Errno)) throw e;
      this.capless = true;
    }
    if (this.capless) return;
    this.removeXattr(FILE_CAPS);
  }
  /** The mode without the bits that go now. Undefined when all stay. */
  private modeAfter(always = false): number | undefined {
    const { conn } = this.sb;
    if (conn.can(CAN.HANDLE_KILLPRIV) || conn.can(CAN.HANDLE_KILLPRIV_V2)) return undefined;
    return conn.talk?.once(`rights ${this.node}`, () => {
      if (!always && (this.rights === 0 || conn.talk!.task.capable(CAP_FSETID))) return undefined;
      this.refresh(null, true);
      return this.rights === 0 ? undefined : this.mode & MODE_BITS & ~this.rights;
    });
  }
  /** Before a write. */
  losePrivileges(): void {
    const { conn } = this.sb;
    this.dropCaps();
    if (this.rights === 0 || conn.talk?.task.capable(CAP_FSETID)) return;
    if (conn.can(CAN.HANDLE_KILLPRIV) || conn.can(CAN.HANDLE_KILLPRIV_V2)) return this.change(0);
    const mode = this.modeAfter();
    if (mode !== undefined) this.change(FATTR.MODE, (w) => w.at(68).u32((this.mode & S_IFMT) | mode));
  }
  override beforeOwner(change: AttrChange): void {
    if (!isReg(this.mode)) return;
    this.dropCaps();
    // Here they go for everybody, see chown(2).
    const mode = this.modeAfter(true);
    if (mode !== undefined) change.mode = mode;
  }
  override resize(size: number, via: OpenFile | null = null): void {
    this.dropCaps();
    const mode = this.modeAfter();
    this.settle();
    const { kernel } = this.sb;
    const file = via instanceof FuseFile ? via : null;
    let valid = FATTR.SIZE | FATTR.LOCKOWNER | (this.dropsRights ? FATTR.KILL_SUIDGID : 0);
    if (mode !== undefined) valid |= FATTR.MODE;
    if (this.keepsWrites) valid |= FATTR.MTIME | FATTR.CTIME;
    const owner = this.sb.lockOwner(this.sb.conn.talk!.task);
    this.change(valid, (w) => {
      w.at(16).u64(size).u64(owner);
      if (this.keepsWrites) this.putTimes(w, 0n, kernel.realtime(), kernel.realtime());
      if (mode !== undefined) w.at(68).u32((this.mode & S_IFMT) | mode);
    }, file, () => {
      this.contentChanged();
      const smaller = size < this.size;
      this.size = size;
      if (smaller) this.pages!.truncate(size);
      this.ownTimes = false;
    });
  }
  override allocate(mode: number, offset: number, length: number, via?: OpenFile): void {
    if (mode & ~0x13) fail(EOPNOTSUPP);
    const { fh } = via as FuseFile;
    this.losePrivileges();
    this.settle();
    this.optional<void>({
      op: OP.FALLOCATE,
      body: new StructWriter(32).u64(fh).u64(offset).u64(length).u32(mode).bytes,
      take: () => {
        this.contentChanged();
        this.noteChange();
        if (!(mode & 1)) this.size = Math.max(this.size, offset + length);
        if (mode & 0x12) this.pages!.drop(Math.floor(offset / PAGE_SIZE), Math.ceil((offset + length) / PAGE_SIZE));
      },
    });
  }

  // ---- names

  /** A new name for something: the answer says what it is. */
  private make(op: number, body: Uint8Array): FuseInode {
    return this.need({
      op,
      body,
      reply: ENTRY_SIZE,
      take: (r, q) => {
        this.namesChanged();
        const e = readEntry(r);
        return e.node === 0n ? fail(EIO) : this.sb.enter(e, q);
      },
    });
  }
  namesChanged(): void {
    this.noteChange();
    this.listing = null;
  }
  private get umask(): number {
    return this.sb.conn.talk!.task.fs.umask;
  }
  private masked(mode: number): number {
    return this.sb.conn.can(CAN.DONT_MASK) ? mode : mode & ~this.umask;
  }
  override lookup(name: ByteString): Inode | null {
    return this.sb.look(this, name)?.inode ?? null;
  }
  override create(name: ByteString, mode: number, _owner: Owner, rdev: number, opening?: number): Inode {
    const { conn } = this.sb;
    if (opening !== undefined && isReg(mode) && !conn.lacks(OP.CREATE)) {
      const made = this.makeOpen(OP.CREATE, name, mode, opening);
      if (made) return made;
    }
    return this.make(OP.MKNOD, withNames(16, (w) => w.u32(this.masked(mode)).u32(rdev).u32(this.umask), name));
  }
  /** Make a file and open it at once. Null when the program cannot. */
  private makeOpen(op: number, name: ByteString, mode: number, flags: number): FuseInode | null {
    const { sb } = this;
    const sent = (flags & ~(O_NOCTTY | O_CLOEXEC)) | LARGE;
    const kill = flags & O_TRUNC && this.dropsRights && sb.conn.can(CAN.ATOMIC_O_TRUNC) ? 1 : 0;
    const made = this.need<{ inode: FuseInode; handle: Handle } | null>({
      op,
      body: withNames(16, (w) => w.u32(sent).u32(this.masked(mode)).u32(this.umask).u32(kill), name),
      reply: ENTRY_SIZE + OPEN_SIZE,
      take: (r, q) => {
        const e = readEntry(r);
        if (!isReg(e.attributes.mode)) fail(EIO);
        if (op === OP.CREATE) this.namesChanged();
        const inode = sb.enter(e, q);
        return { inode, handle: this.handleFrom(OP.RELEASE, inode.node, r.big(), r.u32(), q) };
      },
      failed: (errno) => (errno === ENOSYS ? null : fail(errno)),
    });
    if (!made) return null;
    sb.handOver(made.inode, made.handle);
    return made.inode;
  }
  override tmpfile(mode: number, _owner: Owner, opening = O_RDWR): Inode {
    if (this.sb.conn.lacks(OP.TMPFILE)) fail(EOPNOTSUPP);
    const made = this.makeOpen(OP.TMPFILE, '/', S_IFREG | (mode & MODE_BITS), opening) ?? fail(EOPNOTSUPP);
    made.deleted = made.nlink === 0;
    return made;
  }
  override mkdir(name: ByteString, mode: number): Inode {
    const made = this.make(OP.MKDIR, withNames(8, (w) => w.u32(this.masked(mode & MODE_BITS)).u32(this.umask), name));
    return isDir(made.mode) ? made : fail(EIO);
  }
  override symlink(name: ByteString, target: ByteString): Inode {
    return this.make(OP.SYMLINK, withNames(0, noFields, name, target));
  }
  override link(name: ByteString, target: Inode): void {
    const file = target as FuseInode;
    this.make(OP.LINK, withNames(8, (w) => w.u64(file.node), name));
    file.deleted = false;
  }
  /** One of its names is gone. */
  private lostName(): void {
    this.noteChange();
    if (isDir(this.mode)) this.nlink = 0;
    else if (this.nlink > 0) this.nlink--;
    if (this.nlink === 0) this.deleted = true;
  }
  private removeName(op: number, name: ByteString, target: FuseInode): void {
    this.need<void>({
      op,
      body: withNames(0, noFields, name),
      take: () => {
        this.namesChanged();
        target.lostName();
      },
      failed: (errno) => this.doubt(errno, name),
    });
  }
  /** After these it is not clear what the name means now. */
  private doubt(errno: number, name: ByteString): never {
    if (errno === EINTR || errno === ENOENT) for (const d of this.names) this.sb.expire(d, name);
    return fail(errno);
  }
  override unlink(name: ByteString, target: Inode): void {
    this.removeName(OP.UNLINK, name, target as FuseInode);
  }
  override rmdir(name: ByteString, target: Inode): void {
    this.removeName(OP.RMDIR, name, target as FuseInode);
  }
  override rename(name: ByteString, source: Inode, newDir: Inode, newName: ByteString, replaced: Inode | null, exchange: boolean, onlyNew = false): void {
    const to = newDir as FuseInode;
    const flags = (exchange ? RENAME_EXCHANGE : 0) | (onlyNew ? RENAME_NOREPLACE : 0);
    const plain = flags === 0;
    const body = plain ? withNames(8, (w) => w.u64(to.node), name, newName) : withNames(16, (w) => w.u64(to.node).u32(flags), name, newName);
    this.optional<void>({
      op: plain ? OP.RENAME : OP.RENAME2,
      body,
      take: () => {
        this.namesChanged();
        to.namesChanged();
        to.missing.delete(newName);
        (source as FuseInode).noteChange();
        if (exchange) (replaced as FuseInode).noteChange();
        else (replaced as FuseInode | null)?.lostName();
      },
    }, EINVAL);
  }
  override readlink(): ByteString {
    if (this.linkText !== null) return this.linkText;
    return this.need({
      op: OP.READLINK,
      reply: [0, 4096],
      take: (r) => {
        const text = fromBytes(r.raw(r.left));
        if (this.sb.conn.can(CAN.CACHE_SYMLINKS)) this.linkText = text;
        return text;
      },
    });
  }
  /** The program says that something changed. */
  invalidate(): void {
    this.noteChange();
    this.capless = false;
    this.linkText = null;
    this.listing = null;
    forgetAcl(this);
  }

  /** For code that wants all names at once. Positions count entries. */
  override iterate(cookie: number, emit: DirEmit): void {
    const handle = this.openHandle(OP.OPENDIR, O_RDONLY);
    const all = [];
    for (let at = 0n; ; ) {
      const some = this.need({ op: OP.READDIR, body: this.sb.readBody(handle.fh, at, 65536, 0, LARGE), reply: [0, 65536], take: (r) => readList(r.raw(r.left)) });
      if (some.length === 0) break;
      all.push(...some);
      at = some.at(-1)!.next;
    }
    const real = all.filter((e) => e.name !== '.' && e.name !== '..');
    for (let i = cookie - 2; i < real.length; i++) if (!emit(real[i]!.name, real[i]!.ino, real[i]!.type, i + 3)) return;
  }

  // ---- extended attributes

  override getXattr(name: ByteString, room = MOST_XATTR): Uint8Array {
    return this.xattrs(OP.GETXATTR, room, name);
  }
  private xattrs(op: number, room: number, ...names: ByteString[]): Uint8Array {
    const size = Math.min(room, MOST_XATTR);
    return this.optional({
      op,
      body: withNames(8, (w) => w.u32(size), ...names),
      reply: size === 0 ? 8 : [0, size],
      take: (r) => (size === 0 ? new Uint8Array(Math.min(r.u32(), MOST_XATTR)) : r.raw(r.left)),
    });
  }
  override setXattr(name: ByteString, value: Uint8Array, flags: number): void {
    if (value.length > MOST_XATTR) fail(E2BIG);
    const more = this.sb.conn.can(CAN.SETXATTR_EXT);
    this.optional<void>({
      op: OP.SETXATTR,
      body: withNames(more ? 16 : 8, (w) => w.u32(value.length).u32(flags), name),
      data: value,
      take: () => {
        this.noteChange();
        this.capless = false;
        forgetAcl(this);
      },
    });
  }
  override removeXattr(name: ByteString): void {
    this.optional<void>({
      op: OP.REMOVEXATTR,
      body: withNames(0, noFields, name),
      take: () => {
        this.noteChange();
        forgetAcl(this);
      },
    });
  }
  override listXattr(room = MOST_XATTR): ByteString[] {
    return fromBytes(this.xattrs(OP.LISTXATTR, room)).split('\0').filter((s) => s !== '');
  }
  override xattrListLength(): number {
    return this.xattrs(OP.LISTXATTR, 0).length;
  }

  // ---- who may do what

  override permission(task: TaskContext, mask: number): boolean | null {
    const { sb } = this;
    if (!sb.serves(task as Task)) return false;
    if (sb.checksOwners) {
      this.refresh();
      return null;
    }
    if (!(mask & 1) || !isReg(this.mode)) return true;
    this.refresh();
    return (this.mode & 0o111) !== 0;
  }
  override mayAccess(task: TaskContext, mask: number): boolean | null {
    const { sb } = this;
    if (!sb.serves(task as Task)) return false;
    if (sb.checksOwners) return null;
    if (mask & 1 && isReg(this.mode)) this.refresh();
    if (sb.conn.lacks(OP.ACCESS)) return true;
    this.need<void>({ op: OP.ACCESS, body: new StructWriter(8).u32(mask).bytes, failed: (errno) => (errno === ENOSYS ? undefined : fail(errno)) });
    return true;
  }

  // ---- opening

  /** Close it again unless an open file takes it over. */
  private handleFrom(close: number, node: bigint, fh: bigint, flags: number, q: Request): Handle {
    const handle: Handle = { fh, flags, known: true, taken: false };
    q.atEnd(() => {
      if (!handle.taken) this.sb.conn.post<void>({ op: close, node, body: new StructWriter(24).u64(fh).bytes });
    });
    return handle;
  }
  /** `aside` is for the kernel itself: that is no reason to look at the content again. */
  openHandle(op: number, flags: number, aside = false): Handle {
    const { conn } = this.sb;
    const unknown: Handle = { fh: 0n, flags: 0, known: false, taken: false };
    if (conn.lacks(op)) return { ...unknown, flags: op === OP.OPENDIR ? FOPEN.KEEP_CACHE | FOPEN.CACHE_DIR : FOPEN.KEEP_CACHE };
    return this.need<Handle>({
      op,
      body: new StructWriter(8).u32(flags).bytes,
      reply: OPEN_SIZE,
      take: (r, q) => {
        const handle = this.handleFrom(op === OP.OPEN ? OP.RELEASE : OP.RELEASEDIR, this.node, r.big(), r.u32(), q);
        if (aside) return handle;
        if (op === OP.OPENDIR) {
          if (!(handle.flags & FOPEN.KEEP_CACHE)) this.listing = null;
        } else if (!(handle.flags & (FOPEN.KEEP_CACHE | FOPEN.DIRECT_IO))) {
          this.pages!.writeOut();
          this.contentChanged();
          this.pages!.drop();
        }
        if (flags & O_TRUNC) {
          this.noteChange();
          this.contentChanged();
          this.pages!.truncate(0);
          this.size = 0;
        }
        return handle;
      },
      failed: (errno) => (errno === ENOSYS ? unknown : fail(errno)),
    });
  }
  override open(task: TaskContext, path: Path, flags: number): OpenFile | null {
    const { sb } = this;
    const asDir = isDir(this.mode);
    if (!asDir && !isReg(this.mode)) return null;
    if (!sb.serves(task as Task)) fail(EACCES);
    const sent = sentFlags(flags);
    if (asDir) this.names.add(path.dentry as DentryNode);
    if (asDir) return new FuseDirectory(this, path, flags & ~O_TRUNC, this.openHandle(OP.OPENDIR, sent & ~O_TRUNC));
    let handle = sb.takeOver(this);
    if (!handle) {
      const whole = sb.conn.can(CAN.ATOMIC_O_TRUNC);
      handle = this.openHandle(OP.OPEN, whole ? sent : sent & ~O_TRUNC);
      if (flags & O_TRUNC) {
        if (whole) this.dropCaps();
        else this.resize(0);
      }
    }
    return new FuseFile(this, path, flags & ~O_TRUNC, handle);
  }
  override attributeCall(request: number, room: number, input: Uint8Array = NOTHING): Uint8Array {
    const { conn } = this.sb;
    const asDir = isDir(this.mode);
    const handle = this.openHandle(asDir ? OP.OPENDIR : OP.OPEN, 0, true);
    const done = (): void => {
      conn.talk!.once(`closes ${handle.fh}`, () => {
        handle.taken = true;
        const body = new StructWriter(24).u64(handle.fh).bytes;
        if (handle.known) conn.post<void>({ op: asDir ? OP.RELEASEDIR : OP.RELEASE, node: this.node, body });
        return null;
      });
    };
    try {
      const { data } = askControl(this, handle.fh, asDir ? IOCTL_DIR : 0, request, 0, input, room);
      done();
      return data;
    } catch (e) {
      if (e instanceof Errno) done();
      throw e;
    }
  }
  /** An open file for requests that nobody in particular makes. */
  anyFile(writing: boolean): FuseFile | null {
    for (const f of this.files) {
      const mode = f.flags & O_ACCMODE;
      if (writing ? mode !== O_RDONLY : mode !== O_WRONLY || this.keepsWrites) return f;
    }
    return null;
  }

  // ---- content

  /** Keep content that arrived. Pages that are here already are newer. */
  private keep(offset: number, { data, version }: Arrived, size: number): void {
    if (version < this.content) return;
    const { pages, sb } = this;
    const { u8 } = sb.kernel.phys;
    const full = this.keepsWrites ? size : data.length;
    for (let at = 0; at < full; at += PAGE_SIZE) {
      const index = (offset + at) / PAGE_SIZE;
      if (pages!.has(index)) continue;
      u8.set(data.subarray(at, at + PAGE_SIZE), pages!.fresh(index) * PAGE_SIZE);
    }
    const end = offset + data.length;
    // It ends earlier than we thought.
    if (full === size || end >= this.size) return;
    this.size = end;
    this.noteChange();
  }
  /** Ask for pages. They stay here when they come. */
  askPages(file: FuseFile, from: number, to: number): Ask<Arrived> {
    const [offset, size] = [from * PAGE_SIZE, (to - from) * PAGE_SIZE];
    return {
      op: OP.READ,
      node: this.node,
      body: this.sb.readBody(file.fh, offset, size, 0, file.sent),
      reply: [0, size],
      take: (r, { version }) => {
        const got = { data: r.raw(r.left), version };
        this.staleAtime = true;
        this.keep(offset, got, size);
        return got;
      },
    };
  }
  /** Get pages in the background as far as they are not on their way. Returns the request for the first one. */
  fetch(file: FuseFile, from: number, to: number, asker: Asker): Request<Arrived> | null {
    const { loading, pages, sb } = this;
    const end = Math.min(to, Math.ceil(this.size / PAGE_SIZE));
    const here = (i: number): boolean => pages!.has(i) || loading.has(i);
    let first: Request<Arrived> | null = loading.get(from) ?? null;
    for (let i = from; i < end; ) {
      if (here(i)) {
        i++;
        continue;
      }
      const start = i;
      while (i < end && i - start < sb.pagesPerRead && !here(i)) i++;
      const last = i;
      this.pin();
      const r: Request<Arrived> = sb.conn.post(this.askPages(file, start, last), (q) => {
        for (let k = start; k < last; k++) if (loading.get(k) === q) loading.delete(k);
        this.unpin();
      }, asker);
      if (r.state !== 'done') for (let k = start; k < last; k++) loading.set(k, r);
      if (start === from) first = r;
    }
    return first;
  }
  /** For page faults and the like. */
  override readPage(index: number, dst: Uint8Array, order = 0): void {
    const { talk } = this.sb.conn;
    if (this.bad || !talk) fail(EIO);
    if (index * PAGE_SIZE >= this.size) return void dst.fill(0);
    const key = `page ${this.node} ${index}`;
    for (let tries = 0; ; tries++) {
      const came = talk.recall(key) as PageComes | null;
      if (!came) {
        const r = this.loading.get(index) ?? this.askAround(index, order);
        throw r ? new AnswerNeeded(new PageComes(key, this, index, r)) : new Errno(EIO);
      }
      if (came.errno !== 0) fail(EIO);
      const { value, ask } = came.request;
      // Somebody changed it in the meantime, so it did not stay in the cache.
      if (value.version < this.content && tries < 3) continue;
      const part = value.data.subarray(index * PAGE_SIZE - offsetOf(ask)).subarray(0, PAGE_SIZE);
      dst.set(part);
      return void dst.fill(0, part.length);
    }
  }
  /** Get nothing but this page. */
  askPage(index: number, t: Task): Request<Arrived> | null {
    const file = this.anyFile(false);
    return file && this.fetch(file, index, index + 1, this.sb.conn.nameOf(t));
  }
  /** Get a page and its neighbours for a mapping. Returns the request for the page. */
  private askAround(index: number, order: number): Request<Arrived> | null {
    const { conn, pagesAhead } = this.sb;
    const file = this.anyFile(false) ?? fail(EIO);
    this.waitForWrites();
    const { task } = conn.talk!;
    if (order === RANDOM || pagesAhead === 0) return this.askPage(index, task);
    const near = order === SEQUENTIAL;
    const from = near || this.pages!.has(index - 1) ? index : Math.max(0, index - (pagesAhead >> 1));
    const end = from + pagesAhead;
    const mark = from + Math.floor(near ? pagesAhead / 2 : (pagesAhead * 3) / 4);
    if (mark > index) this.mark(mark, end);
    this.fetch(file, from, end, conn.nameOf(task));
    return this.loading.get(index) ?? null;
  }
  /** Who gets to the page `index` through a mapping needs what comes from `next` on. */
  private mark(index: number, next: number): void {
    if (next * PAGE_SIZE < this.size) (this.pages!.marks ??= new Map()).set(index, next);
  }
  override passMark(index: number): void {
    const { pages, sb } = this;
    const next = pages!.marks!.get(index)!;
    pages!.marks!.delete(index);
    const file = this.anyFile(false);
    const task = sb.kernel.currentTask();
    if (!file || !task) return;
    const end = next + sb.pagesAhead;
    this.fetch(file, next, end, sb.conn.nameOf(task));
    this.mark(next, end);
  }

  // ---- content on its way to the program

  /** Neighbours go out as one request, so the first ones wait for the others. */
  override writePage(index: number, src: Uint8Array): void {
    const { run, sb } = this;
    const data = src.slice(0, Math.min(PAGE_SIZE, this.size - index * PAGE_SIZE));
    if (run && run.first + run.pages.length === index && run.pages.length < sb.pagesPerWrite) return void run.pages.push(data);
    this.endRun();
    this.run = { first: index, pages: [data] };
    this.pin();
    sb.kernel.defer(() => {
      this.endRun();
      this.unpin();
    });
  }
  private endRun(): void {
    const { run } = this;
    if (!run) return;
    this.run = null;
    const file = this.anyFile(true);
    if (!file) return void (this.writeError ||= EIO);
    const data = new Uint8Array(run.pages.reduce((n, p) => n + p.length, 0));
    run.pages.forEach((p, i) => data.set(p, i * PAGE_SIZE));
    this.writing++;
    this.pin();
    this.sb.conn.post<number>({
      op: OP.WRITE, node: this.node, body: this.sb.writeBody(file.fh, run.first * PAGE_SIZE, data.length, 1, 0), data, reply: 8, take: (r) => r.u32(),
    }, (q) => {
      if (q.errno !== 0 || q.value < data.length) this.writeError ||= q.errno === ENOSPC ? ENOSPC : EIO;
      this.noteChange();
      this.writeEnds();
      this.unpin();
    });
  }
  /** The program has new content. Pages that are complete stay here as well. */
  wrote(at: number, data: Uint8Array, keep: boolean): void {
    this.noteChange();
    this.contentChanged();
    const { pages } = this;
    const { phys } = this.sb.kernel;
    for (let done = 0; done < data.length; ) {
      const pos = at + done;
      const within = pos % PAGE_SIZE;
      const n = Math.min(data.length - done, PAGE_SIZE - within);
      const index = Math.floor(pos / PAGE_SIZE);
      if (pages!.has(index) || (keep && n === PAGE_SIZE)) {
        const frame = pages!.fresh(index);
        phys.u8.set(data.subarray(done, done + n), frame * PAGE_SIZE + within);
        phys.onWrite?.(frame);
      }
      done += n;
    }
    this.size = Math.max(this.size, at + data.length);
  }
  /** A request with content begins. `writeEnds` belongs to it. */
  writeBegins(): void {
    this.writing++;
  }
  writeEnds(): void {
    if (--this.writing > 0) return;
    for (const fn of this.whenWritten.splice(0)) fn();
    this.written.wakeAll();
  }
  /** Do something as soon as nothing is on its way any more. */
  afterWrites(fn: () => void): void {
    this.endRun();
    if (this.writing === 0) fn();
    else this.whenWritten.push(fn);
  }
  /** The program puts content into the cache. */
  keepStored(offset: number, data: Uint8Array): void {
    const { pages } = this;
    const end = offset + data.length;
    if (end > this.size) this.size = end;
    this.contentChanged();
    const { u8 } = this.sb.kernel.phys;
    for (let at = offset; at < end; ) {
      const index = Math.floor(at / PAGE_SIZE);
      const within = at % PAGE_SIZE;
      const n = Math.min(end - at, PAGE_SIZE - within);
      // A page of which only a part is known would hide the rest.
      if (pages!.has(index) || n === PAGE_SIZE || (within === 0 && at + n >= this.size)) {
        u8.set(data.subarray(at - offset, at - offset + n), pages!.fresh(index) * PAGE_SIZE + within);
      }
      at += n;
    }
  }
  /** What the cache has from a position on, without gaps. */
  stored(offset: number, length: number): Uint8Array {
    const { pages } = this;
    const { phys } = this.sb.kernel;
    const out = new Uint8Array(Math.max(0, Math.min(length, this.size - offset)));
    let done = 0;
    while (done < out.length) {
      const at = offset + done;
      const frame = pages!.peek(Math.floor(at / PAGE_SIZE));
      if (frame === undefined) break;
      const part = phys.page(frame).subarray(at % PAGE_SIZE, (at % PAGE_SIZE) + out.length - done);
      out.set(part, done);
      done += part.length;
    }
    return out.subarray(0, done);
  }
  *writesDone(t: Task): Blocking<void> {
    this.endRun();
    while (this.writing > 0) if ((yield* t.sleep(this.written, { killable: true })) === 'signal') return;
  }
  get hasWrites(): boolean {
    return this.writing > 0 || this.run !== null;
  }
  private waitForWrites(): void {
    if (!this.hasWrites) return;
    const done = new WritesDone(this);
    if (!this.sb.conn.talk?.recall(done.key)) throw new AnswerNeeded(done);
  }
  /** Tells once that something was lost. */
  takeError(): number {
    const e = this.writeError;
    this.writeError = 0;
    return e;
  }
  /** Everything that was written has to be with the program. */
  settle(): void {
    if (!this.pages) return;
    this.sb.conn.talk?.once(`settle ${this.node}`, () => {
      this.pages!.writeOut();
      this.waitForWrites();
      return null;
    });
    this.sendTimes();
  }
  /** Tell the program about times that this side made. */
  sendTimes(): void {
    if (!this.ownTimes) return;
    const file = this.anyFile(true);
    this.change(FATTR.MTIME | FATTR.CTIME, (w) => this.putTimes(w, 0n, this.mtime, this.ctime), file, () => (this.ownTimes = false));
  }
  override sync(dataOnly: boolean): void {
    const file = this.anyFile(true) ?? this.anyFile(false);
    if (file) file.sync(dataOnly);
  }
  override extents = undefined;
}
