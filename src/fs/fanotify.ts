/**
 * File system events for whole mounts and filesystems, and with a say in what
 * happens, see fanotify(7).
 *
 * A group is what fanotify_init(2) returns. It has marks on files, mounts and
 * filesystems. What happens is collected per group, equal events in the queue
 * become one, and a question (a permission event) holds the thread that asks
 * until the listener has answered.
 */
import type { TaskContext } from '../kernel/context.ts';
import {
  EAGAIN, EBADF, EINTR, EINVAL, EMFILE, ENOENT, ENOSPC, ENOTTY, EPERM, Errno, ESRCH, fail, RESTART_IF_ALLOWED,
} from '../kernel/errno.ts';
import type { IoBuf } from '../kernel/iobuf.ts';
import type { Kernel } from '../kernel/kernel.ts';
import type { Pid } from '../kernel/pid.ts';
import { PidFile } from '../kernel/pidfd.ts';
import type { Task } from '../kernel/task.ts';
import { POLLIN, POLLRDNORM, WaitQueue } from '../kernel/wait.ts';
import type { Blocking, Maybe } from '../kernel/wait.ts';
import type { ByteString } from '../lib/bytes.ts';
import { StructReader, StructWriter } from '../lib/struct.ts';
import { AnonFile } from './anon.ts';
import type { DentryNode } from './dentry.ts';
import { PathRef } from './mount.ts';
import type { MountNamespace, MountNode } from './mount.ts';
import { FIONREAD } from './pipe.ts';
import { isDir, isReg, O_CLOEXEC, O_LARGEFILE, O_NONBLOCK, O_RDWR } from './vfs.ts';
import type { FileHandle, Inode, SuperBlock } from './vfs.ts';

export const FAN_ACCESS = 0x1;
export const FAN_MODIFY = 0x2;
export const FAN_ATTRIB = 0x4;
export const FAN_CLOSE_WRITE = 0x8;
export const FAN_CLOSE_NOWRITE = 0x10;
export const FAN_OPEN = 0x20;
export const FAN_MOVED_FROM = 0x40;
export const FAN_MOVED_TO = 0x80;
export const FAN_CREATE = 0x100;
export const FAN_DELETE = 0x200;
export const FAN_DELETE_SELF = 0x400;
export const FAN_MOVE_SELF = 0x800;
export const FAN_OPEN_EXEC = 0x1000;
export const FAN_Q_OVERFLOW = 0x4000;
export const FAN_FS_ERROR = 0x8000;
export const FAN_OPEN_PERM = 0x10000;
export const FAN_ACCESS_PERM = 0x20000;
export const FAN_OPEN_EXEC_PERM = 0x40000;
export const FAN_PRE_ACCESS = 0x100000;
export const FAN_MNT_ATTACH = 0x1000000;
export const FAN_MNT_DETACH = 0x2000000;
export const FAN_EVENT_ON_CHILD = 0x8000000;
export const FAN_RENAME = 0x10000000;
export const FAN_ONDIR = 0x40000000;

/** Events that wait for an answer. */
export const QUESTIONS = FAN_OPEN_PERM | FAN_ACCESS_PERM | FAN_OPEN_EXEC_PERM | FAN_PRE_ACCESS;
/** Events about a name in a directory. */
export const ENTRY_EVENTS = FAN_CREATE | FAN_DELETE | FAN_MOVED_FROM | FAN_MOVED_TO | FAN_RENAME;
/** Events that only know the file, not the way to it. */
export const INODE_EVENTS = ENTRY_EVENTS | FAN_ATTRIB | FAN_DELETE_SELF | FAN_MOVE_SELF;
export const MOUNT_EVENTS = FAN_MNT_ATTACH | FAN_MNT_DETACH;
/** Events that come with an open file, for groups that want descriptors. */
export const PATH_EVENTS = FAN_ACCESS | FAN_MODIFY | FAN_CLOSE_WRITE | FAN_CLOSE_NOWRITE | FAN_OPEN | FAN_OPEN_EXEC;

// Flags of fanotify_init(2).
export const FAN_CLOEXEC = 0x1;
export const FAN_NONBLOCK = 0x2;
export const FAN_CLASS_CONTENT = 0x4;
export const FAN_CLASS_PRE_CONTENT = 0x8;
export const FAN_UNLIMITED_QUEUE = 0x10;
export const FAN_UNLIMITED_MARKS = 0x20;
export const FAN_ENABLE_AUDIT = 0x40;
export const FAN_REPORT_PIDFD = 0x80;
export const FAN_REPORT_TID = 0x100;
export const FAN_REPORT_FID = 0x200;
export const FAN_REPORT_DIR_FID = 0x400;
export const FAN_REPORT_NAME = 0x800;
export const FAN_REPORT_TARGET_FID = 0x1000;
export const FAN_REPORT_FD_ERROR = 0x2000;
export const FAN_REPORT_MNT = 0x4000;
const FID_MODE = FAN_REPORT_FID | FAN_REPORT_DIR_FID;

// Flags of fanotify_mark(2) that stay with the mark.
export const FAN_MARK_IGNORED_SURV_MODIFY = 0x40;
export const FAN_MARK_EVICTABLE = 0x200;
export const FAN_MARK_IGNORE = 0x400;

const FAN_ALLOW = 1;
const FAN_DENY = 2;
const FAN_AUDIT = 0x10;
const FAN_INFO = 0x20;
/** Errors a listener may let a call fail with: EPERM EIO EAGAIN EBUSY ETXTBSY ENOSPC EDQUOT. */
const REFUSALS = [1, 5, 11, 16, 26, 28, 122];

const METADATA_SIZE = 24;
const INFO_FID = 1;
const INFO_DFID_NAME = 2;
const INFO_DFID = 3;
const INFO_PIDFD = 4;
const INFO_ERROR = 5;
const INFO_RANGE = 6;
const INFO_MNT = 7;
const INFO_OLD_DFID_NAME = 10;
const INFO_NEW_DFID_NAME = 12;
/** How far back the queue is searched for an equal event. */
const MERGE_DEPTH = 128;

export type MarkKind = 'inode' | 'mount' | 'filesystem' | 'namespace';
export type MarkTarget = Inode | MountNode | SuperBlock | MountNamespace;

export interface Mark {
  readonly group: FanotifyGroup;
  readonly kind: MarkKind;
  readonly on: MarkTarget;
  mask: number;
  ignore: number;
  /** FAN_MARK_IGNORED_SURV_MODIFY, FAN_MARK_EVICTABLE and FAN_MARK_IGNORE. */
  flags: number;
}

/** What happened, before it is known who hears about it. */
export interface Happening {
  mask: number;
  inode: Inode;
  /** The directory of the name it happened under. */
  dir: Inode | null;
  name: ByteString;
  /** Set when it happened through an open file. */
  path: { mount: MountNode; dentry: DentryNode } | null;
  /** FAN_RENAME: the second name. */
  newDir?: Inode;
  newName?: ByteString;
  range?: { offset: number; count: number };
}

/** Enough to name a file after it is gone. */
interface FileId {
  readonly fsid: readonly [number, number];
  readonly handle: FileHandle;
}
const sameFile = (a: FileId | null, b: FileId | null): boolean =>
  a === b ||
  (a !== null && b !== null && a.fsid[0] === b.fsid[0] && a.fsid[1] === b.fsid[1] && a.handle.type === b.handle.type &&
    a.handle.bytes.length === b.handle.bytes.length && a.handle.bytes.every((x, i) => x === b.handle.bytes[i]));

const fsids = new WeakMap<SuperBlock, readonly [number, number]>();
export function fsidOf(sb: SuperBlock): readonly [number, number] {
  let id = fsids.get(sb);
  if (!id) fsids.set(sb, (id = sb.statfs().id));
  return id;
}
const NO_HANDLE: FileHandle = { type: 0xff, bytes: new Uint8Array(0) };
const idOf = (inode: Inode): FileId => ({ fsid: fsidOf(inode.sb), handle: inode.handle(true) ?? NO_HANDLE });

interface FanEvent {
  prev: FanEvent | null;
  next: FanEvent | null;
  mask: number;
  /** Who did it. */
  pid: Pid | null;
  onDir: boolean;
  path: PathRef | null;
  dir: FileId | null;
  name: ByteString | null;
  newDir: FileId | null;
  newName: ByteString;
  object: FileId | null;
  range: { offset: number; count: number } | null;
  /** FAN_FS_ERROR */
  error: { fsid: readonly [number, number]; errno: number; count: number } | null;
  mount: number;
  question: Question | null;
}
interface Question {
  /** What the listener said: 0 to go on, or an error. */
  answer: number | null;
  /** The descriptor that stands for the question, once the listener has read it. */
  fd: number;
  readonly answered: WaitQueue;
}
const blank = (mask: number, pid: Pid | null): FanEvent => ({
  prev: null, next: null, mask, pid, onDir: false, path: null, dir: null, name: null,
  newDir: null, newName: '', object: null, range: null, error: null, mount: 0, question: null,
});

const markList = Symbol('fanotify marks');

/** All marks of all groups, and the way from an event to the groups that want it. */
export class FanotifyMarks {
  private readonly kernel: Kernel;
  /** Marks in the whole system. */
  count = 0;
  /** Marks that ask for permission. While there are none nobody has to look. */
  asking = 0;
  readonly perUser = new Map<number, { groups: number; marks: number }>();
  readonly groups = new Set<FanotifyGroup>();
  /** Told when `count` changes. */
  onCount: (by: number) => void = () => {};

  constructor(kernel: Kernel) {
    this.kernel = kernel;
  }

  private readonly elsewhere = new Map<MarkTarget, Mark[]>();
  private readonly none: readonly Mark[] = [];

  on(target: MarkTarget, kind: MarkKind): readonly Mark[] {
    if (kind === 'inode') return ((target as Inode).attached.get(markList) as Mark[] | undefined) ?? this.none;
    return this.elsewhere.get(target) ?? this.none;
  }
  attach(m: Mark): void {
    this.count++;
    this.onCount(1);
    if (m.mask & QUESTIONS) this.asking++;
    if (m.kind !== 'inode') {
      const list = this.elsewhere.get(m.on);
      if (list) list.push(m);
      else this.elsewhere.set(m.on, [m]);
      return;
    }
    const inode = m.on as Inode;
    const list = inode.attached.get(markList) as Mark[] | undefined;
    if (list) list.push(m);
    else inode.attached.set(markList, [m]);
    if (!(m.flags & FAN_MARK_EVICTABLE)) this.keep(inode);
  }
  /** The mark holds the file in memory. */
  keep(inode: Inode): void {
    inode.watchPins++;
    inode.pin();
  }
  detach(m: Mark): void {
    const list = this.on(m.on, m.kind) as Mark[];
    const i = list.indexOf(m);
    if (i < 0) return;
    list.splice(i, 1);
    this.count--;
    this.onCount(-1);
    if (m.mask & QUESTIONS) this.asking--;
    if (m.kind !== 'inode') {
      if (list.length === 0) this.elsewhere.delete(m.on);
      return;
    }
    const inode = m.on as Inode;
    if (list.length === 0) inode.attached.delete(markList);
    if (m.flags & FAN_MARK_EVICTABLE) return;
    inode.watchPins--;
    inode.unpin();
  }
  setMask(m: Mark, mask: number): void {
    this.asking += (mask & QUESTIONS ? 1 : 0) - (m.mask & QUESTIONS ? 1 : 0);
    m.mask = mask;
  }

  /** A file, mount or filesystem went away. */
  forget(target: MarkTarget, kind: MarkKind): void {
    for (const m of [...this.on(target, kind)]) m.group.removeMark(m);
  }
  /** Everything that belongs to a filesystem that is unmounted. */
  forgetFilesystem(sb: SuperBlock): void {
    this.forget(sb, 'filesystem');
    for (const g of this.groups) for (const m of [...g.marks.values()]) if (m.kind === 'inode' && (m.on as Inode).sb === sb) g.removeMark(m);
  }

  // -------------------------------------------------------------------------
  // Who wants to know
  // -------------------------------------------------------------------------

  /** The groups that want an event, with the part of it they want. */
  private interested(h: Happening): Map<FanotifyGroup, { want: number; ignore: number; from: number }> {
    const found = new Map<FanotifyGroup, { want: number; ignore: number; from: number }>();
    const onDir = isDir(h.inode.mode);
    const entry = (h.mask & ENTRY_EVENTS) !== 0;
    /** `child`: the mark is on the directory above the file. `side`: which end of a rename it sees. */
    const look = (marks: readonly Mark[], child: boolean, side: number): void => {
      for (const m of marks) {
        const watches = !child || (m.mask & FAN_EVENT_ON_CHILD) !== 0;
        const own = (m.flags & FAN_MARK_IGNORE) !== 0;
        // The older kind of ignore mask follows the mask of the mark, the newer one stands for itself.
        const ignores = own ? !child || (m.ignore & FAN_EVENT_ON_CHILD) !== 0 : watches;
        if (h.mask & FAN_MODIFY && m.ignore !== 0 && !(m.flags & FAN_MARK_IGNORED_SURV_MODIFY) && (watches || ignores)) m.ignore = 0;
        let v = found.get(m.group);
        if (!v) found.set(m.group, (v = { want: 0, ignore: 0, from: 0 }));
        if (watches && (!onDir || m.mask & FAN_ONDIR)) {
          v.want |= m.mask;
          if (m.mask & FAN_RENAME) v.from |= side;
        }
        if (ignores && (!own || !onDir || m.ignore & FAN_ONDIR)) v.ignore |= m.ignore;
      }
    };
    if (entry) {
      if (h.dir) look(this.on(h.dir, 'inode'), false, 1);
      if (h.newDir) look(this.on(h.newDir, 'inode'), false, 2);
    } else {
      look(this.on(h.inode, 'inode'), false, 0);
      if (h.dir) look(this.on(h.dir, 'inode'), true, 0);
    }
    if (h.path) look(this.on(h.path.mount, 'mount'), false, 0);
    look(this.on(h.inode.sb, 'filesystem'), false, 3);
    return found;
  }

  /** Tell everyone who watches. */
  happened(h: Happening): void {
    for (const [group, v] of this.interested(h)) {
      const mask = h.mask & v.want & ~v.ignore;
      if (mask !== 0) group.add(h, mask, v.from, this.kernel.currentTask());
    }
  }

  /** Ask everyone who guards the file. Null when nobody does. Pipes and devices are never asked about. */
  ask(t: Task, h: Happening): Blocking<void> | null {
    if (!isReg(h.inode.mode) && !isDir(h.inode.mode)) return null;
    const groups = [...this.interested(h)].filter(([, v]) => h.mask & v.want & ~v.ignore).map(([g]) => g);
    if (groups.length === 0) return null;
    // Those who provide the content come before those who inspect it.
    groups.sort((a, b) => b.level - a.level);
    return (function* () {
      for (const group of groups) {
        const answer = yield* group.ask(t, h);
        if (answer !== 0) fail(answer);
      }
    })();
  }
  /** Someone fills this file in as it is used, so it may be written to while it runs. */
  providesContent(h: Happening): boolean {
    for (const v of this.interested(h).values()) if (v.want & (FAN_PRE_ACCESS | FAN_ACCESS_PERM)) return true;
    return false;
  }

  mountChanged(ns: MountNamespace, m: MountNode, what: number): void {
    for (const mark of this.on(ns, 'namespace')) if (mark.mask & what) mark.group.addMount(m, what, this.kernel.currentTask());
  }
  failed(sb: SuperBlock, errno: number, inode: Inode | null): void {
    for (const m of this.on(sb, 'filesystem')) if (m.mask & FAN_FS_ERROR) m.group.addError(sb, errno, inode);
  }
}

/** The descriptor of fanotify_init(2). */
export class FanotifyGroup extends AnonFile {
  private readonly kernel: Kernel;
  private readonly all: FanotifyMarks;
  /** As given to fanotify_init(2). */
  readonly settings: number;
  private readonly eventFlags: number;
  /** Made without CAP_SYS_ADMIN: sees less. */
  readonly restricted: boolean;
  readonly marks = new Map<MarkTarget, Mark>();
  private readonly user: { groups: number; marks: number };
  private readonly most: number;
  // Read from the front, merge from the back and withdraw questions anywhere.
  private first: FanEvent | null = null;
  private last: FanEvent | null = null;
  private queued = 0;
  private record?: StructWriter;
  private overflowed = false;
  /** Questions the listener has read and not yet answered. */
  private readonly open = new Set<FanEvent>();
  private readonly waiting = new WaitQueue();
  private closed = false;

  constructor(kernel: Kernel, uid: number, settings: number, eventFlags: number, restricted: boolean) {
    super(kernel.filesystems.anonInode, '[fanotify]', O_RDWR | (settings & FAN_NONBLOCK ? O_NONBLOCK : 0));
    this.kernel = kernel;
    this.all = kernel.files.notifier.marks;
    this.settings = settings;
    this.eventFlags = eventFlags | O_LARGEFILE;
    this.restricted = restricted;
    this.most = settings & FAN_UNLIMITED_QUEUE ? Infinity : kernel.settings.fanotifyQueuedEvents;
    const { perUser } = this.all;
    let user = perUser.get(uid);
    if (!user) perUser.set(uid, (user = { groups: 0, marks: 0 }));
    this.user = user;
    user.groups++;
    this.all.groups.add(this);
    if (user.groups > kernel.settings.fanotifyUserGroups) {
      this.drop();
      fail(EMFILE);
    }
  }

  get byHandle(): boolean {
    return (this.settings & FID_MODE) !== 0;
  }
  get level(): number {
    return this.settings & (FAN_CLASS_CONTENT | FAN_CLASS_PRE_CONTENT);
  }

  // -------------------------------------------------------------------------
  // Marks
  // -------------------------------------------------------------------------

  addMark(on: MarkTarget, kind: MarkKind, flags: number): Mark {
    if (!(this.settings & FAN_UNLIMITED_MARKS) && this.user.marks >= this.kernel.settings.fanotifyUserMarks) fail(ENOSPC);
    const m: Mark = { group: this, kind, on, mask: 0, ignore: 0, flags };
    this.marks.set(on, m);
    this.user.marks++;
    this.all.attach(m);
    return m;
  }
  /** An evictable mark becomes one that stays. */
  settle(m: Mark): void {
    m.flags &= ~FAN_MARK_EVICTABLE;
    this.all.keep(m.on as Inode);
  }
  setMask(m: Mark, mask: number): void {
    this.all.setMask(m, mask);
  }
  removeMark(m: Mark): void {
    if (!this.marks.delete(m.on)) return;
    this.user.marks--;
    this.all.detach(m);
  }
  flushMarks(kind: MarkKind): void {
    for (const m of [...this.marks.values()]) if (m.kind === kind) this.removeMark(m);
  }

  // -------------------------------------------------------------------------
  // Events
  // -------------------------------------------------------------------------

  private describe(h: Happening, mask: number, from: number, t: Task | null): FanEvent | null {
    const { settings } = this;
    const pid = t ? (settings & FAN_REPORT_TID ? t.pidRef : t.process.pid) : null;
    const e = blank(mask, pid);
    e.onDir = isDir(h.inode.mode);
    if (!this.byHandle) {
      if (!h.path) return null;
      e.path = new PathRef(h.path.mount, h.path.dentry);
      return e;
    }
    if (e.onDir) e.mask |= FAN_ONDIR;
    const withDir = (settings & FAN_REPORT_DIR_FID) !== 0;
    if (mask & ENTRY_EVENTS) {
      if (!withDir) {
        e.object = idOf(h.dir!);
        return e;
      }
      if (mask & FAN_RENAME) {
        if (from & 1) {
          e.dir = idOf(h.dir!);
          e.name = h.name;
        }
        if (from & 2) {
          e.newDir = idOf(h.newDir!);
          e.newName = h.newName!;
        }
      } else {
        e.dir = idOf(h.dir!);
        e.name = h.name;
      }
      if (settings & FAN_REPORT_TARGET_FID) e.object = idOf(h.inode);
    } else if (e.onDir) {
      if (withDir) {
        e.dir = idOf(h.inode);
        e.name = '.';
      } else {
        e.object = idOf(h.inode);
      }
    } else {
      if (withDir && h.dir) {
        e.dir = idOf(h.dir);
        e.name = h.name;
      }
      if (settings & FAN_REPORT_FID) e.object = idOf(h.inode);
      if (!e.dir && !e.object) return null;
    }
    if (!(settings & FAN_REPORT_NAME)) e.name = null;
    return e;
  }

  add(h: Happening, mask: number, from: number, t: Task | null): void {
    const e = this.describe(h, mask, from, t);
    if (e) this.push(e);
  }
  addMount(m: MountNode, what: number, t: Task | null): void {
    const e = blank(what, t ? t.process.pid : null);
    e.mount = m.uniqueId;
    this.push(e);
  }
  addError(sb: SuperBlock, errno: number, inode: Inode | null): void {
    // One event per filesystem is kept: the first error, and how many there were.
    const fsid = fsidOf(sb);
    for (let have = this.first; have; have = have.next) {
      const { error } = have;
      if (error && error.fsid[0] === fsid[0] && error.fsid[1] === fsid[1]) {
        error.count++;
        return;
      }
    }
    const e = blank(FAN_FS_ERROR, null);
    e.error = { fsid, errno, count: 1 };
    e.object = inode ? idOf(inode) : null;
    this.push(e);
  }

  private static same(a: FanEvent, b: FanEvent): boolean {
    if (a.pid !== b.pid || a.onDir !== b.onDir || a.mount !== 0 || a.question || a.error) return false;
    if ((a.mask ^ b.mask) & (FAN_RENAME | FAN_Q_OVERFLOW)) return false;
    if (a.path || b.path) return a.path?.dentry === b.path?.dentry && a.path?.mount === b.path?.mount;
    return a.name === b.name && a.newName === b.newName && sameFile(a.dir, b.dir) && sameFile(a.newDir, b.newDir) && sameFile(a.object, b.object);
  }
  private push(e: FanEvent): boolean {
    if (!e.question && !e.error) {
      let left = MERGE_DEPTH;
      for (let have = this.last; have && left-- > 0; have = have.prev) {
        if (!FanotifyGroup.same(have, e)) continue;
        have.mask |= e.mask;
        e.path?.release();
        return true;
      }
    }
    if (this.queued >= this.most) {
      e.path?.release();
      if (!this.overflowed) {
        this.overflowed = true;
        this.append(blank(FAN_Q_OVERFLOW, null));
      }
      this.waiting.wakeAll(POLLIN | POLLRDNORM);
      return false;
    }
    this.append(e);
    this.waiting.wakeAll(POLLIN | POLLRDNORM);
    return true;
  }

  private append(e: FanEvent): void {
    e.prev = this.last;
    if (this.last) this.last.next = e;
    else this.first = e;
    this.last = e;
    this.queued++;
  }
  private unlink(e: FanEvent): void {
    if (e.prev) e.prev.next = e.next;
    else this.first = e.next;
    if (e.next) e.next.prev = e.prev;
    else this.last = e.prev;
    e.prev = e.next = null;
    this.queued--;
  }

  /** Wait for the listener's answer: 0 or an error. */
  *ask(t: Task, h: Happening): Blocking<number> {
    if (this.closed) return 0;
    const e = this.describe(h, h.mask, 0, t);
    if (!e) return 0;
    e.range = h.range ?? null;
    const q: Question = (e.question = { answer: null, fd: -1, answered: new WaitQueue() });
    // Nobody is held up because the listener is slow to read.
    if (!this.push(e)) return 0;
    while (q.answer === null) {
      // Handlers have to wait for the answer, only the end of the process does not.
      const why = yield* t.sleep(q.answered, { killable: true });
      if (why !== 'signal' || q.answer !== null) continue;
      this.withdraw(e);
      return EINTR;
    }
    return q.answer;
  }
  private withdraw(e: FanEvent): void {
    if (this.open.delete(e)) return;
    this.unlink(e);
    e.path?.release();
  }
  private static decide(e: FanEvent, answer: number): void {
    e.question!.answer = answer;
    e.question!.answered.wakeAll();
  }

  // -------------------------------------------------------------------------
  // Reading and answering
  // -------------------------------------------------------------------------

  /** Measure before opening descriptors, then write the same layout into one buffer. */
  private layout(e: FanEvent, w?: StructWriter, pidfd = -1): number {
    let total = METADATA_SIZE;
    const file = (type: number, id: FileId | null, fsid: readonly [number, number], name: ByteString | null): void => {
      const handle = id?.handle ?? NO_HANDLE;
      const { length } = handle.bytes;
      const size = Math.ceil((20 + length + (name === null ? 0 : name.length + 1)) / 4) * 4;
      total += size;
      if (!w) return;
      w.u8(type).u8(0).u16(size).u32(fsid[0]).u32(fsid[1]).u32(length).u32(handle.type).raw(handle.bytes);
      if (name !== null) w.str(name, name.length);
      // Clear the terminator and padding left by the previous record.
      w.bytes.fill(0, w.pos, total);
      w.at(total);
    };
    if (e.error) {
      total += 12;
      w?.u8(INFO_ERROR).u8(0).u16(12).u32(e.error.errno).u32(e.error.count);
      file(INFO_FID, e.object, e.error.fsid, null);
    } else {
      if (e.mask & FAN_RENAME) {
        if (e.dir) file(INFO_OLD_DFID_NAME, e.dir, e.dir.fsid, e.name);
        if (e.newDir) file(INFO_NEW_DFID_NAME, e.newDir, e.newDir.fsid, e.newName);
      } else if (e.dir) {
        const alone = !(this.settings & FAN_REPORT_FID) && !(e.mask & (ENTRY_EVENTS | FAN_ONDIR));
        file(e.name !== null ? INFO_DFID_NAME : alone ? INFO_FID : INFO_DFID, e.dir, e.dir.fsid, e.name);
      }
      if (e.object) file(INFO_FID, e.object, e.object.fsid, null);
    }
    if (e.range) {
      total += 24;
      w?.u8(INFO_RANGE).u8(0).u16(24).u32(0).u64(e.range.offset).u64(e.range.count);
    }
    if (e.mount) {
      total += 16;
      w?.u8(INFO_MNT).u8(0).u16(16).u32(0).u64(e.mount);
    }
    if (this.settings & FAN_REPORT_PIDFD) {
      total += 8;
      w?.u8(INFO_PIDFD).u8(0).u16(8).u32(pidfd);
    }
    return total;
  }

  override read(task: TaskContext, buf: IoBuf, _at: number, nonBlocking: boolean): Maybe<number> {
    if (this.first) return this.give(task as Task, buf);
    if (nonBlocking || this.nonBlocking) return fail(EAGAIN);
    return this.waitAndGive(task as Task, buf);
  }
  private *waitAndGive(t: Task, buf: IoBuf): Blocking<number> {
    while (!this.first) if ((yield* t.sleep(this.waiting)) === 'signal') return -RESTART_IF_ALLOWED;
    return this.give(t, buf);
  }
  private give(t: Task, buf: IoBuf): number {
    let done = 0;
    while (this.first) {
      const e = this.first;
      const size = this.layout(e);
      if (buf.left < size) {
        if (done === 0) fail(EINVAL);
        break;
      }
      this.unlink(e);
      if (e.mask & FAN_Q_OVERFLOW) this.overflowed = false;
      try {
        this.giveOne(t, buf, e, size);
      } catch (error) {
        if (e.question) FanotifyGroup.decide(e, EPERM);
        if (!(error instanceof Errno)) throw error;
        // What was given already counts, the event is lost.
        if (done > 0) break;
        throw error;
      } finally {
        e.path?.release();
      }
      done += size;
    }
    return done;
  }
  private giveOne(t: Task, buf: IoBuf, e: FanEvent, size: number): void {
    const withErrors = (this.settings & FAN_REPORT_FD_ERROR) !== 0;
    let fd = withErrors ? -EBADF : -1;
    let pidfd = -1;
    try {
      if (e.path) {
        try {
          fd = t.files.install(this.kernel.files.openQuietly(t, e.path, this.eventFlags & ~O_CLOEXEC), (this.eventFlags & O_CLOEXEC) !== 0);
        } catch (error) {
          if (!withErrors || !(error instanceof Errno)) throw error;
          fd = -error.errno;
        }
      }
      const own = e.pid !== null && e.pid.process === t.process;
      const visible = e.pid !== null && (!this.restricted || own);
      const pid = visible ? Math.max(0, e.pid!.in(t.pidRef.ns)) : 0;
      if (this.settings & FAN_REPORT_PIDFD) pidfd = this.pidfdFor(t, e.pid, pid);
      if (!this.record || this.record.bytes.length < size) this.record = new StructWriter(size);
      const w = this.record.at(0).u32(size).u8(3).u8(0).u16(METADATA_SIZE).u64(e.mask >>> 0).u32(fd).u32(pid);
      this.layout(e, w, pidfd);
      if (buf.put(w.bytes.length === size ? w.bytes : w.bytes.subarray(0, size)) < size) fail(14);
    } catch (error) {
      if (fd >= 0) t.files.close(fd);
      if (pidfd >= 0) t.files.close(pidfd);
      throw error;
    }
    if (e.question) {
      e.question.fd = fd;
      this.open.add(e);
    }
  }
  /** FAN_NOPIDFD (-1) when the process is gone, FAN_EPIDFD (-2) when there is no room, or the error itself where wanted. */
  private pidfdFor(t: Task, pid: Pid | null, nr: number): number {
    if (!pid || nr === 0 || pid.process === null) return this.settings & FAN_REPORT_FD_ERROR ? -ESRCH : -1;
    try {
      return t.files.install(new PidFile(t, pid, O_RDWR, false), true);
    } catch (e) {
      if (!(e instanceof Errno)) throw e;
      return this.settings & FAN_REPORT_FD_ERROR ? -e.errno : -2;
    }
  }

  override write(_task: TaskContext, buf: IoBuf): number {
    const total = buf.left;
    if (total < 8) return fail(EINVAL);
    const bytes = new Uint8Array(Math.min(total, 64));
    if (buf.take(bytes) < bytes.length) fail(14);
    const r = new StructReader(bytes);
    const fd = r.i32();
    const response = r.u32();
    let allowed = FAN_ALLOW | FAN_DENY | FAN_INFO;
    if (this.settings & FAN_ENABLE_AUDIT) allowed |= FAN_AUDIT;
    const errno = this.settings & FAN_CLASS_PRE_CONTENT ? response >>> 24 : 0;
    if ((response & (this.settings & FAN_CLASS_PRE_CONTENT ? 0xffffff : 0xffffffff) & ~allowed) !== 0) fail(EINVAL);
    const verdict = response & (FAN_ALLOW | FAN_DENY);
    if (verdict !== FAN_ALLOW && verdict !== FAN_DENY) fail(EINVAL);
    if (errno !== 0 && (verdict !== FAN_DENY || !REFUSALS.includes(errno))) fail(EINVAL);
    let used = 8;
    if (response & FAN_INFO) {
      // struct fanotify_response_info_audit_rule
      if (bytes.length < 24 || r.u8() !== 1 || r.u8() !== 0 || r.u16() !== 16) fail(EINVAL);
      used = 24;
      if (fd === -1) return used;
    }
    if (fd < 0 && !(this.settings & FAN_REPORT_FD_ERROR)) fail(EINVAL);
    const e = [...this.open].find((x) => x.question!.fd === fd) ?? fail(ENOENT);
    this.open.delete(e);
    FanotifyGroup.decide(e, verdict === FAN_ALLOW ? 0 : errno || EPERM);
    return used;
  }

  override poll(): number {
    return this.first ? POLLIN | POLLRDNORM : 0;
  }
  override pollQueues(): readonly WaitQueue[] {
    return [this.waiting];
  }
  override ioctl(task: TaskContext, request: number, arg: number): number {
    if (request !== FIONREAD) return fail(ENOTTY);
    task.mem.writeU32(arg, this.queued * METADATA_SIZE);
    return 0;
  }
  override fdInfo(): string {
    const hex = (n: number): string => (n >>> 0).toString(16);
    let out = `fanotify flags:${hex(this.settings)} event-flags:${hex(this.eventFlags)}\n`;
    const order: MarkKind[] = ['mount', 'filesystem', 'namespace', 'inode'];
    for (const m of [...this.marks.values()].sort((a, b) => order.indexOf(a.kind) - order.indexOf(b.kind))) {
      const rest = `mflags:${hex(m.flags)} mask:${hex(m.mask)} ignored_mask:${hex(m.ignore)}`;
      if (m.kind === 'mount') {
        out += `fanotify mnt_id:${hex((m.on as MountNode).id)} ${rest}\n`;
      } else if (m.kind === 'filesystem') {
        out += `fanotify sdev:${hex((m.on as SuperBlock).dev)} ${rest}\n`;
      } else if (m.kind === 'namespace') {
        out += `fanotify mnt_ns:${(m.on as MountNamespace).inum} ${rest}\n`;
      } else {
        const inode = m.on as Inode;
        const { type, bytes } = inode.handle(true) ?? NO_HANDLE;
        const handle = [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
        out += `fanotify ino:${hex(inode.ino)} sdev:${hex(inode.sb.dev)} ${rest} fhandle-bytes:${hex(bytes.length)} fhandle-type:${hex(type)} f_handle:${handle}\n`;
      }
    }
    return out;
  }

  protected override release(): void {
    this.closed = true;
    for (const m of [...this.marks.values()]) this.removeMark(m);
    for (const e of this.open) FanotifyGroup.decide(e, 0);
    this.open.clear();
    while (this.first) {
      const e = this.first;
      this.unlink(e);
      if (e.question) FanotifyGroup.decide(e, 0);
      e.path?.release();
    }
    this.user.groups--;
    this.all.groups.delete(this);
  }
}
