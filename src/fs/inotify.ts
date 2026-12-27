/** File system events for programs, see inotify(7). */
import type { TaskContext } from '../kernel/context.ts';
import { EAGAIN, EFAULT, EINVAL, EMFILE, ENOSPC, ENOTTY, fail, RESTART_IF_ALLOWED } from '../kernel/errno.ts';
import type { IoBuf } from '../kernel/iobuf.ts';
import type { Kernel } from '../kernel/kernel.ts';
import { POLLIN, POLLRDNORM, WaitQueue } from '../kernel/wait.ts';
import type { Blocking, Maybe } from '../kernel/wait.ts';
import type { ByteString } from '../lib/bytes.ts';
import { StructWriter } from '../lib/struct.ts';
import { AnonFile } from './anon.ts';
import type { DentryNode } from './dentry.ts';
import { FIONREAD } from './pipe.ts';
import { ENTRY_EVENTS, FAN_DELETE_SELF, FAN_OPEN_EXEC, FAN_MOVE_SELF, FAN_RENAME, FanotifyMarks } from './fanotify.ts';
import type { MountNode } from './mount.ts';
import { isDir } from './vfs.ts';
import type { Inode, OpenFile } from './vfs.ts';

export const IN_ACCESS = 0x1;
export const IN_MODIFY = 0x2;
export const IN_ATTRIB = 0x4;
export const IN_CLOSE_WRITE = 0x8;
export const IN_CLOSE_NOWRITE = 0x10;
export const IN_OPEN = 0x20;
export const IN_MOVED_FROM = 0x40;
export const IN_MOVED_TO = 0x80;
export const IN_CREATE = 0x100;
export const IN_DELETE = 0x200;
export const IN_DELETE_SELF = 0x400;
export const IN_MOVE_SELF = 0x800;
export const IN_UNMOUNT = 0x2000;
export const IN_Q_OVERFLOW = 0x4000;
export const IN_IGNORED = 0x8000;
export const IN_ONLYDIR = 0x1000000;
export const IN_DONT_FOLLOW = 0x2000000;
export const IN_EXCL_UNLINK = 0x4000000;
export const IN_MASK_CREATE = 0x10000000;
export const IN_MASK_ADD = 0x20000000;
export const IN_ISDIR = 0x40000000;
export const IN_ONESHOT = 0x80000000;
export const IN_ALL_EVENTS = 0xfff;
/** Not for programs: a rename that stays in its directory. */
export const IN_SAME_DIR = 0x100000;
/** The low bits of an event mean the same in inotify(7) and fanotify(7), which knows one more: a program was started. */
const SHARED_EVENTS = 0x1fff;
const IN_CLOSE = IN_CLOSE_WRITE | IN_CLOSE_NOWRITE;
/** What somebody did with a file, whatever its name is. */
const USE_EVENTS = IN_ACCESS | IN_MODIFY | IN_ATTRIB | IN_OPEN | IN_CLOSE;

/** Who gets the events of a watch. */
interface Listener {
  queue(wd: number, mask: number, cookie: number, name: ByteString): void;
  /** For listeners that look closer than the mask of the watch. */
  wants?(mask: number): boolean;
  forget(w: Watch, tell: boolean): void;
}
interface Watch {
  readonly wd: number;
  readonly instance: Listener;
  readonly inode: Inode;
  mask: number;
}

const watchList = Symbol('inotify watches');

/** What an event says about the name it happened under. */
interface Named {
  readonly name: ByteString;
  readonly parent: { inode: Inode } | null;
  readonly inode: Inode;
  readonly gone?: boolean;
}

/** Passes what happens in the file tree to those who watch. */
export class Notifier {
  private lastCookie = 0;
  /** Watches and marks in the whole system. Nothing is done while there are none. */
  total = 0;
  /** The marks of fanotify(7). */
  readonly marks: FanotifyMarks;
  readonly perUser = new Map<number, { instances: number; watches: number }>();

  constructor(kernel: Kernel) {
    this.marks = new FanotifyMarks(kernel);
    this.marks.onCount = (by) => void (this.total += by);
  }

  newCookie(): number {
    return (this.lastCookie = (this.lastCookie + 1) >>> 0);
  }

  watches(inode: Inode): Watch[] | undefined {
    return inode.attached.get(watchList) as Watch[] | undefined;
  }

  /**
   * Something happened to the file behind a name: its own watchers and those of
   * its directory hear about it. `mount` is given when an open file did it.
   */
  event(d: Named, mask: number, mount: MountNode | null = null): void {
    if (this.total === 0) return;
    const behind = mask & USE_EVENTS ? d.inode.behind : null;
    if (behind) {
      const last = (mask & IN_CLOSE) !== 0;
      if (last) this.report(d, mask, mount);
      this.event(behind.dentry as DentryNode, mask, behind.mount as MountNode);
      if (last) return;
    }
    this.report(d, mask, mount);
  }
  private report(d: Named, mask: number, mount: MountNode | null): void {
    if (this.marks.count > 0) {
      this.marks.happened({
        mask: mask & SHARED_EVENTS, inode: d.inode, dir: d.parent?.inode ?? null, name: d.name, path: mount && { mount, dentry: d as DentryNode },
      });
    }
    const isEntry = (mask & (IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO)) !== 0;
    const dir = isDir(d.inode.mode) ? IN_ISDIR : 0;
    if (d.parent) this.tell(d.parent.inode, mask | dir, 0, d.name, d.gone === true);
    if (!isEntry) this.tell(d.inode, mask | dir, 0, '', false);
  }
  /** Only for watchers of the file itself. */
  inodeEvent(inode: Inode, mask: number): void {
    if (this.total === 0) return;
    this.toMarks(mask & SHARED_EVENTS, inode, null, '');
    this.tell(inode, mask | (isDir(inode.mode) ? IN_ISDIR : 0), 0, '', false);
  }
  nameEvent(dir: DentryNode, name: ByteString, inode: Inode, mask: number, cookie: number): void {
    if (this.total === 0) return;
    this.toMarks(mask & ENTRY_EVENTS, inode, dir.inode, name);
    this.tell(dir.inode, mask | (isDir(inode.mode) ? IN_ISDIR : 0), cookie, name, false);
  }
  /** A name is about to change. The two halves follow as events of their own. */
  renamed(dir: DentryNode, name: ByteString, newDir: DentryNode, newName: ByteString, inode: Inode): void {
    if (this.marks.count > 0) this.marks.happened({ mask: FAN_RENAME, inode, dir: dir.inode, name, path: null, newDir: newDir.inode, newName });
  }
  moved(inode: Inode): void {
    if (this.total === 0) return;
    this.toMarks(FAN_MOVE_SELF, inode, null, '');
    this.tell(inode, IN_MOVE_SELF, 0, '', false);
  }
  private toMarks(mask: number, inode: Inode, dir: Inode | null, name: ByteString): void {
    if (this.marks.count > 0 && mask !== 0) this.marks.happened({ mask, inode, dir, name, path: null });
  }
  /** Only watchers hold on to this file. */
  unused(inode: Inode): void {
    if (inode.removed) {
      if (inode.departed) return;
      inode.departed = true;
      this.toMarks(FAN_DELETE_SELF, inode, null, '');
      this.marks.forget(inode, 'inode');
      this.lost(inode, IN_DELETE_SELF);
    } else if (!inode.pinned && !inode.sb.type.nodev) {
      // It leaves memory, and marks that do not hold it go with it.
      this.marks.forget(inode, 'inode');
    }
  }

  private tell(inode: Inode, mask: number, cookie: number, name: ByteString, unlinked: boolean): void {
    const list = this.watches(inode);
    if (!list) return;
    for (const w of [...list]) {
      if ((w.mask & mask & IN_ALL_EVENTS) === 0) continue;
      if (unlinked && w.mask & IN_EXCL_UNLINK) continue;
      if (w.instance.wants?.(mask) === false) continue;
      w.instance.queue(w.wd, mask & ~(IN_SAME_DIR | FAN_OPEN_EXEC), cookie, name);
      if (w.mask & IN_ONESHOT) w.instance.forget(w, true);
    }
  }

  attach(w: Watch): void {
    const { inode } = w;
    let list = this.watches(inode);
    if (!list) {
      inode.attached.set(watchList, (list = []));
      inode.watchPins++;
      inode.pin();
    }
    list.push(w);
    this.total++;
  }
  detach(w: Watch): void {
    const { inode } = w;
    const list = this.watches(inode);
    const i = list?.indexOf(w) ?? -1;
    if (i < 0) return;
    list!.splice(i, 1);
    this.total--;
    if (list!.length === 0) {
      inode.attached.delete(watchList);
      inode.watchPins--;
      inode.unpin();
    }
  }
  // ---- F_NOTIFY

  readonly notices = new Set<DirectoryNotice>();
  /** Sends the signal of a directory notice. */
  onNotice: ((file: OpenFile, fd: number) => void) | null = null;
  directoryNotice(file: OpenFile, fd: number, bits: number, table: unknown): void {
    const have = [...this.notices].find((n) => n.table === table && n.fd === fd);
    let mask = 0;
    for (const [bit, events] of DN_EVENTS) if (bits & bit) mask |= events;
    if (mask === 0) {
      have?.forget(have.watch);
      return;
    }
    if (!(bits & DN_MULTISHOT)) mask |= IN_ONESHOT;
    if (have) have.watch.mask |= mask;
    else this.notices.add(new DirectoryNotice(this, file, fd, table, mask));
  }
  /** A descriptor was closed. */
  descriptorClosed(fd: number, table: unknown): void {
    for (const n of [...this.notices]) if (n.fd === fd && n.table === table) n.forget(n.watch);
  }

  /** The file is gone, or its filesystem was unmounted. */
  lost(inode: Inode, why: number): void {
    for (const w of [...(this.watches(inode) ?? [])]) {
      if (why === IN_UNMOUNT || w.mask & why) w.instance.queue(w.wd, why, 0, '');
      w.instance.forget(w, true);
    }
  }
}

/** Directory change notification of fcntl(F_NOTIFY): a signal per event. */
class DirectoryNotice implements Listener {
  private readonly file: OpenFile;
  readonly table: unknown;
  readonly fd: number;
  private readonly notifier: Notifier;
  watch: Watch;
  constructor(notifier: Notifier, file: OpenFile, fd: number, table: unknown, mask: number) {
    this.notifier = notifier;
    this.file = file;
    this.fd = fd;
    this.table = table;
    this.watch = { wd: 0, instance: this, inode: file.inode, mask };
    notifier.attach(this.watch);
  }
  wants(mask: number): boolean {
    const what = this.watch.mask;
    if ((mask & (IN_MOVED_FROM | IN_MOVED_TO)) === 0) return true;
    // One signal for a new name in the same directory. Otherwise a file has come or gone.
    if (mask & IN_SAME_DIR) return (what & DN_RENAME_BIT) !== 0 && (mask & IN_MOVED_TO) !== 0;
    return (what & (mask & IN_MOVED_TO ? IN_CREATE : IN_DELETE)) !== 0;
  }
  queue(_wd: number, mask: number): void {
    if (mask & (IN_IGNORED | IN_UNMOUNT)) return;
    this.notifier.onNotice?.(this.file, this.fd);
  }
  forget(w: Watch): void {
    this.notifier.detach(w);
    this.notifier.notices.delete(this);
  }
}
/** Marks a watch that wants renames, apart from files that come and go. */
const DN_RENAME_BIT = 0x1000000;
/** DN_* bits and the events they stand for. */
const DN_EVENTS: [number, number][] = [
  [1, IN_ACCESS], [2, IN_MODIFY], [4, IN_CREATE | IN_MOVED_TO], [8, IN_DELETE | IN_MOVED_FROM], [16, IN_MOVED_TO | DN_RENAME_BIT], [32, IN_ATTRIB],
];
const DN_MULTISHOT = 0x80000000;

interface Event {
  next: Event | null;
  wd: number;
  mask: number;
  cookie: number;
  name: ByteString;
}

/** The descriptor of inotify_init(2). */
export class InotifyFile extends AnonFile {
  private readonly kernel: Kernel;
  private readonly watches = new Map<number, Watch>();
  private lastWd = 0;
  // Link the events so that reading one never moves the rest of a burst.
  private first: Event | null = null;
  private last: Event | null = null;
  private readonly maxQueued: number;
  private overflowed = false;
  private queued = 0;
  private queuedBytes = 0;
  private record: StructWriter | null = null;
  private readonly waiting = new WaitQueue();
  private readonly user: { instances: number; watches: number };

  constructor(kernel: Kernel, uid: number, flags: number) {
    super(kernel.filesystems.anonInode, 'inotify', flags);
    this.kernel = kernel;
    this.maxQueued = kernel.settings.maxQueuedEvents;
    const { perUser } = kernel.files.notifier;
    let user = perUser.get(uid);
    if (!user) perUser.set(uid, (user = { instances: 0, watches: 0 }));
    this.user = user;
    if (user.instances >= kernel.settings.maxUserInstances) {
      user.instances++; // release() takes it back
      this.drop();
      fail(EMFILE);
    }
    user.instances++;
  }

  addWatch(inode: Inode, mask: number): number {
    if ((mask & IN_ALL_EVENTS) === 0 || (mask & IN_MASK_ADD && mask & IN_MASK_CREATE)) fail(EINVAL);
    const notifier = this.kernel.files.notifier;
    const have = notifier.watches(inode)?.find((w) => w.instance === this);
    const keep = mask & (IN_ALL_EVENTS | IN_EXCL_UNLINK | IN_ONESHOT);
    if (have) {
      if (mask & IN_MASK_CREATE) fail(17);
      have.mask = mask & IN_MASK_ADD ? have.mask | keep : keep;
      return have.wd;
    }
    if (this.user.watches >= this.kernel.settings.maxUserWatches) fail(ENOSPC);
    const w: Watch = { wd: ++this.lastWd, instance: this, inode, mask: keep };
    this.watches.set(w.wd, w);
    this.user.watches++;
    notifier.attach(w);
    return w.wd;
  }
  removeWatch(wd: number): void {
    const w = this.watches.get(wd) ?? fail(EINVAL);
    this.forget(w, true);
  }
  forget(w: Watch, tell: boolean): void {
    if (!this.watches.delete(w.wd)) return;
    this.user.watches--;
    this.kernel.files.notifier.detach(w);
    if (tell) this.queue(w.wd, IN_IGNORED, 0, '');
  }

  queue(wd: number, mask: number, cookie: number, name: ByteString): void {
    const last = this.last;
    let e: Event;
    // Linux checks capacity before merging and keeps at most one overflow record in the queue.
    if (this.queued >= this.maxQueued) {
      if (this.overflowed) return;
      this.overflowed = true;
      e = { wd: -1, mask: IN_Q_OVERFLOW, cookie: 0, name: '', next: null };
    } else {
      // The move cookie is not part of inotify's event comparison.
      if (last && last.wd === wd && last.mask === mask && last.name === name && !(mask & IN_IGNORED)) return;
      e = { wd, mask, cookie, name, next: null };
    }
    if (last) last.next = e;
    else this.first = e;
    this.last = e;
    this.queued++;
    this.queuedBytes += InotifyFile.size(e);
    this.waiting.wakeAll(POLLIN | POLLRDNORM);
  }

  private static size(e: Event): number {
    return 16 + (e.name === '' ? 0 : Math.ceil((e.name.length + 1) / 16) * 16);
  }

  override read(task: TaskContext, buf: IoBuf, _at: number, nonBlocking: boolean): Maybe<number> {
    if (this.first) return this.give(buf);
    if (nonBlocking || this.nonBlocking) return fail(EAGAIN);
    return this.waitAndGive(task, buf);
  }
  private *waitAndGive(task: TaskContext, buf: IoBuf): Blocking<number> {
    while (!this.first) if ((yield* task.sleep(this.waiting)) === 'signal') return -RESTART_IF_ALLOWED;
    return this.give(buf);
  }
  private give(buf: IoBuf): number {
    let done = 0;
    while (this.first) {
      const e = this.first;
      const size = InotifyFile.size(e);
      if (buf.left < size) {
        if (done === 0) fail(EINVAL);
        break;
      }
      this.first = e.next;
      if (!this.first) this.last = null;
      if (e.mask === IN_Q_OVERFLOW) this.overflowed = false;
      this.queued--;
      this.queuedBytes -= size;
      // IoBuf copies the bytes. Clear the padding left by a longer name before reuse.
      if (!this.record || this.record.bytes.length < size) this.record = new StructWriter(size);
      const w = this.record.at(0).u32(e.wd).u32(e.mask).u32(e.cookie).u32(size - 16).str(e.name, size - 16);
      w.bytes.fill(0, 16 + e.name.length, size);
      if (buf.put(w.bytes.length === size ? w.bytes : w.bytes.subarray(0, size)) < size) fail(EFAULT);
      done += size;
    }
    return done;
  }
  override poll(): number {
    return this.first ? POLLIN | POLLRDNORM : 0;
  }
  override announces(): boolean {
    return true;
  }
  override pollQueues(): readonly WaitQueue[] {
    return [this.waiting];
  }
  override ioctl(task: TaskContext, request: number, arg: number): number {
    if (request !== FIONREAD) return fail(ENOTTY);
    task.mem.writeU32(arg, this.queuedBytes);
    return 0;
  }
  override fdInfo(): string {
    let out = '';
    for (const w of this.watches.values()) {
      out += `inotify wd:${w.wd.toString(16)} ino:${w.inode.ino.toString(16)} sdev:${w.inode.sb.dev.toString(16)} mask:${(w.mask >>> 0).toString(16)} ignored_mask:0 \n`;
    }
    return out;
  }
  protected override release(): void {
    for (const w of [...this.watches.values()]) this.forget(w, false);
    this.user.instances--;
  }
}
