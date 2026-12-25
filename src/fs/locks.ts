/** Advisory locks and leases: flock(2) and fcntl(2) with F_SETLK, F_OFD_SETLK, F_SETLEASE. */
import { CAP_LEASE } from '../kernel/cred.ts';
import { EACCES, EAGAIN, EDEADLK, EINVAL, ENOLCK, fail, RESTART_IF_ALLOWED } from '../kernel/errno.ts';
import type { FdTable } from '../kernel/files.ts';
import type { Kernel } from '../kernel/kernel.ts';
import type { PidNamespace } from '../kernel/pid.ts';
import { SIGIO } from '../kernel/signals.ts';
import type { Task } from '../kernel/task.ts';
import { WaitQueue } from '../kernel/wait.ts';
import type { Blocking, Maybe } from '../kernel/wait.ts';
import { writersOf } from './regular.ts';
import { devMajor, devMinor, isReg, O_NONBLOCK, O_PATH } from './vfs.ts';
import type { Inode, OpenFile } from './vfs.ts';
import { ownerOfFile } from './mount.ts';

export const F_RDLCK = 0;
export const F_WRLCK = 1;
export const F_UNLCK = 2;

export const LOCK_SH = 1;
export const LOCK_EX = 2;
export const LOCK_NB = 4;
export const LOCK_UN = 8;

/** To the end of the file, however long it gets. */
const END = Infinity;

export interface RangeLock {
  /** Descriptor table of a process, or an open file for OFD locks. */
  owner: FdTable | OpenFile;
  /** What it was made through. */
  file: OpenFile;
  write: boolean;
  start: number;
  /** First byte that is not locked any more. */
  end: number;
  pid: number;
  ofd: boolean;
}

interface FlockLock {
  file: OpenFile;
  write: boolean;
  pid: number;
}

interface Lease {
  file: OpenFile;
  write: boolean;
  /** What the holder has to go down to: null for no break in progress. */
  breakTo: number | null;
  deadline: number;
  task: Task;
  signal: number;
}

class InodeLocks {
  ranges: RangeLock[] = [];
  flocks: FlockLock[] = [];
  leases: Lease[] = [];
  /** Woken when a lock goes away. */
  readonly released = new WaitQueue();
  get empty(): boolean {
    return this.ranges.length + this.flocks.length + this.leases.length === 0 && this.released.empty;
  }
}

const locksKey = Symbol('locks');
const hex2 = (v: number): string => v.toString(16).padStart(2, '0');
const usesRanges = Symbol('has taken range locks');

export class FileLocks {
  private readonly kernel: Kernel;
  /** Inodes with locks, for /proc/locks. */
  readonly inodes = new Set<Inode>();
  /** Who waits for which owner, to notice deadlocks. */
  private readonly waits = new Map<FdTable | OpenFile, FdTable | OpenFile>();

  constructor(kernel: Kernel) {
    this.kernel = kernel;
  }

  private of(inode: Inode): InodeLocks {
    let l = inode.attached.get(locksKey) as InodeLocks | undefined;
    if (!l) {
      inode.attached.set(locksKey, (l = new InodeLocks()));
      this.inodes.add(inode);
    }
    return l;
  }
  peek(inode: Inode): InodeLocks | undefined {
    return inode.attached.get(locksKey) as InodeLocks | undefined;
  }
  private tidy(inode: Inode): void {
    if (!this.peek(inode)?.empty) return;
    inode.attached.delete(locksKey);
    this.inodes.delete(inode);
  }

  // ---- byte ranges

  private conflict(l: InodeLocks, want: RangeLock): RangeLock | undefined {
    return l.ranges.find((h) => h.owner !== want.owner && (h.write || want.write) && h.start < want.end && want.start < h.end);
  }

  /** F_GETLK: the lock that would be in the way. */
  test(inode: Inode, want: RangeLock): RangeLock | null {
    const l = this.peek(inode);
    return (l && this.conflict(l, want)) ?? null;
  }

  /** Lock (or with write = null unlock) a range. */
  set(t: Task, inode: Inode, want: RangeLock, unlock: boolean, wait: boolean): Maybe<number> {
    if (unlock) {
      if (this.peek(inode)) this.replace(inode, want, true);
      return 0;
    }
    const l = this.of(inode);
    if (!this.conflict(l, want)) {
      this.replace(inode, want, false);
      return 0;
    }
    if (!wait) return fail(EAGAIN);
    return this.waitFor(t, inode, l, want);
  }
  private *waitFor(t: Task, inode: Inode, l: InodeLocks, want: RangeLock): Blocking<number> {
    try {
      for (let blocker = this.conflict(l, want); blocker; blocker = this.conflict(l, want)) {
        if (!want.ofd) {
          // Following the chain of who waits for whom must not lead back here.
          let at: FdTable | OpenFile | undefined = blocker.owner;
          for (let n = 0; at !== undefined && n < 1000; n++) {
            if (at === want.owner) fail(EDEADLK);
            at = this.waits.get(at);
          }
          this.waits.set(want.owner, blocker.owner);
        }
        if ((yield* t.sleep(l.released)) === 'signal') return -RESTART_IF_ALLOWED;
      }
      this.replace(inode, want, false);
      return 0;
    } finally {
      this.waits.delete(want.owner);
      this.tidy(inode);
    }
  }

  /** Cut the range out of the owner's locks, then add the new one and join equal neighbours. */
  private replace(inode: Inode, want: RangeLock, unlock: boolean): void {
    const l = this.of(inode);
    const others: RangeLock[] = [];
    const mine: RangeLock[] = [];
    for (const h of l.ranges) {
      if (h.owner !== want.owner) {
        others.push(h);
        continue;
      }
      if (h.start < want.start) mine.push({ ...h, end: Math.min(h.end, want.start) });
      if (h.end > want.end) mine.push({ ...h, start: Math.max(h.start, want.end) });
    }
    if (!unlock) {
      mine.push({ ...want });
      if (!want.ofd) (want.owner as unknown as Record<symbol, boolean>)[usesRanges] = true;
    }
    mine.sort((a, b) => a.start - b.start);
    const joined: RangeLock[] = [];
    for (const m of mine) {
      const last = joined[joined.length - 1];
      if (last && last.write === m.write && last.end >= m.start) last.end = Math.max(last.end, m.end);
      else joined.push(m);
    }
    l.ranges = [...others, ...joined];
    l.released.wakeAll();
    this.tidy(inode);
  }

  /** A process closed a descriptor: all its locks on that file go, even those made through another one. */
  closed(file: OpenFile, table: FdTable): void {
    if (file.flags & O_PATH || !(table as unknown as Record<symbol, boolean>)[usesRanges]) return;
    this.dropOwner(file.inode, table);
  }
  private dropOwner(inode: Inode, owner: FdTable | OpenFile): void {
    const l = this.peek(inode);
    if (!l || !l.ranges.some((h) => h.owner === owner)) return;
    l.ranges = l.ranges.filter((h) => h.owner !== owner);
    l.released.wakeAll();
    this.tidy(inode);
  }

  // ---- whole files

  flock(t: Task, file: OpenFile, operation: number): Maybe<number> {
    const what = operation & ~LOCK_NB;
    if (what !== LOCK_SH && what !== LOCK_EX && what !== LOCK_UN) fail(EINVAL);
    const { inode } = file;
    const l = this.of(inode);
    const had = l.flocks.find((h) => h.file === file);
    if (what === LOCK_UN) {
      this.dropFlock(file);
      return 0;
    }
    const write = what === LOCK_EX;
    if (had && had.write === write) return 0;
    // Changing the kind of a lock gives up the old one first.
    if (had) {
      l.flocks.splice(l.flocks.indexOf(had), 1);
      l.released.wakeAll();
    }
    const blocked = (): boolean => l.flocks.some((h) => h.file !== file && (h.write || write));
    const take = (): number => {
      l.flocks.push({ file, write, pid: t.pid });
      return 0;
    };
    if (!blocked()) return take();
    if (operation & LOCK_NB) {
      this.tidy(inode);
      return fail(EAGAIN);
    }
    const self = this;
    return (function* (): Blocking<number> {
      while (blocked()) {
        if ((yield* t.sleep(l.released)) === 'signal') {
          self.tidy(inode);
          return -RESTART_IF_ALLOWED;
        }
      }
      return take();
    })();
  }
  private dropFlock(file: OpenFile): void {
    const l = this.peek(file.inode);
    if (!l) return;
    const i = l.flocks.findIndex((h) => h.file === file);
    if (i >= 0) {
      l.flocks.splice(i, 1);
      l.released.wakeAll();
    }
    this.tidy(file.inode);
  }

  // ---- leases

  getLease(file: OpenFile): number {
    const lease = this.peek(file.inode)?.leases.find((x) => x.file === file);
    if (!lease) return F_UNLCK;
    return lease.breakTo ?? (lease.write ? F_WRLCK : F_RDLCK);
  }
  setLease(t: Task, file: OpenFile, type: number): number {
    const { inode } = file;
    if (!isReg(inode.mode)) fail(EINVAL);
    if (type === F_UNLCK) {
      const l = this.peek(inode);
      const i = l?.leases.findIndex((x) => x.file === file) ?? -1;
      if (i < 0) fail(EAGAIN);
      l!.leases.splice(i, 1);
      l!.released.wakeAll();
      this.tidy(inode);
      return 0;
    }
    if (type !== F_RDLCK && type !== F_WRLCK) fail(EINVAL);
    if (t.cred.fsuid !== ownerOfFile(file).uid && !t.capable(CAP_LEASE)) fail(EACCES);
    // Files without content of their own have no others to count.
    const own = file.writable ? 1 : 0;
    const writers = inode.pages ? writersOf(inode) : own;
    if (type === F_RDLCK && writers > 0) fail(EAGAIN);
    if (type === F_WRLCK && (writers !== own || this.kernel.filesystems.openCount(inode) > 1)) fail(EAGAIN);
    const l = this.of(inode);
    const have = l.leases.find((x) => x.file === file);
    if (have) {
      if (have.breakTo !== null) {
        // Someone waits to read: a read lease is as good as none.
        if (type !== F_RDLCK || have.breakTo !== F_RDLCK) fail(EAGAIN);
        have.breakTo = null;
        l.released.wakeAll();
      }
      have.write = type === F_WRLCK;
      return 0;
    }
    if (l.leases.some((x) => x.write || type === F_WRLCK)) fail(EAGAIN);
    l.leases.push({ file, write: type === F_WRLCK, breakTo: null, deadline: 0, task: t, signal: 0 });
    return 0;
  }

  /** Someone opens or cuts a file that others hold a lease on. Returns null when there is nothing to wait for. */
  breakLeases(t: Task, inode: Inode, write: boolean, flags: number): Blocking<void> | null {
    const l = this.peek(inode);
    if (!l || l.leases.length === 0) return null;
    const inTheWay = (): Lease[] => l.leases.filter((x) => (write || x.write) && !(x.breakTo === F_RDLCK && !write && !x.write));
    if (inTheWay().length === 0) return null;
    for (const lease of inTheWay()) {
      if (lease.breakTo !== null) continue;
      lease.breakTo = write ? F_UNLCK : F_RDLCK;
      lease.deadline = this.kernel.now() + this.kernel.settings.leaseBreakTime * 1e9;
      const signo = lease.file.ownerSignal || SIGIO;
      this.kernel.signals.sendToProcess(lease.task.process, { signo, code: 0x80 });
    }
    if (flags & O_NONBLOCK) fail(EAGAIN);
    const { kernel } = this;
    return (function* (): Blocking<void> {
      for (let rest = inTheWay(); rest.length > 0; rest = inTheWay()) {
        const deadline = Math.min(...rest.map((x) => x.deadline));
        const why = yield* t.sleep(l.released, { deadline });
        if (why === 'signal') fail(RESTART_IF_ALLOWED);
        for (const x of rest) {
          if (kernel.now() < x.deadline) continue;
          // Out of patience.
          if (x.breakTo === F_RDLCK) {
            x.write = false;
            x.breakTo = null;
          } else {
            const i = l.leases.indexOf(x);
            if (i >= 0) l.leases.splice(i, 1);
          }
        }
      }
    })();
  }

  /** The last reference to an open file is gone. */
  fileGone(file: OpenFile): void {
    const l = this.peek(file.inode);
    if (!l) return;
    this.dropFlock(file);
    this.dropOwner(file.inode, file);
    const i = l.leases.findIndex((x) => x.file === file);
    if (i >= 0) {
      l.leases.splice(i, 1);
      l.released.wakeAll();
    }
    this.tidy(file.inode);
  }

  /** Lines as in /proc/locks. `which` picks the holders to list. */
  describe(inode: Inode, which: (lock: { owner?: unknown; file?: OpenFile }) => boolean, ns: PidNamespace, prefix = '', first = 1): string {
    const l = this.peek(inode);
    if (!l) return '';
    const { dev } = inode.sb;
    const where = `${hex2(devMajor(dev))}:${hex2(devMinor(dev))}:${inode.ino}`;
    let out = '';
    let n = first;
    const pidIn = (nr: number): number => this.kernel.initPidns.numbers.get(nr)?.in(ns) ?? 0;
    const line = (kind: string, how: string, write: boolean | null, pid: number, start: number, end: number): void => {
      const mode = write === null ? 'UNLCK' : write ? 'WRITE' : 'READ ';
      out += `${prefix}${n++}: ${kind} ${how} ${mode} ${pid} ${where} ${start} ${end === Infinity ? 'EOF' : end - 1}\n`;
    };
    for (const f of l.flocks) if (which(f)) line('FLOCK ', 'ADVISORY ', f.write, pidIn(f.pid), 0, Infinity);
    for (const r of l.ranges) {
      if (!which(r)) continue;
      if (r.ofd) line('OFDLCK', 'ADVISORY ', r.write, -1, r.start, r.end);
      else if (ns.level === 0 || pidIn(r.pid) > 0) line('POSIX ', 'ADVISORY ', r.write, pidIn(r.pid), r.start, r.end);
    }
    for (const x of l.leases) if (which(x)) line('LEASE ', x.breakTo === null ? 'ACTIVE   ' : 'BREAKING ', x.write, x.task.process.pid.in(ns), 0, Infinity);
    return out;
  }
  /** /proc/locks */
  table(ns: PidNamespace): string {
    let out = '';
    let n = 1;
    for (const inode of this.inodes) {
      const lines = this.describe(inode, () => true, ns, '', n);
      n += lines.split('\n').length - 1;
      out += lines;
    }
    return out;
  }

  static readonly END = END;
  static noLocks(): never {
    return fail(ENOLCK);
  }
}
