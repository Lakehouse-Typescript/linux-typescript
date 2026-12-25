/** Process accounting: a record per process that ends, see acct(2) and acct(5). */
import type { MountNode } from '../fs/mount.ts';
import { writePages } from '../fs/regular.ts';
import { isDir, isReg, O_APPEND, O_LARGEFILE, O_WRONLY } from '../fs/vfs.ts';
import type { OpenFile } from '../fs/vfs.ts';
import type { ByteString } from '../lib/bytes.ts';
import { StructWriter } from '../lib/struct.ts';
import type { UserNamespace } from './cred.ts';
import { EACCES, EINVAL, EISDIR, Errno, fail } from './errno.ts';
import { KernelBuf } from './iobuf.ts';
import type { Kernel } from './kernel.ts';
import type { PidNamespace } from './pid.ts';
import type { Process, Task } from './task.ts';
import type { Maybe } from './wait.ts';
import { after } from './wait.ts';

const VERSION = 3;
/** AHZ */
const TICK = 1e7;

// ac_flag
const AFORK = 1;
const ASU = 2;
const ACORE = 8;
const AXSIG = 16;

/** comp_t: 13 bits, and an exponent to the base of 8 above them. */
export function compact(n: number): number {
  let exponent = 0;
  let rounded = Math.floor(n);
  while (rounded > 0x1fff && exponent < 7) {
    exponent++;
    rounded = Math.round(n / 8 ** exponent);
  }
  return rounded > 0x1fff ? 0xffff : (exponent << 13) | rounded;
}

/** What is only known while the process ends. */
interface Totals {
  flags: number;
  code: number;
  utime: number;
  stime: number;
  /** kB */
  memory: number;
  minorFaults: number;
  majorFaults: number;
}
const NOTHING: Totals = { flags: 0, code: 0, utime: 0, stime: 0, memory: 0, minorFaults: 0, majorFaults: 0 };

/** The file of one pid namespace. */
interface Book {
  file: OpenFile;
  /** Of who opened it: the users are named as seen there. */
  userns: UserNamespace;
  full: boolean;
  nextCheck: number;
}

export class Accounting {
  private readonly kernel: Kernel;
  private readonly books = new Map<PidNamespace, Book>();
  /** Of the process that is ending. */
  private readonly totals = new WeakMap<Process, Totals>();

  constructor(kernel: Kernel) {
    this.kernel = kernel;
  }

  start(t: Task, path: ByteString): Maybe<number> {
    return after(this.kernel.files.open(t, path, O_WRONLY | O_APPEND | O_LARGEFILE, 0), (file) => {
      try {
        if (isDir(file.inode.mode)) fail(EISDIR);
        if (!isReg(file.inode.mode)) fail(EACCES);
        if (!file.inode.pages || file.inode.sb.remote || file.inode.sb.internal) fail(EINVAL);
      } catch (e) {
        file.drop();
        throw e;
      }
      const { ns } = t.pidRef;
      this.stop(t, ns);
      this.books.set(ns, { file, userns: t.cred.userns, full: false, nextCheck: 0 });
      return 0;
    });
  }

  /** The last record is about the process that ends the accounting. */
  stop(t: Task, ns: PidNamespace): void {
    const book = this.books.get(ns);
    if (!book) return;
    this.write(t, ns, book);
    this.books.delete(ns);
    book.file.drop();
  }

  /** Accounting does not keep a filesystem mounted. */
  unmounting(t: Task, m: MountNode): void {
    for (const [ns, { file }] of [...this.books]) if (file.path?.mount === m) this.stop(t, ns);
  }

  /** A thread is on its way out, for some a process with it. */
  ended(t: Task, killed: boolean, last: boolean): void {
    const p = t.process;
    p.accountFlags |= (p.execed ? 0 : AFORK) | (t.usedPrivilege ? ASU : 0) | (p.exitStatus & 0x80 ? ACORE : 0) | (killed ? AXSIG : 0);
    if (!last || this.books.size === 0) return;
    const space = t.space!;
    this.totals.set(p, {
      flags: p.accountFlags,
      code: p.exitStatus,
      utime: p.pastUsage.utime + t.usage.utime,
      stime: p.pastUsage.stime + t.usage.stime,
      memory: space.totalPages * 4,
      minorFaults: p.pastUsage.minorFaults + space.minorFaults,
      majorFaults: p.pastUsage.majorFaults + space.majorFaults,
    });
    for (let ns: PidNamespace | null = p.pid.ns; ns; ns = ns.parent) {
      const book = this.books.get(ns);
      if (book) this.write(t, ns, book);
    }
  }

  private write(t: Task, ns: PidNamespace, book: Book): void {
    if (!this.hasRoom(book)) return;
    const p = t.process;
    const { userns, file: { inode } } = book;
    const totals = this.totals.get(p) ?? NOTHING;
    const lived = this.kernel.now() - p.startTime;
    const w = new StructWriter(64);
    w.u8(totals.flags).u8(VERSION).u16(p.terminal?.dev ?? 0).u32(totals.code);
    w.u32(userns.showUid(t.cred.uid)).u32(userns.showGid(t.cred.gid)).u32(p.pid.in(ns)).u32(p.parent?.pid.in(ns) ?? 0);
    w.u32(Number(this.kernel.realtime() / 1_000_000_000n) - Math.floor(lived / 1e9)).f32(Math.floor(lived / TICK));
    w.u16(compact(totals.utime / TICK)).u16(compact(totals.stime / TICK)).u16(compact(totals.memory)).u16(0).u16(0);
    w.u16(compact(totals.minorFaults)).u16(compact(totals.majorFaults)).u16(0).str(t.comm, 16);
    try {
      writePages(inode, new KernelBuf(w.bytes), inode.size);
      inode.mtime = inode.ctime = this.kernel.realtime();
      inode.markDirty();
    } catch (e) {
      if (!(e instanceof Errno)) throw e;
    }
  }

  /** Accounting pauses while the filesystem is nearly full, see /proc/sys/kernel/acct in proc(5). */
  private hasRoom(book: Book): boolean {
    const [resume, pause, seconds] = this.kernel.settings.acct as [number, number, number];
    const now = this.kernel.now();
    if (now < book.nextCheck) return !book.full;
    const { blocks, available } = book.file.inode.sb.statfs();
    if (book.full && available * 100 >= blocks * resume) {
      book.full = false;
      this.kernel.log(6, 'Process accounting resumed');
    } else if (!book.full && available * 100 <= blocks * pause) {
      book.full = true;
      this.kernel.log(6, 'Process accounting paused');
    }
    book.nextCheck = now + seconds * 1e9;
    return !book.full;
  }
}
