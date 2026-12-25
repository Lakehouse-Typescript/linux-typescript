import type { OpenFile } from '../fs/vfs.ts';
import { O_PATH } from '../fs/vfs.ts';
import type { FileTable, TaskContext } from './context.ts';
import { EBADF, EBUSY, EINVAL, EMFILE, fail } from './errno.ts';
import type { Blocking } from './wait.ts';

export const RLIMIT_NOFILE = 7;

/** The descriptors of a process, possibly shared between threads or processes (CLONE_FILES). */
export class FdTable implements FileTable {
  private slots: (OpenFile | undefined)[] = [];
  private readonly closeOnExec = new Set<number>();
  /** Numbers that calls wait with, for a file that is not there yet. */
  private readonly promised = new Set<number>();
  /** No free slot below this one. */
  private firstFree = 0;
  users = 1;
  /** Soft RLIMIT_NOFILE of the current caller. */
  limit: () => number = () => 1024;
  /** Runs when a descriptor goes away: POSIX locks, epoll, dnotify. */
  onClose: ((file: OpenFile, fd: number, table: FdTable) => void) | null = null;

  get(fd: number, allowPath = false): OpenFile {
    const f = this.slots[fd];
    if (f === undefined || (!allowPath && f.flags & O_PATH)) return fail(EBADF);
    return f;
  }
  peek(fd: number): OpenFile | undefined {
    return this.slots[fd];
  }
  private free(from: number): number {
    let fd = Math.max(from, this.firstFree);
    while (this.slots[fd] !== undefined || this.promised.has(fd)) fd++;
    if (from <= this.firstFree) this.firstFree = fd;
    return fd;
  }
  /** The next free descriptor, without taking it. Lets callers fail before they create something. */
  reserve(min = 0): number {
    const fd = this.free(min);
    return fd >= this.limit() ? fail(EMFILE) : fd;
  }
  private put(fd: number, file: OpenFile, closeOnExec: boolean): void {
    this.slots[fd] = file;
    if (closeOnExec) this.closeOnExec.add(fd);
    else this.closeOnExec.delete(fd);
  }
  install(file: OpenFile, closeOnExec: boolean, min = 0): number {
    const fd = this.free(min);
    if (fd >= this.limit()) {
      file.drop();
      fail(EMFILE);
    }
    this.put(fd, file, closeOnExec);
    return fd;
  }
  *installLater<T extends OpenFile | number>(work: Blocking<T>, closeOnExec: boolean): Blocking<number> {
    const fd = this.reserve();
    this.promised.add(fd);
    let file: OpenFile | number | null = null;
    try {
      file = yield* work;
    } finally {
      this.promised.delete(fd);
      if (file === null || typeof file === 'number') this.firstFree = Math.min(this.firstFree, fd);
      else this.put(fd, file, closeOnExec);
    }
    return typeof file === 'number' ? file : fd;
  }
  /** dup2: put a file into a certain slot. Takes over the reference if it works. */
  place(fd: number, file: OpenFile, closeOnExec: boolean): void {
    if (this.promised.has(fd)) fail(EBUSY);
    const old = this.slots[fd];
    this.put(fd, file, closeOnExec);
    if (old) this.finish(old, fd);
  }
  close(fd: number): number {
    const f = this.slots[fd];
    if (f === undefined) return fail(EBADF);
    this.slots[fd] = undefined;
    this.closeOnExec.delete(fd);
    if (fd < this.firstFree) this.firstFree = fd;
    this.finish(f, fd);
    return 0;
  }
  private finish(f: OpenFile, fd: number): void {
    this.onClose?.(f, fd, this);
    f.drop();
  }
  getCloseOnExec(fd: number): boolean {
    return this.closeOnExec.has(fd);
  }
  setCloseOnExec(fd: number, on: boolean): void {
    if (this.slots[fd] === undefined) fail(EBADF);
    if (on) this.closeOnExec.add(fd);
    else this.closeOnExec.delete(fd);
  }
  *[Symbol.iterator](): Generator<[number, OpenFile]> {
    for (let fd = 0; fd < this.slots.length; fd++) {
      const f = this.slots[fd];
      if (f !== undefined) yield [fd, f];
    }
  }
  /** One more than the highest descriptor in use. */
  get size(): number {
    let n = this.slots.length;
    while (n > 0 && this.slots[n - 1] === undefined) n--;
    this.slots.length = n;
    return n;
  }
  /** Room before the table has to grow, FDSize in /proc/PID/status. */
  get capacity(): number {
    return Math.max(64, 2 ** Math.ceil(Math.log2(Math.max(1, this.slots.length))));
  }
  closeRange(first: number, last: number, onlyMark: boolean): void {
    if (first > last) fail(EINVAL);
    for (let fd = first; fd <= Math.min(last, this.slots.length - 1); fd++) {
      if (this.slots[fd] === undefined) continue;
      if (onlyMark) this.closeOnExec.add(fd);
      else this.close(fd);
    }
  }
  /**
   * Close descriptors one after the other and let their files say what they have
   * to say to others before the next one. The last use of a file ends when all
   * are closed, the newest first.
   */
  *closeSlowly(t: TaskContext, fds: Iterable<number>, ending = false): Blocking<void> {
    const held: OpenFile[] = [];
    try {
      for (const fd of fds) {
        const f = this.slots[fd];
        if (f === undefined) continue;
        held.push(f.hold());
        const last = f.flushing(t, ending);
        this.close(fd);
        if (last) yield* last;
      }
    } finally {
      for (const f of held.reverse()) f.drop();
    }
  }
  /** An own copy, for fork and unshare. Descriptors from `except` on can be left out. */
  copy(except = Infinity, exceptEnd = Infinity): FdTable {
    const t = new FdTable();
    this.slots.forEach((f, fd) => {
      if (f === undefined || (fd >= except && fd <= exceptEnd)) return;
      t.slots[fd] = f.hold();
      if (this.closeOnExec.has(fd)) t.closeOnExec.add(fd);
    });
    t.onClose = this.onClose;
    return t;
  }
  execClose(): void {
    for (const fd of [...this.closeOnExec]) this.close(fd);
  }
  /** What `execClose` is going to close. */
  get closing(): number[] {
    return [...this.closeOnExec].sort((a, b) => a - b);
  }
  hold(): this {
    this.users++;
    return this;
  }
  drop(): void {
    if (--this.users > 0) return;
    for (let fd = 0; fd < this.slots.length; fd++) if (this.slots[fd] !== undefined) this.close(fd);
  }
}
