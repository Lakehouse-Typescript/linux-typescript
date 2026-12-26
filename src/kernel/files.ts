import type { OpenFile } from '../fs/vfs.ts';
import { O_PATH } from '../fs/vfs.ts';
import type { FileTable, TaskContext } from './context.ts';
import { EBADF, EBUSY, EINVAL, EMFILE, fail } from './errno.ts';
import type { Blocking } from './wait.ts';

export const RLIMIT_NOFILE = 7;

// A single dup3 to a high number should not make fork or exit visit every gap.
const WIDTH = 256;
const FIRST_BLOCK = [0] as const;
type Slots = (OpenFile | undefined)[];

/** The descriptors of a process, possibly shared between threads or processes (CLONE_FILES). */
export class FdTable implements FileTable {
  private readonly low: Slots = [];
  private readonly blocks = [this.low];
  private order: readonly number[] | null = FIRST_BLOCK;
  private room = 64;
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
    const f = this.peek(fd);
    if (f === undefined || (!allowPath && f.flags & O_PATH)) return fail(EBADF);
    return f;
  }
  peek(fd: number): OpenFile | undefined {
    return fd < WIDTH ? this.low[fd] : this.blocks[Math.floor(fd / WIDTH)]?.[fd % WIDTH];
  }
  private free(from: number): number {
    let fd = Math.max(from, this.firstFree);
    while (this.peek(fd) !== undefined || this.promised.has(fd)) fd++;
    if (from <= this.firstFree) this.firstFree = fd;
    return fd;
  }
  /** The next free descriptor, without taking it. Lets callers fail before they create something. */
  reserve(min = 0): number {
    const fd = this.free(min);
    return fd >= this.limit() ? fail(EMFILE) : fd;
  }
  private put(fd: number, file: OpenFile, closeOnExec: boolean): void {
    if (fd < WIDTH) this.low[fd] = file;
    else {
      const index = Math.floor(fd / WIDTH);
      if (!this.blocks[index]) {
        this.blocks[index] = [];
        this.order = null;
      }
      this.blocks[index]![fd % WIDTH] = file;
    }
    if (fd >= this.room) this.room = 2 ** Math.ceil(Math.log2(fd + 1));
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
    const old = this.peek(fd);
    this.put(fd, file, closeOnExec);
    if (old) this.finish(old, fd);
  }
  close(fd: number): number {
    const slots = this.blocks[Math.floor(fd / WIDTH)];
    if (!slots) return fail(EBADF);
    const file = slots[fd % WIDTH];
    if (file === undefined) return fail(EBADF);
    this.remove(slots, fd, file);
    return 0;
  }
  private remove(slots: Slots, fd: number, file: OpenFile): void {
    const at = fd % WIDTH;
    slots[at] = undefined;
    if (at === slots.length - 1) {
      while (slots.length && slots[slots.length - 1] === undefined) slots.pop();
      if (slots.length === 0 && slots !== this.low) {
        delete this.blocks[Math.floor(fd / WIDTH)];
        this.order = null;
      }
    }
    if (this.closeOnExec.size) this.closeOnExec.delete(fd);
    if (fd < this.firstFree) this.firstFree = fd;
    this.finish(file, fd);
  }
  private finish(f: OpenFile, fd: number): void {
    this.onClose?.(f, fd, this);
    f.drop();
  }
  getCloseOnExec(fd: number): boolean {
    return this.closeOnExec.has(fd);
  }
  setCloseOnExec(fd: number, on: boolean): void {
    if (this.peek(fd) === undefined) fail(EBADF);
    if (on) this.closeOnExec.add(fd);
    else this.closeOnExec.delete(fd);
  }
  /** Integer keys come out in descriptor order. Fork can share this list until a block changes. */
  private indexes(): readonly number[] {
    return this.order ??= Object.keys(this.blocks).map(Number);
  }
  *[Symbol.iterator](): Generator<[number, OpenFile]> {
    const indexes = this.indexes();
    for (let b = 0; b < indexes.length; b++) {
      const index = indexes[b]!;
      const slots = this.blocks[index];
      if (!slots) continue;
      for (let i = 0; i < slots.length; i++) {
        const f = slots[i];
        if (f !== undefined) yield [index * WIDTH + i, f];
      }
    }
  }
  /** One more than the highest descriptor in use. */
  get size(): number {
    const indexes = this.indexes();
    const index = indexes[indexes.length - 1]!;
    return index * WIDTH + this.blocks[index]!.length;
  }
  /** FDSize in /proc/PID/status. Closing a file does not shrink it. */
  get capacity(): number {
    return this.room;
  }
  closeRange(first: number, last: number, onlyMark: boolean): void {
    if (first > last) fail(EINVAL);
    if (first >= this.room) return;
    // A request within one block need not enumerate a large table.
    const start = Math.floor(first / WIDTH);
    const indexes = start === Math.floor(last / WIDTH) ? [start] : this.indexes();
    for (const index of indexes) {
      const base = index * WIDTH;
      if (base > last) break;
      if (base + WIDTH <= first) continue;
      const slots = this.blocks[index];
      if (!slots) continue;
      for (let i = Math.max(0, first - base); i < slots.length && base + i <= last; i++) {
        const file = slots[i];
        if (file === undefined) continue;
        if (onlyMark) this.closeOnExec.add(base + i);
        else this.remove(slots, base + i, file);
      }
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
        const f = this.peek(fd);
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
    let end = 0;
    for (const index of this.indexes()) {
      const base = index * WIDTH;
      if (base >= except && base + WIDTH - 1 <= exceptEnd) continue;
      const slots = this.blocks[index]!;
      const copy: Slots = index === 0 ? t.low : [];
      for (let i = 0; i < slots.length; i++) {
        const f = slots[i];
        const fd = base + i;
        if (f === undefined || (fd >= except && fd <= exceptEnd)) continue;
        copy[i] = f.hold();
        if (this.closeOnExec.has(fd)) t.closeOnExec.add(fd);
      }
      if (copy.length === 0) continue;
      if (index) t.blocks[index] = copy;
      end = base + copy.length;
    }
    if (end > t.room) t.room = 2 ** Math.ceil(Math.log2(end));
    t.order = except === Infinity ? this.order : null;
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
    this.closeRange(0, Infinity, false);
  }
}
