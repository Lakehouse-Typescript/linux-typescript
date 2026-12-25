/**
 * A stand-in for the kernel core, for testing a subsystem alone: virtual time,
 * tasks that are plain generators, and programs whose memory is one array.
 */
import { randomBytes } from 'node:crypto';
import type { FileTable, ProcessIdentity, TaskContext } from '../../src/kernel/context.ts';
import { Cred, UserNamespace } from '../../src/kernel/cred.ts';
import { EADDRINUSE, EBADF, EFAULT, EMFILE, ENAMETOOLONG, ENOENT, fail } from '../../src/kernel/errno.ts';
import type { UserMemory } from '../../src/kernel/iobuf.ts';
import type { KernelServices, Timer } from '../../src/kernel/services.ts';
import { isBlocking, WaitQueue } from '../../src/kernel/wait.ts';
import type { Blocking, Maybe, SleepOptions, Waiter, WakeReason } from '../../src/kernel/wait.ts';
import { fromBytes, view } from '../../src/lib/bytes.ts';
import { getI64, getU64, setU64 } from '../../src/lib/struct.ts';
import { PhysMem } from '../../src/mm/phys.ts';
import { O_PATH } from '../../src/fs/vfs.ts';
import type { Inode, OpenFile } from '../../src/fs/vfs.ts';
import type { NetNamespace } from '../../src/net/namespace.ts';

export class FakeMemory implements UserMemory {
  readonly bytes: Uint8Array;
  private readonly dv: DataView;
  constructor(size = 1 << 20) {
    this.bytes = new Uint8Array(size);
    this.dv = view(this.bytes);
  }
  private check(addr: number, n: number): void {
    // Address 0 is never mapped, as in a real program.
    if (addr < 1 || addr + n > this.bytes.length) fail(EFAULT);
  }
  read(addr: number, length: number): Uint8Array {
    this.check(addr, length);
    return this.bytes.slice(addr, addr + length);
  }
  /** All of this memory is there from the beginning. */
  expect(): void {}
  readInto(addr: number, dst: Uint8Array): void {
    this.check(addr, dst.length);
    dst.set(this.bytes.subarray(addr, addr + dst.length));
  }
  write(addr: number, data: Uint8Array): void {
    this.check(addr, data.length);
    this.bytes.set(data, addr);
  }
  zero(addr: number, length: number): void {
    this.check(addr, length);
    this.bytes.fill(0, addr, addr + length);
  }
  private usable(addr: number, n: number): number {
    return addr < 1 ? 0 : Math.max(0, Math.min(n, this.bytes.length - addr));
  }
  readSome(addr: number, dst: Uint8Array): number {
    const n = this.usable(addr, dst.length);
    dst.set(this.bytes.subarray(addr, addr + n));
    return n;
  }
  writeSome(addr: number, src: Uint8Array): number {
    const n = this.usable(addr, src.length);
    this.bytes.set(src.subarray(0, n), addr);
    return n;
  }
  readU8(a: number): number {
    this.check(a, 1);
    return this.dv.getUint8(a);
  }
  readU16(a: number): number {
    this.check(a, 2);
    return this.dv.getUint16(a, true);
  }
  readU32(a: number): number {
    this.check(a, 4);
    return this.dv.getUint32(a, true);
  }
  readI32(a: number): number {
    return this.readU32(a) | 0;
  }
  readI64(a: number): number {
    this.check(a, 8);
    return getI64(this.dv, a);
  }
  readU64(a: number): number {
    this.check(a, 8);
    return getU64(this.dv, a);
  }
  readBig(a: number): bigint {
    this.check(a, 8);
    return this.dv.getBigUint64(a, true);
  }
  writeU8(a: number, v: number): void {
    this.check(a, 1);
    this.dv.setUint8(a, v);
  }
  writeU16(a: number, v: number): void {
    this.check(a, 2);
    this.dv.setUint16(a, v, true);
  }
  writeU32(a: number, v: number): void {
    this.check(a, 4);
    this.dv.setUint32(a, v, true);
  }
  writeU64(a: number, v: number | bigint): void {
    this.check(a, 8);
    setU64(this.dv, a, v);
  }
  readString(addr: number, max = 4096): string {
    this.check(addr, 1);
    const end = this.bytes.indexOf(0, addr);
    if (end < 0) fail(EFAULT);
    if (end - addr >= max) fail(ENAMETOOLONG);
    return fromBytes(this.bytes, addr, end);
  }
}

class FakeFiles implements FileTable {
  readonly slots: (OpenFile | undefined)[] = [];
  /** RLIMIT_NOFILE. */
  limit = 1024;
  get(fd: number, allowPath = false): OpenFile {
    const f = this.slots[fd] ?? fail(EBADF);
    return f.flags & O_PATH && !allowPath ? fail(EBADF) : f;
  }
  reserve(min = 0): number {
    let fd = min;
    while (this.slots[fd]) fd++;
    return fd < this.limit ? fd : fail(EMFILE);
  }
  install(file: OpenFile, _closeOnExec: boolean, min = 0): number {
    const fd = this.reserve(min);
    this.slots[fd] = file;
    return fd;
  }
  *installLater<T extends OpenFile | number>(work: Blocking<T>, closeOnExec: boolean): Blocking<number> {
    const file = yield* work;
    return typeof file === 'number' ? file : this.install(file, closeOnExec);
  }
  close(fd: number): number {
    const file = this.get(fd);
    this.slots[fd] = undefined;
    file.drop();
    return 0;
  }
}

/** A sleep in progress. The driver of the routine asks to be told about its end. */
interface Sleep {
  reason: WakeReason | null;
  whenOver: (() => void) | null;
}

/** Runs kernel routines against a clock that only moves when everybody sleeps. */
export class FakeKernel implements KernelServices {
  readonly phys: PhysMem;
  readonly initUserns = new UserNamespace(null, 0, 0, 0xeffffffd);
  readonly messages: string[] = [];
  private clock = 1_000_000_000;
  private timers: { deadline: number; fn: () => void; dead: boolean }[] = [];
  private readonly work: (() => void)[] = [];
  /** Set by `sleep` right before it yields. */
  private lastSleep: Sleep | null = null;

  constructor(megabytes = 64) {
    this.phys = new PhysMem(megabytes);
  }
  now(): number {
    return this.clock;
  }
  realtime(): bigint {
    return 1_800_000_000_000_000_000n + BigInt(Math.floor(this.clock));
  }
  addTimer(deadline: number, fn: () => void): Timer {
    const t = { deadline, fn, dead: false };
    this.timers.push(t);
    return { deadline, cancel: () => void (t.dead = true) };
  }
  defer(fn: () => void): void {
    this.work.push(fn);
  }
  post(fn: () => void): void {
    this.work.push(fn);
  }
  random(length: number): Uint8Array {
    return new Uint8Array(randomBytes(length));
  }
  log(_level: number, message: string): void {
    this.messages.push(message);
  }

  /** Start a routine in the background. Look at the returned object after `run`. */
  spawn<T>(routine: Maybe<T>): Job<T> {
    const job: Job<T> = { done: false };
    if (!isBlocking(routine)) {
      job.done = true;
      job.value = routine;
      return job;
    }
    const step = (): void => {
      try {
        const r = routine.next();
        if (r.done) {
          job.done = true;
          job.value = r.value;
          return;
        }
      } catch (e) {
        job.done = true;
        job.error = e;
        return;
      }
      const sleep = this.lastSleep!;
      const again = (): void => void this.work.push(step);
      if (sleep.reason) again();
      else sleep.whenOver = again;
    };
    this.work.push(step);
    return job;
  }

  /** Do one piece of work, or move the clock to the next timer. False when neither exists before `until`. */
  tick(until = Infinity): boolean {
    const next = this.work.shift();
    if (next) {
      next();
      return true;
    }
    this.timers = this.timers.filter((t) => !t.dead).sort((a, b) => a.deadline - b.deadline);
    const t = this.timers[0];
    if (!t || t.deadline > until) return false;
    this.timers.shift();
    this.clock = Math.max(this.clock, t.deadline);
    t.fn();
    return true;
  }

  /** Work until nothing is left to do, or the clock reaches `until`. */
  run(until = Infinity): void {
    while (this.tick(until));
    if (until !== Infinity) this.clock = Math.max(this.clock, until);
  }

  /** Run a routine to its end, along with everything else, and return its result or throw its error. */
  complete<T>(routine: Maybe<T>): T {
    const job = this.spawn(routine);
    while (!job.done) if (!this.tick()) throw new Error('the routine sleeps forever');
    if ('error' in job) throw job.error;
    return job.value as T;
  }

  *sleep(task: FakeTask, queues: WaitQueue | readonly WaitQueue[], options: SleepOptions = {}): Blocking<WakeReason> {
    if (!options.uninterruptible && task.signalled) return 'signal';
    const all = [...(Array.isArray(queues) ? (queues as readonly WaitQueue[]) : [queues as WaitQueue])];
    if (!options.uninterruptible) all.push(task.signalQueue);
    const sleep: Sleep = { reason: null, whenOver: null };
    const end = (reason: WakeReason): boolean => {
      if (sleep.reason) return false;
      sleep.reason = reason;
      sleep.whenOver?.();
      return true;
    };
    const waiter: Waiter = { notify: (_events, queue) => end(queue === task.signalQueue ? 'signal' : 'event') };
    for (const q of all) q.add(waiter, options.exclusive === true && q !== task.signalQueue);
    const { deadline } = options;
    const timer = deadline !== undefined && deadline !== Infinity ? this.addTimer(deadline, () => end('timeout')) : null;
    this.lastSleep = sleep;
    try {
      yield;
    } finally {
      for (const q of all) q.remove(waiter);
      timer?.cancel();
    }
    return sleep.reason!;
  }
}

export interface Job<T> {
  done: boolean;
  value?: T;
  error?: unknown;
}

export interface FakeTaskOptions {
  uid?: number;
  gid?: number;
  netns?: NetNamespace;
  pid?: number;
}

let nextPid = 100;

export class FakeTask implements TaskContext {
  readonly kernel: FakeKernel;
  readonly tid: number;
  readonly pid: number;
  readonly mem = new FakeMemory();
  cred: Cred;
  readonly files = new FakeFiles();
  netns: NetNamespace;
  readonly identity: ProcessIdentity;
  readonly limits = new Map<number, number>();
  /** Signals raised by the kernel. */
  readonly raised: number[] = [];
  /** Files of bound Unix sockets. */
  readonly socketFiles: Map<string, Inode>;
  makeSocketFile: ((path: string) => Inode) | null = null;
  signalled = false;
  readonly signalQueue = new WaitQueue();

  constructor(kernel: FakeKernel, options: FakeTaskOptions = {}, socketFiles = new Map<string, Inode>()) {
    this.kernel = kernel;
    this.pid = this.tid = options.pid ?? nextPid++;
    const uid = options.uid ?? 0;
    const gid = options.gid ?? 0;
    const ids = { uid, euid: uid, suid: uid, fsuid: uid, gid, egid: gid, sgid: gid, fsgid: gid };
    this.cred = new Cred(kernel.initUserns, uid === 0 ? ids : { ...ids, permitted: 0n, effective: 0n });
    this.netns = options.netns as NetNamespace;
    this.identity = { pidSeenBy: () => this.pid };
    this.socketFiles = socketFiles;
  }
  capable(cap: number, ns = this.kernel.initUserns): boolean {
    return this.cred.capable(cap, ns);
  }
  limit(resource: number): number {
    return this.limits.get(resource) ?? Infinity;
  }
  raise(signal: number): void {
    this.raised.push(signal);
  }
  /** Make the current or next sleep end with 'signal'. */
  interrupt(): void {
    this.signalled = true;
    this.signalQueue.wakeAll();
  }
  sleep(queues: WaitQueue | readonly WaitQueue[], options?: SleepOptions): Blocking<WakeReason> {
    return this.kernel.sleep(this, queues, options);
  }
  createSocketFile(path: string): Inode {
    if (this.socketFiles.has(path)) fail(EADDRINUSE);
    const inode = this.makeSocketFile?.(path) ?? fail(ENOENT);
    this.socketFiles.set(path, inode);
    return inode;
  }
  findSocketFile(path: string): Inode {
    return this.socketFiles.get(path) ?? fail(ENOENT);
  }
}
