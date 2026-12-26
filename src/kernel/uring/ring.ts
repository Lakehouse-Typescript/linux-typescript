/** An instance of io_uring(7): what is under way, in which order it goes, and what it has registered. */
import type { OpenFile } from '../../fs/vfs.ts';
import { Queue } from '../../lib/queue.ts';
import type { AddressSpace } from '../../mm/address-space.ts';
import type { Cred } from '../cred.ts';
import {
  EACCES, EBADF, ECANCELED, EINVAL, ENFILE, ENOBUFS, ENXIO, EOPNOTSUPP, Errno, ETIME, fail,
} from '../errno.ts';
import type { EventFile } from '../eventfd.ts';
import type { Kernel } from '../kernel.ts';
import type { Timer } from '../services.ts';
import type { Task } from '../task.ts';
import { FROM_RING, POLLIN, POLLRDNORM, WaitQueue } from '../wait.ts';
import {
  CQE_F_MORE, CQ_EVENTFD_DISABLED, FILE_INDEX_ALLOC, SETUP_DEFER_TASKRUN, SETUP_R_DISABLED, SETUP_SQPOLL, SETUP_SUBMIT_ALL,
  SETUP_TASKRUN_FLAG, SQ_CQ_OVERFLOW, SQ_NEED_WAKEUP, SQ_TASKRUN, SQE_ALL, SQE_ASYNC, SQE_BUFFER_SELECT, SQE_CQE_SKIP_SUCCESS, SQE_FIXED_FILE,
  SQE_IO_DRAIN, SQE_IO_HARDLINK, SQE_IO_LINK,
} from './abi.ts';
import type { BufferGroup } from './buffers.ts';
import { UringFile } from './file.ts';
import { ops, readLimit } from './ops.ts';
import { Request } from './request.ts';
import type { Cqe, KernelPages, Rings, Shared } from './rings.ts';

/** A registered file or buffer. It stays until the last request is done with it. */
export class Node<T> {
  value: T | null;
  private uses = 1;
  private readonly gone: (value: T) => void;
  constructor(value: T | null, gone: (value: T) => void) {
    this.value = value;
    this.gone = gone;
  }
  hold(): this {
    this.uses++;
    return this;
  }
  drop(): void {
    if (--this.uses === 0) this.gone(this.value as T);
  }
}
export interface FixedBuffer {
  space: AddressSpace;
  addr: number;
  length: number;
}
export type Slots<T> = (Node<T> | null)[];

export interface Restrictions {
  register: Set<number>;
  ops: Set<number>;
  allowed: number;
  required: number;
}
const LOOK_EVERY = 1e6;

/** Which requests a cancellation means. */
export type Match = (r: Request) => boolean;

const used = Symbol('io_uring requests');
/** Rings that have requests of a thread. */
export function ringsOf(t: Task): Set<Ring> {
  let rings = t.extra.get(used) as Set<Ring> | undefined;
  if (!rings) t.extra.set(used, (rings = new Set()));
  return rings;
}

export class Ring {
  readonly kernel: Kernel;
  readonly setup: number;
  rings: Rings;
  /** Woken for every result. */
  readonly arrived = new WaitQueue();
  enabled: boolean;
  /** The only thread that may submit, when there is such a rule. */
  issuer: Task | null = null;
  files: Slots<OpenFile> | null = null;
  /** Where files go that ask for any free place. */
  freeRange: [from: number, to: number] = [0, 0];
  buffers: Slots<FixedBuffer> | null = null;
  readonly groups = new Map<number, BufferGroup>();
  readonly personalities = new Map<number, Cred>();
  nextPersonality = 1;
  restrictions: Restrictions | null = null;
  event: { file: EventFile; onlyWaited: boolean } | null = null;
  clock = 1;
  workers: [number, number] = [0, 0];
  /** Memory for the arguments of waiting, see IORING_REGISTER_MEM_REGION. */
  region: { memory: Shared; pages: KernelPages | null; forWaiting: boolean } | null = null;
  /** Results beyond the size of the ring. */
  readonly overflow = new Queue<Cqe>();
  /** Started and not finished, or next in a chain that is under way. In the order of submission. */
  readonly active = new Set<Request>();
  /** Wait until those before them are done, see IOSQE_IO_DRAIN. */
  private held: Request[] = [];
  private barrier: Request | null = null;
  /** Timeouts that also end after a number of results. */
  readonly counting = new Map<Request, number>();
  /** Results so far, for those. */
  results = 0;
  private skips = false;
  private readonly todo = new Queue<() => void>();
  private readonly submitters = new Set<Task>();
  private busy = false;
  dead = false;

  constructor(kernel: Kernel, setup: number, rings: Rings) {
    this.kernel = kernel;
    this.setup = setup;
    this.rings = rings;
    this.enabled = !(setup & SETUP_R_DISABLED);
    if (setup & SETUP_SQPOLL) rings.mark(SQ_NEED_WAKEUP, true);
  }

  // ---- submission

  /** Take up to `count` entries. Returns how many. */
  submit(t: Task, count: number): number {
    const { rings } = this;
    const n = Math.min(count, rings.submitted);
    let done = 0;
    let head: Request | null = null;
    let tail: Request | null = null;
    this.submitters.add(t);
    ringsOf(t).add(this);
    this.busy = true;
    try {
      while (done < n) {
        const sqe = rings.take();
        if (!sqe) break;
        done++;
        const r = new Request(this, sqe, t);
        try {
          this.check(r);
        } catch (e) {
          if (!(e instanceof Errno)) throw e;
          r.error = e.errno;
        }
        const more = (sqe.flags & (SQE_IO_LINK | SQE_IO_HARDLINK)) !== 0;
        if (tail === null && r.name === 'LINK_TIMEOUT') r.error ||= EINVAL;
        if (tail !== null && r.name === 'LINK_TIMEOUT' && r.error === 0) {
          if (tail.limit) r.error = EINVAL;
          else tail.limit = r;
        }
        r.linked = tail !== null || more;
        if (sqe.flags & SQE_IO_DRAIN) (head ?? r).drains = true;
        if (tail === null) {
          head = tail = r;
        } else if (tail.limit !== r) {
          tail.next = r;
          tail = r;
        }
        if (more) continue;
        this.begin(head!);
        head = tail = null;
        // Within a chain it goes on, so that the chain is whole.
        if (r.error !== 0 && !(this.setup & SETUP_SUBMIT_ALL)) break;
      }
      if (head) this.begin(head);
      rings.publishTaken();
    } finally {
      this.busy = false;
    }
    this.pump();
    return done;
  }

  /** What is wrong with an entry in itself. */
  private check(r: Request): void {
    const { sqe } = r;
    const { flags } = sqe;
    if (!r.name) fail(EINVAL);
    if (flags & ~SQE_ALL) fail(EINVAL);
    if (this.restrictions) {
      const { ops: allowedOps, allowed, required } = this.restrictions;
      if (!allowedOps.has(sqe.op) || flags & ~(allowed | required) || (flags & required) !== required) fail(EACCES);
    }
    const op = ops[r.name!];
    if (!op) return fail(EOPNOTSUPP);
    r.op = op;
    if (flags & SQE_BUFFER_SELECT && !op.select) fail(EOPNOTSUPP);
    if (flags & SQE_CQE_SKIP_SUCCESS) this.skips = true;
    if (flags & SQE_IO_DRAIN && this.skips) fail(EOPNOTSUPP);
    if (sqe.ioprio !== 0 && !op.priority) fail(EINVAL);
    if (sqe.personality !== 0) r.useCred(this.personalities.get(sqe.personality) ?? fail(EINVAL));
    op.check?.(r);
  }

  /** A request, with all that follow in its chain. */
  private begin(head: Request): void {
    for (let r: Request | null = head; r; r = r.next) {
      if (r.error === 0 && r.limit?.error !== undefined && r.limit.error !== 0) r.error = ECANCELED;
      if (r.error !== 0 && (r.linked || r === head)) return this.refuse(head);
    }
    if (this.held.length > 0 || (head.drains ? this.active.size > 0 : this.barrier !== null)) {
      this.held.push(head);
      return;
    }
    this.release(head);
  }
  private release(head: Request): void {
    for (let r: Request | null = head; r; r = r.next) {
      this.active.add(r);
      if (head.drains) this.barrier = r;
    }
    this.start(head);
  }
  /** An error in one entry ends its whole chain before anything has happened. */
  private refuse(head: Request): void {
    const all: Request[] = [];
    for (let r: Request | null = head; r; r = r.next) {
      all.push(r);
      if (r.limit) all.push(r.limit);
    }
    const end = (r: Request): void => r.finish(-(r.error || ECANCELED));
    for (const r of all) r.next = r.limit = null;
    end(all.shift()!);
    if (all.length > 0) this.later(() => all.forEach(end));
  }

  private start(r: Request): void {
    const { sqe } = r;
    if (r.cancelled || r.orphan || this.dead) return r.finish(-ECANCELED);
    try {
      if (r.op!.file) r.file = this.fileOf(r, sqe.fd, (sqe.flags & SQE_FIXED_FILE) !== 0);
      else if (sqe.flags & SQE_FIXED_FILE && !r.op!.ownFile) fail(EBADF);
    } catch (e) {
      if (!(e instanceof Errno)) throw e;
      return r.finish(-e.errno);
    }
    if (r.limit) this.limit(r, r.limit);
    r.start();
  }
  /** The file behind a descriptor, or in the table of the ring. */
  fileOf(r: Request, fd: number, fixed: boolean): OpenFile {
    if (!fixed) return r.owner.files.get(fd).hold();
    const node = this.files?.[fd];
    return node ? r.use(node).hold() : fail(EBADF);
  }

  // ---- results

  finished(r: Request, result: number): void {
    this.active.delete(r);
    this.counting.delete(r);
    const failed = r.isFailure(result);
    if (!r.isSilent(failed)) {
      if (r.name === 'TIMEOUT') this.results--;
      this.post(r.data, result, r.resultFlags, r.extra, r.waited || (r.sqe.flags & SQE_ASYNC) !== 0);
    }
    r.release();
    const { limit, next } = r;
    r.limit = r.next = null;
    if (limit) this.later(() => this.settleLimit(limit, -ECANCELED));
    if (next) {
      if (failed && r.breaks) this.abandon(next, (r.sqe.flags & SQE_CQE_SKIP_SUCCESS) !== 0);
      else this.later(() => this.start(next));
    }
    if (this.barrier === r) this.barrier = null;
    if (this.held.length > 0) this.later(() => this.checkHeld());
  }
  /** The rest of a chain that broke. */
  private abandon(first: Request, silent: boolean): void {
    this.later(() => {
      for (let r: Request | null = first; r; ) {
        const { next, limit }: Request = r;
        r.next = r.limit = null;
        this.active.delete(r);
        if (this.barrier === r) this.barrier = null;
        for (const x of limit ? [r, limit] : [r]) {
          x.done = true;
          if (!silent) this.post(x.data, -ECANCELED, 0);
          x.release();
        }
        r = next;
      }
      if (this.held.length > 0) this.checkHeld();
    });
  }
  private checkHeld(): void {
    while (this.held.length > 0) {
      const head = this.held[0]!;
      if (head.drains ? this.active.size > 0 : this.barrier !== null) return;
      this.held.shift();
      this.release(head);
    }
  }

  /** Do something once the current submission, or the current completion, is through. */
  later(fn: () => void): void {
    this.todo.push(fn);
    if (!this.busy) this.pump();
  }
  private pump(): void {
    if (this.busy) return;
    this.busy = true;
    try {
      while (this.todo.length > 0) this.todo.shift()!();
    } finally {
      this.busy = false;
    }
  }

  post(data: bigint, result: number, flags = 0, extra: [bigint, bigint] | null = null, waited = true): void {
    if (this.dead) return;
    const { rings } = this;
    const c: Cqe = { data, result, flags, extra };
    if (this.overflow.length > 0 || !rings.put(c)) {
      this.overflow.push(c);
      rings.mark(SQ_CQ_OVERFLOW, true);
    }
    this.results++;
    if (this.counting.size > 0) this.later(() => this.checkCounts());
    this.announce();
    if (waited || !this.event?.onlyWaited) this.signalEvent();
  }
  private static signalling = false;
  private signalEvent(): void {
    // One event does not count itself when a request waits for it.
    if (!this.event || this.rings.flags & CQ_EVENTFD_DISABLED || Ring.signalling) return;
    Ring.signalling = true;
    this.event.file.signal(1, FROM_RING);
    Ring.signalling = false;
  }
  /** End the timeouts that have seen their number of results. Their own do not count. */
  private checkCounts(): void {
    const over = [...this.counting].filter(([, target]) => this.results >= target).sort((a, b) => a[1] - b[1]);
    for (const [r] of over) {
      this.counting.delete(r);
      r.changed.wakeAll();
    }
  }
  /** Timeouts that came to their end. Each one also ends the calls that wait for results, however many there are. */
  timersEnded = 0;
  timerEnds(): void {
    this.timersEnded++;
    this.announce();
  }
  private announcing = false;
  /** Tell those who wait, once for all results that come together. */
  private announce(): void {
    if (this.announcing || this.arrived.empty) return;
    this.announcing = true;
    this.kernel.defer(() => {
      this.announcing = false;
      this.arrived.wakeAll(POLLIN | POLLRDNORM | FROM_RING);
    });
  }

  /** How long it looks for new entries by itself after the last one, see IORING_SETUP_SQPOLL. */
  idle = 0;
  private lookUntil = 0;
  private looking: Timer | null = null;
  /** Take entries as they come, until there are none for a while. `t` is the thread that they belong to. */
  watch(t: Task): void {
    const { kernel, rings } = this;
    if (rings.submitted > 0) this.submit(t, Infinity);
    this.lookUntil = kernel.now() + this.idle;
    if (this.looking || this.idle < LOOK_EVERY) return;
    rings.mark(SQ_NEED_WAKEUP, false);
    const look = (): void => {
      this.looking = null;
      if (this.dead || t.exited) return;
      if (rings.submitted > 0) {
        this.submit(t, Infinity);
        this.lookUntil = kernel.now() + this.idle;
      }
      if (kernel.now() < this.lookUntil) this.looking = kernel.addTimer(kernel.now() + LOOK_EVERY, look);
      else rings.mark(SQ_NEED_WAKEUP, true);
    };
    this.looking = kernel.addTimer(kernel.now() + LOOK_EVERY, look);
  }

  /** What waits for the program to ask for results, see IORING_SETUP_DEFER_TASKRUN. */
  private work: (() => void)[] = [];
  get hasWork(): boolean {
    return this.work.length > 0;
  }
  /** Go on with a request once whoever woke it is through, or once the program comes for results. */
  schedule(fn: () => void): void {
    if (!(this.setup & SETUP_DEFER_TASKRUN)) return this.kernel.defer(fn);
    this.work.push(fn);
    if (this.work.length > 1) return;
    if (this.setup & SETUP_TASKRUN_FLAG) this.rings.mark(SQ_TASKRUN, true);
    this.signalEvent();
    this.announce();
  }
  runWork(): void {
    if (this.work.length === 0) return;
    while (this.work.length > 0) for (const fn of this.work.splice(0)) fn();
    if (this.setup & SETUP_TASKRUN_FLAG) this.rings.mark(SQ_TASKRUN, false);
  }

  /** One of several results of a request. False when there is no room, then it has to be the last one. */
  postMore(r: Request, result: number, flags: number): boolean {
    if (this.dead || this.overflow.length > 0 || !this.rings.hasRoom) return false;
    if (r.name === 'TIMEOUT') this.results--;
    this.post(r.data, result, flags | CQE_F_MORE, r.extra);
    return true;
  }
  /** Move results that did not fit into the ring, as far as there is room now. */
  flush(): void {
    if (this.overflow.length === 0) return;
    while (this.overflow.length > 0 && this.rings.put(this.overflow.first!)) this.overflow.shift();
    if (this.overflow.length === 0) this.rings.mark(SQ_CQ_OVERFLOW, false);
  }

  // ---- time limits of single requests

  private limit(r: Request, limit: Request): void {
    limit.started = true;
    let timer: Timer | null = null;
    const expire = (): void => {
      if (limit.done || r.done) return;
      r.limit = null;
      this.later(() => {
        limit.finish(-ETIME);
        r.cancel();
      });
    };
    const arm = (): void => {
      timer?.cancel();
      timer = this.kernel.addTimer(readLimit(limit), () => this.schedule(expire));
    };
    limit.plan = { ...(limit.plan as object), arm, stop: () => timer?.cancel() };
    this.active.add(limit);
    arm();
  }
  private settleLimit(limit: Request, result: number): void {
    if (limit.done) return;
    (limit.plan as { stop?: () => void }).stop?.();
    limit.finish(result);
  }

  // ---- giving up

  matching(match: Match, all: boolean): Request[] {
    const found: Request[] = [];
    for (const r of [...this.active, ...this.held]) {
      if (r.cancelled || r.done || (!r.started && !this.held.includes(r)) || !match(r)) continue;
      found.push(r);
      if (!all) break;
    }
    return found;
  }
  /** Returns how many requests it met. */
  cancel(match: Match, all: boolean): number {
    const found = this.matching(match, all);
    // All of them at first, so that none starts because another one is gone.
    for (const r of found) r.cancelled = true;
    for (const r of found) this.later(() => this.stop(r));
    return found.length;
  }
  private stop(r: Request): void {
    if (r.done) return;
    const i = this.held.indexOf(r);
    if (i >= 0) {
      this.held.splice(i, 1);
      this.refuse(r);
      this.checkHeld();
    } else if (r.name === 'LINK_TIMEOUT') {
      this.settleLimit(r, -ECANCELED);
    } else {
      r.cancel();
    }
  }
  /** A thread starts another program. */
  drop(t: Task): void {
    this.cancel((r) => r.owner === t, true);
    this.forget(t);
  }
  /** A thread ends. Its requests stay until something happens to them, but then they do nothing. */
  leave(t: Task, last: boolean): void {
    if (this.setup & SETUP_SQPOLL && !last) return this.forget(t);
    for (const head of [...this.active, ...this.held]) for (let r: Request | null = head; r; r = r.next) if (r.owner === t) r.orphan = true;
    // Except for those that would keep the ring alive, and those that the process has its own threads for.
    const own = (match: Match): number => this.cancel((r) => r.owner === t && match(r), true);
    own((r) => r.file instanceof UringFile);
    own((r) => r.op?.ends === true || (last && (r.sqe.flags & SQE_ASYNC) !== 0));
    this.forget(t);
  }
  private forget(t: Task): void {
    this.submitters.delete(t);
    ringsOf(t).delete(this);
  }

  // ---- registered files

  fileNode(file: OpenFile, tag = 0n): Node<OpenFile> {
    return new Node(file, (f) => {
      f.drop();
      if (tag !== 0n) this.post(tag, 0);
    });
  }
  /** Put a new file into the table, at `slot` - 1 or wherever there is room. Takes over the reference. */
  install(file: OpenFile, slot: number): number {
    const { files } = this;
    const refuse = (errno: number): never => {
      file.drop();
      return fail(errno);
    };
    if (!files) return refuse(slot === FILE_INDEX_ALLOC ? ENFILE : ENXIO);
    if (slot === FILE_INDEX_ALLOC) {
      const [from, to] = this.freeRange;
      for (let i = from; i < Math.min(to, files.length); i++) {
        if (files[i]) continue;
        files[i] = this.fileNode(file);
        return i;
      }
      return refuse(ENFILE);
    }
    if (slot - 1 >= files.length) return refuse(EINVAL);
    this.replaceFile(slot - 1, this.fileNode(file));
    return 0;
  }
  replaceFile(index: number, node: Node<OpenFile> | null): void {
    const old = this.files![index];
    this.files![index] = node;
    old?.drop();
  }

  bufferOf(r: Request, index: number): FixedBuffer | null {
    const node = this.buffers?.[index];
    return node ? r.use(node) : null;
  }
  group(id: number): BufferGroup {
    return this.groups.get(id) ?? fail(ENOBUFS);
  }

  /** The last descriptor and the last mapping are gone. */
  close(): void {
    this.dead = true;
    this.looking?.cancel();
    for (const t of this.submitters) ringsOf(t).delete(this);
    for (const r of [...this.held, ...this.active]) this.stop(r);
    for (const n of this.files ?? []) n?.drop();
    for (const n of this.buffers ?? []) n?.drop();
    this.files = this.buffers = null;
    this.event?.file.drop();
    this.event = null;
    this.groups.clear();
  }
}
