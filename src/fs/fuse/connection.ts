/**
 * The line between the kernel and a program that serves a filesystem, see
 * fuse(4): requests wait in a queue until the program reads them from
 * /dev/fuse, and its writes there answer them.
 */
import type { UserNamespace } from '../../kernel/cred.ts';
import type { TaskContext } from '../../kernel/context.ts';
import {
  EAGAIN, EBUSY, ECONNABORTED, ECONNREFUSED, EINTR, EINVAL, EIO, ENODEV, ENOENT, ENOSYS, ENOTCONN, ENOTTY, EPERM, Errno, fail,
  RESTART_IF_ALLOWED,
} from '../../kernel/errno.ts';
import type { IoBuf } from '../../kernel/iobuf.ts';
import type { Kernel } from '../../kernel/kernel.ts';
import type { PidNamespace } from '../../kernel/pid.ts';
import { AnswerNeeded } from '../../kernel/talk.ts';
import type { Question, Talk } from '../../kernel/talk.ts';
import type { Task } from '../../kernel/task.ts';
import { POLLERR, POLLIN, POLLOUT, POLLRDNORM, POLLWRNORM, WaitQueue } from '../../kernel/wait.ts';
import type { Blocking, Maybe } from '../../kernel/wait.ts';
import { fromBytes } from '../../lib/bytes.ts';
import { StructReader, StructWriter } from '../../lib/struct.ts';
import { OpenFile } from '../vfs.ts';
import type { Inode, Path } from '../vfs.ts';
import { CAN, IN_HEADER, LEAST_READ, MAJOR, MINOR, NOTHING, OFFERED, OFFERED_2, OP, OUT_HEADER } from './abi.ts';

/** What to ask, and what to do with the answer. Both functions run once, when the answer arrives. */
export interface Ask<T> {
  op: number;
  node: bigint;
  body?: Uint8Array;
  /** Content that comes after the body. */
  data?: Uint8Array;
  /** Length of the answer, or the least and the most of it. */
  reply?: number | readonly [least: number, most: number];
  take?(r: StructReader, request: Request<T>): T;
  /** Some errors are answers too. The others are for whoever asked. */
  failed?(errno: number): T;
  /** A number that the program chose for it. */
  id?: bigint;
  /** Tells it from other questions, where the body would not be the same if the call starts again. */
  key?: string;
}

export interface Asker {
  readonly uid: number;
  readonly gid: number;
  readonly pid: number;
}
const NOBODY: Asker = { uid: 0, gid: 0, pid: 0 };

/** So many requests may go before those that ask to forget something. */
const PATIENCE = 8;

/** This bit of the number says that the request was handed out before. */
const AGAIN = 1n << 63n;

export class Request<T = unknown> implements Question {
  readonly connection: Connection;
  readonly ask: Ask<T>;
  readonly body: Uint8Array;
  asker: Asker | null = null;
  id = 0n;
  /** Which changes were known when it was sent. */
  version = 0;
  state: 'new' | 'queued' | 'given' | 'done' = 'new';
  errno = 0;
  value!: T;
  /** The caller got a signal and would like to hear soon. */
  interrupted = false;
  background = false;
  /** Who read it, and answers it. */
  channel: FuseDevice | null = null;
  given = 0;
  /** Runs once it is answered. */
  onDone: (() => void) | null = null;
  private name: string | null = null;
  private readonly answered = new WaitQueue();
  private ends: (() => void)[] | null = null;

  constructor(connection: Connection, ask: Ask<T>) {
    this.connection = connection;
    this.ask = ask;
    this.body = ask.body ?? NOTHING;
  }
  get key(): string {
    return (this.name ??= keyOf(this.ask));
  }
  get length(): number {
    return IN_HEADER + this.body.length + (this.ask.data?.length ?? 0);
  }

  *wait(t: Task, patient = false): Blocking<void> {
    this.asker ??= this.connection.nameOf(t);
    this.connection.send(this);
    while (this.state !== 'done') {
      const given = this.state === 'given';
      // The program works on it: it has to be told, and has the last word.
      const why = yield* t.sleep(this.answered, patient || (this.interrupted && given) ? { uninterruptible: true } : { killable: this.interrupted });
      if (why !== 'signal') continue;
      if (t.dying && (this.state as string) === 'queued') return this.connection.withdraw(this);
      if (!this.interrupted) this.connection.interrupt(this);
    }
  }

  /** Wait for something that goes on without this thread. False when the thread has to go first. */
  *join(t: Task): Blocking<boolean> {
    while (this.state !== 'done') if ((yield* t.sleep(this.answered, { killable: true })) === 'signal') return false;
    return true;
  }

  /** The answer is there. False when it makes no sense. */
  complete(errno: number, reply: Uint8Array = NOTHING): boolean {
    if (this.state === 'done') return true;
    this.state = 'done';
    this.channel = null;
    let sound = true;
    try {
      if (errno !== 0) {
        if (errno === ENOSYS) this.connection.lacking.add(this.ask.op);
        if (this.ask.failed) this.value = this.ask.failed(errno);
        else this.errno = errno;
      } else {
        const { reply: size = 0 } = this.ask;
        const [least, most] = typeof size === 'number' ? [size, size] : size;
        if (reply.length < least || reply.length > most) {
          sound = false;
          this.errno = EIO;
        } else if (this.ask.take) {
          this.value = this.ask.take(new StructReader(reply), this);
        }
      }
    } catch (e) {
      if (!(e instanceof Errno)) throw e;
      this.errno = e.errno;
    }
    // First, because it may have more to ask: the connection stays open for that.
    this.onDone?.();
    this.connection.finished(this);
    this.answered.wakeAll();
    return sound;
  }

  /** Keep a file for as long as somebody uses this answer. */
  hold(inode: Inode): void {
    inode.pin();
    this.atEnd(() => inode.unpin());
  }
  /** Runs when nobody needs the answer any more. */
  atEnd(fn: () => void): void {
    (this.ends ??= []).push(fn);
  }
  release(): void {
    if (this.ends) for (const fn of this.ends.splice(0)) fn();
  }

  header(id: bigint): Uint8Array {
    const { op, node } = this.ask;
    const { uid, gid, pid } = this.asker ?? NOBODY;
    return new StructWriter(IN_HEADER).u32(this.length).u32(op).u64(id).u64(node).u32(uid).u32(gid).u32(pid).bytes;
  }
}

const keyOf = ({ op, node, body, key }: Ask<unknown>): string => `fuse ${op} ${node} ${key ?? (body ? fromBytes(body) : '')}`;

export class Connection {
  readonly kernel: Kernel;
  readonly userns: UserNamespace;
  readonly pidns: PidNamespace;
  /** Woken when there is something to read. */
  readonly arrival = new WaitQueue();
  readonly channels = new Set<FuseDevice>();
  /** What INIT agreed on. */
  private agreed = 0n;
  minor = 0;
  maxWrite = 4096;
  maxPages = 32;
  readAhead = 131072;
  maxBackground = 12;
  congestion = 9;
  /** Requests without an answer. */
  waiting = 0;
  /** Operations that the program does not know. */
  readonly lacking = new Set<number>();
  /** Counts the changes of files, so that older answers do not undo them. */
  version = 0;
  /** What messages of the program without a request do. */
  onNotice: ((code: number, body: Uint8Array) => number) | null = null;
  onReady: (() => void) | null = null;

  private ready = false;
  /** Every request fails with this from now on. */
  private broken = 0;
  /** No more requests come: the program hears that once the queue is empty. */
  private closing = false;
  private closed = false;
  /** What a reader hears after that. */
  goodbye = ENODEV;
  private last = 0n;
  private readonly first: Request[] = [];
  private queue: Request[] = [];
  private forgets: { node: bigint; count: bigint }[] = [];
  /** Requests that went out while something was to be forgotten. */
  private passed = 0;
  private interrupts: Request[] = [];
  private noInterrupts = false;
  /** Requests that nobody waits for: how many are on their way, and those that have to wait for them. */
  private inBackground = 0;
  private readonly later: Request[] = [];

  constructor(t: Task, device: FuseDevice) {
    this.kernel = t.kernel;
    this.userns = t.cred.userns;
    this.pidns = t.pidRef.ns;
    device.join(this);
  }

  can(bit: number): boolean {
    return (this.agreed & (1n << BigInt(bit))) !== 0n;
  }
  get dead(): boolean {
    return this.closed;
  }
  lacks(op: number): boolean {
    return this.lacking.has(op);
  }
  nameOf(t: Task): Asker {
    const { cred } = t;
    return { uid: this.userns.showUid(cred.fsuid), gid: this.userns.showGid(cred.fsgid), pid: t.pidRef.in(this.pidns) };
  }
  private nextId(): bigint {
    return (this.last += 2n);
  }

  // ---- asking

  /** Ask from code that cannot wait: the call that needs the answer starts again when it is there. */
  need<T>(ask: Ask<T>): T {
    const talk = this.talk ?? fail(EIO);
    const known = talk.recall(keyOf(ask)) as Request<T> | null;
    if (!known) {
      const r = new Request(this, ask);
      r.asker = this.nameOf(talk.task);
      throw new AnswerNeeded(r);
    }
    return known.errno !== 0 ? fail(known.errno) : known.value;
  }
  get talk(): Talk | null {
    return this.kernel.patience?.talk ?? null;
  }
  /** Ask and wait. A `patient` caller is not disturbed by signals. */
  *request<T>(t: TaskContext, ask: Ask<T>, patient = false): Blocking<T> {
    const r = new Request(this, ask);
    try {
      yield* r.wait(t as Task, patient);
      return r.errno !== 0 ? fail(r.errno) : r.value;
    } finally {
      r.release();
    }
  }
  /** Ask, and let the answer take care of itself. */
  post<T>(ask: Ask<T>, onDone?: (r: Request<T>) => void, asker: Asker | null = null): Request<T> {
    const r = new Request(this, ask);
    r.asker = asker;
    r.background = true;
    r.onDone = () => {
      onDone?.(r);
      r.release();
    };
    this.send(r);
    return r;
  }

  // ---- the queue

  send(r: Request): void {
    if (r.state !== 'new') return;
    this.waiting++;
    r.version = this.version;
    if (this.broken !== 0) return void r.complete(this.broken);
    if (r.background) {
      r.state = 'queued';
      if (this.inBackground >= this.maxBackground) {
        this.later.push(r);
        return;
      }
      this.inBackground++;
    }
    this.enqueue(r);
  }
  private enqueue(r: Request): void {
    r.state = 'queued';
    r.id = r.ask.id ?? this.nextId();
    (r.ask.op === OP.INIT ? this.first : this.queue).push(r);
    if (this.ready || r.ask.op === OP.INIT) this.wake();
  }
  private wake(): void {
    this.arrival.wake(POLLIN | POLLRDNORM, 1);
  }
  finished(r: Request): void {
    this.waiting--;
    if (!r.background) return this.maybeClose();
    this.inBackground--;
    while (this.inBackground < this.maxBackground && this.later.length > 0) {
      this.inBackground++;
      this.enqueue(this.later.shift()!);
    }
    this.maybeClose();
  }
  /** Nobody read it yet, and nobody wants to know any more. */
  withdraw(r: Request): void {
    const waits = this.later.indexOf(r);
    if (waits >= 0) {
      this.later.splice(waits, 1);
      this.inBackground++;
    }
    this.queue = this.queue.filter((q) => q !== r);
    this.interrupts = this.interrupts.filter((q) => q !== r);
    r.complete(EINTR);
  }
  interrupt(r: Request): void {
    r.interrupted = true;
    if (r.state === 'given') this.askInterrupt(r);
  }
  private askInterrupt(r: Request): void {
    if (this.noInterrupts || this.interrupts.includes(r)) return;
    this.interrupts.push(r);
    this.wake();
  }
  forget(node: bigint, count: number): void {
    if (this.broken !== 0 || this.closing || count === 0) return;
    this.forgets.push({ node, count: BigInt(count) });
    if (this.ready) this.wake();
  }

  get hasWork(): boolean {
    return this.first.length > 0 || (this.ready && this.queue.length + this.interrupts.length + this.forgets.length > 0);
  }

  /** Hand the next request to a reader. Returns its length, or 0 when there is none. */
  give(channel: FuseDevice, buf: IoBuf): number {
    for (;;) {
      if (this.first.length === 0 && !this.ready) return 0;
      const interrupted = this.interrupts.shift();
      if (interrupted) {
        if (interrupted.state !== 'given') continue;
        const w = new StructWriter(48).u32(48).u32(OP.INTERRUPT).u64(interrupted.id | 1n).at(40).u64(interrupted.id);
        return buf.put(w.bytes);
      }
      // Who waits for an answer goes first, but not for ever.
      const turn = this.forgets.length > 0 && this.passed >= PATIENCE;
      const r = this.first.shift() ?? (turn ? undefined : this.queue.shift());
      if (!r) return this.giveForgets(buf);
      this.passed = this.forgets.length > 0 ? this.passed + 1 : 0;
      if (r.length > buf.left) {
        r.complete(EIO);
        continue;
      }
      r.state = 'given';
      r.channel = channel;
      channel.given.set(r.id, r);
      const id = r.given++ > 0 ? r.id | AGAIN : r.id;
      try {
        let n = buf.put(r.header(id));
        for (const part of [r.body, r.ask.data]) if (part && part.length > 0) n += buf.put(part);
        if (n < r.length) fail(EIO);
        // Nobody answers these.
        if (r.ask.op === OP.NOTIFY_REPLY) {
          channel.given.delete(r.id);
          r.complete(0);
        } else if (r.interrupted) {
          this.askInterrupt(r);
        }
        return n;
      } catch (e) {
        channel.given.delete(r.id);
        r.complete(EIO);
        throw e;
      }
    }
  }
  private giveForgets(buf: IoBuf): number {
    if (this.forgets.length === 0) return 0;
    this.passed = 0;
    if (this.forgets.length === 1) {
      const [f] = this.forgets.splice(0);
      return buf.put(new StructWriter(48).u32(48).u32(OP.FORGET).u64(this.nextId()).u64(f!.node).at(40).u64(f!.count).bytes);
    }
    const some = this.forgets.splice(0, Math.floor((buf.left - 48) / 16));
    const length = 48 + some.length * 16;
    const w = new StructWriter(length).u32(length).u32(OP.BATCH_FORGET).u64(this.nextId()).at(40).u32(some.length).skip(4);
    for (const f of some) w.u64(f.node).u64(f.count);
    return buf.put(w.bytes);
  }

  // ---- answers

  /** The program wrote a message. */
  answer(channel: FuseDevice, message: Uint8Array): number {
    if (message.length < OUT_HEADER) fail(EINVAL);
    const r = new StructReader(message);
    const length = r.u32();
    const error = r.i32();
    const id = r.big();
    if (length !== message.length) fail(EINVAL);
    const body = message.subarray(OUT_HEADER);
    if (id === 0n) return this.onNotice!(error, body) || message.length;
    if (error > 0 || error <= -512) fail(EINVAL);
    const asked = channel.given.get(id & ~(AGAIN | 1n)) ?? fail(ENOENT);
    if (id & 1n) {
      if (body.length > 0) fail(EINVAL);
      if (error === -ENOSYS) this.noInterrupts = true;
      else if (error === -EAGAIN) this.askInterrupt(asked);
      return message.length;
    }
    channel.given.delete(asked.id);
    // An error comes without content.
    const sound = error === 0 || body.length === 0;
    if (asked.complete(sound ? -error : EIO, body) && sound) return message.length;
    return fail(EINVAL);
  }

  // ---- beginning and end

  /** Tell the program who we are. Until it answers, nobody gets through. */
  begin(): void {
    const body = new StructWriter(64).u32(MAJOR).u32(MINOR).u32(this.readAhead).u32(OFFERED).u32(OFFERED_2).bytes;
    this.post<void>({
      op: OP.INIT,
      node: 0n,
      body,
      reply: [8, 64],
      take: (r) => this.agree(r),
      failed: () => this.refuse(),
    });
  }
  private refuse(): void {
    this.fail(ECONNREFUSED);
  }
  private agree(r: StructReader): void {
    const whole = new StructWriter(64).raw(r.bytes).bytes;
    const a = new StructReader(whole);
    const major = a.u32();
    this.minor = a.u32();
    if (major !== MAJOR) return this.refuse();
    const ahead = a.u32();
    const flags = a.u32();
    const background = a.u16();
    const congestion = a.u16();
    const maxWrite = a.u32();
    a.skip(4);
    const maxPages = a.u16();
    a.skip(2);
    const more = a.u32();
    a.skip(4);
    const timeout = a.u16();
    this.agreed = BigInt(flags & OFFERED) | (flags & (1 << CAN.INIT_EXT) ? BigInt(more & OFFERED_2) << 32n : 0n);
    this.readAhead = Math.min(this.readAhead, ahead);
    if (background > 0) this.maxBackground = background;
    if (congestion > 0) this.congestion = congestion;
    this.maxWrite = Math.max(4096, maxWrite);
    if (this.can(CAN.MAX_PAGES)) this.maxPages = Math.min(256, Math.max(1, maxPages));
    if (this.can(CAN.REQUEST_TIMEOUT) && timeout > 0) this.watchTime(timeout * 1e9);
    this.ready = true;
    this.onReady?.();
    if (this.hasWork) this.arrival.wakeAll(POLLIN | POLLRDNORM);
  }
  /** Give up on a program that does not answer in time. */
  private watchTime(limit: number): void {
    let oldest: Request | null = null;
    const look = (): void => {
      if (this.closed) return;
      const now = this.outstanding()[0] ?? null;
      if (now && now === oldest) return this.abort(ECONNABORTED, true);
      oldest = now;
      this.kernel.addTimer(this.kernel.now() + limit, look);
    };
    this.kernel.addTimer(this.kernel.now() + limit, look);
  }
  private outstanding(): Request[] {
    const given = [...this.channels].flatMap((c) => [...c.given.values()]);
    return [...given, ...this.queue].sort((a, b) => (a.id < b.id ? -1 : 1));
  }

  /** Requests fail from now on, but whoever serves may go on. */
  private fail(errno: number): void {
    this.broken = errno;
    const rest = [...this.first.splice(0), ...this.queue.splice(0), ...this.later.splice(0)];
    this.forgets = [];
    this.interrupts = [];
    for (const r of rest) r.complete(errno);
  }
  /** Hang up. Those who wait get `errno`, later ones find nobody there. With `cut` the program may hear why. */
  abort(errno: number, cut = false): void {
    if (this.closed) return;
    this.closed = true;
    if (cut && this.can(CAN.ABORT_ERROR)) this.goodbye = ECONNABORTED;
    const given = [...this.channels].flatMap((c) => [...c.given.values()]);
    for (const c of this.channels) c.given.clear();
    this.fail(errno);
    for (const r of given) r.complete(errno);
    this.broken = ENOTCONN;
    this.arrival.wakeAll(POLLERR);
  }
  /** The filesystem is gone. What is still in the queue gets delivered, but nobody has to forget anything any more. */
  close(): void {
    this.closing = true;
    this.forgets = [];
    if (this.ready) this.maybeClose();
    else this.abort(ENOTCONN);
  }
  private maybeClose(): void {
    if (this.closing && this.waiting === 0) this.abort(ENOTCONN);
  }
  leave(channel: FuseDevice): void {
    this.channels.delete(channel);
    const given = [...channel.given.values()];
    channel.given.clear();
    if (this.channels.size === 0) this.abort(ENOTCONN);
    for (const r of given) r.complete(this.closed ? ENOTCONN : ECONNABORTED);
  }
  /** Hand out again what was read but not answered. */
  resend(): void {
    const again = [...this.channels].flatMap((c) => [...c.given.values()]).sort((a, b) => (a.id < b.id ? -1 : 1));
    for (const c of this.channels) c.given.clear();
    for (const r of again) {
      r.state = 'queued';
      r.channel = null;
    }
    this.queue.unshift(...again);
    if (again.length > 0) this.arrival.wakeAll(POLLIN | POLLRDNORM);
  }
}

const CLONE = 0x8004e500;

/** An open /dev/fuse. */
export class FuseDevice extends OpenFile {
  private readonly kernel: Kernel;
  private connection: Connection | null = null;
  /** Only who opened it may mount with it. */
  readonly openedIn: UserNamespace;
  /** What was read here and has no answer yet. */
  readonly given = new Map<bigint, Request>();
  private readonly joined = new WaitQueue();

  constructor(t: Task, inode: Inode, path: Path, flags: number) {
    super(inode, path, flags);
    this.kernel = t.kernel;
    this.openedIn = t.cred.userns;
    this.kernel.servedByPrograms++;
  }

  join(c: Connection): void {
    if (this.connection) fail(this.connection.dead ? ENOTCONN : EBUSY);
    this.connection = c;
    c.channels.add(this);
    this.joined.wakeAll();
  }

  override read(task: TaskContext, buf: IoBuf, _at: number, nonBlocking: boolean): Maybe<number> {
    const c = this.connection ?? fail(EPERM);
    const once = (): number => {
      if (c.dead) fail(c.goodbye);
      if (buf.left < LEAST_READ) fail(EINVAL);
      return c.give(this, buf);
    };
    const n = once();
    if (n > 0) return n;
    if (nonBlocking || this.nonBlocking) fail(EAGAIN);
    return (function* (): Blocking<number> {
      for (;;) {
        if ((yield* task.sleep(c.arrival, { exclusive: true })) === 'signal') return -RESTART_IF_ALLOWED;
        const got = once();
        if (got > 0) return got;
      }
    })();
  }
  override write(_task: TaskContext, buf: IoBuf): number {
    const c = this.connection ?? fail(EPERM);
    return c.answer(this, buf.takeAll());
  }
  override poll(): number {
    const c = this.connection;
    if (!c || c.dead) return POLLERR;
    return POLLOUT | POLLWRNORM | (c.hasWork ? POLLIN | POLLRDNORM : 0);
  }
  override announces(): boolean {
    return this.connection !== null || fail(EPERM);
  }
  override pollQueues(): readonly WaitQueue[] {
    return this.connection ? [this.connection.arrival] : [this.joined];
  }
  override ioctl(task: TaskContext, request: number, arg: number): number {
    if (request >>> 0 !== CLONE) return fail(ENOTTY);
    const other = task.files.get(task.mem.readI32(arg));
    if (!(other instanceof FuseDevice) || !other.connection || this.connection) return fail(EINVAL);
    this.join(other.connection);
    return 0;
  }
  override get wholeMessages(): boolean {
    return true;
  }
  protected override release(): void {
    this.kernel.servedByPrograms--;
    this.connection?.leave(this);
  }
}
