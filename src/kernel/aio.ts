/**
 * Asynchronous I/O contexts, see io_submit(2).
 *
 * Storage answers at once here, so reads and writes are done when they are
 * submitted. Only the poll request stays open until something happens.
 */
import { PAGE_SIZE } from '../cpu/layout.ts';
import type { OpenFile } from '../fs/vfs.ts';
import { StructReader, StructWriter } from '../lib/struct.ts';
import type { AddressSpace } from '../mm/address-space.ts';
import { PROT_READ, PROT_WRITE } from '../mm/vma.ts';
import { EAGAIN, EBADF, EFAULT, EINTR, EINPROGRESS, EINVAL, EPERM, Errno, fail } from './errno.ts';
import { CAP_SYS_ADMIN, CAP_SYS_NICE } from './cred.ts';
import { EventFile } from './eventfd.ts';
import { UserBuf } from './iobuf.ts';
import type { Kernel } from './kernel.ts';
import { optionalDeadline, readMask, readVecs, useMask } from './sys/common.ts';
import type { Table } from './sys/common.ts';
import { transfer } from './sys/rw.ts';
import type { Task } from './task.ts';
import { POLLERR, POLLHUP, settle, WaitQueue } from './wait.ts';
import type { Blocking, Maybe, Waiter } from './wait.ts';

const [PREAD, PWRITE, FSYNC, FDSYNC, POLL, NOOP, PREADV, PWRITEV] = [0, 1, 2, 3, 5, 6, 7, 8];
const FLAG_RESFD = 1;
const FLAG_IOPRIO = 2;
const EVENT_SIZE = 32;
const CONTROL_SIZE = 64;

interface Request {
  /** Address of the iocb, which programs use as its name. */
  at: number;
  data: bigint;
  resultFile: EventFile | null;
}

class PollRequest implements Waiter {
  readonly request: Request;
  private readonly context: AioContext;
  private readonly file: OpenFile;
  private readonly events: number;
  private readonly queues: readonly WaitQueue[];
  private readonly task: Task;

  constructor(t: Task, context: AioContext, request: Request, file: OpenFile, events: number) {
    this.task = t;
    this.context = context;
    this.request = request;
    this.file = file.hold();
    this.events = events | POLLERR | POLLHUP;
    this.queues = file.pollQueues(t);
    for (const q of this.queues) q.add(this);
  }
  /** Some files have to ask others whether they are ready. */
  *ask(t: Task): Blocking<void> {
    const asked = this.file.askReady?.(t, this.events, true);
    if (asked) yield* asked;
    if (this.context.polls.has(this)) this.check();
  }
  /** Finish when the file is ready. */
  check(): boolean {
    const now = this.file.poll(this.task) & this.events;
    if (now === 0) return false;
    this.finish(now);
    return true;
  }
  finish(result: number): void {
    if (!this.context.polls.delete(this)) return;
    for (const q of this.queues) q.remove(this);
    this.context.complete(this.request, result);
    // Not from inside a wake-up of that same file.
    this.context.kernel.defer(() => this.file.drop());
  }
  notify(): boolean {
    const { kernel, polls } = this.context;
    kernel.defer(() => {
      if (!polls.has(this)) return;
      if (this.file.askReady) kernel.outside.work('aio', (t) => this.ask(t));
      else this.check();
    });
    return false;
  }
}

export class AioContext {
  readonly kernel: Kernel;
  readonly id: number;
  readonly size: number;
  private events = new StructWriter(8 * EVENT_SIZE);
  private head = 0;
  private queued = 0;
  readonly polls = new Set<PollRequest>();
  readonly arrived = new WaitQueue();
  gone = false;

  constructor(kernel: Kernel, id: number, size: number) {
    this.kernel = kernel;
    this.id = id;
    this.size = size;
    kernel.filesystems.aioCount += size;
  }
  get room(): number {
    return this.size - this.queued - this.polls.size;
  }
  private enqueue(r: Request, result: number): void {
    const { bytes } = this.events;
    if (this.queued * EVENT_SIZE === bytes.length) {
      // Keep a large io_setup cheap until the program fills the queue.
      this.events = new StructWriter(bytes.length * 2).raw(bytes.subarray(this.head)).raw(bytes.subarray(0, this.head));
      this.head = 0;
    }
    const tail = (this.head + this.queued * EVENT_SIZE) % this.events.bytes.length;
    this.events.at(tail).u64(r.data).u64(r.at).u64(result).u64(0);
    this.queued++;
  }
  take(t: Task, out: number, most: number): number {
    const count = Math.min(most, this.queued);
    if (count === 0) return 0;
    const { bytes } = this.events;
    const length = count * EVENT_SIZE;
    const first = Math.min(length, bytes.length - this.head);
    // On EFAULT the caller can retry the whole batch, even when it wraps.
    t.mem.write(out, bytes.subarray(this.head, this.head + first));
    if (first < length) t.mem.write(out + first, bytes.subarray(0, length - first));
    this.head = (this.head + length) % bytes.length;
    this.queued -= count;
    return count;
  }
  complete(r: Request, result: number): void {
    if (!this.gone) this.enqueue(r, result);
    r.resultFile?.signal();
    r.resultFile?.drop();
    this.arrived.wakeAll();
  }
  destroy(): void {
    if (this.gone) return;
    this.gone = true;
    this.kernel.filesystems.aioCount -= this.size;
    for (const p of [...this.polls]) p.finish(0);
    this.arrived.wakeAll();
  }
}

/** Contexts belong to the address space, and end with it. */
const contexts = new WeakMap<AddressSpace, Map<number, AioContext>>();

function contextsOf(space: AddressSpace): Map<number, AioContext> {
  let map = contexts.get(space);
  if (!map) {
    contexts.set(space, (map = new Map()));
    const all = map;
    space.onDestroy.push(() => {
      for (const c of all.values()) c.destroy();
    });
  }
  return map;
}
const contextArg = (t: Task, id: number): AioContext => contexts.get(t.space!)?.get(id) ?? fail(EINVAL);

function setup(t: Task, count: number, out: number): number {
  const before = t.mem.readBig(out);
  if (before !== 0n || count === 0) fail(EINVAL);
  if (count > 0x7fffffff / EVENT_SIZE) fail(EINVAL);
  const { kernel } = t;
  if (kernel.filesystems.aioCount + count > kernel.settings.aioMaxNr) fail(EAGAIN);
  // The C library looks for a ring buffer at the address that names the context. An empty page sends it to the calls below.
  const space = t.space!;
  const at = space.findFree(PAGE_SIZE);
  space.map({ start: at, length: PAGE_SIZE, prot: PROT_READ | PROT_WRITE, label: '/[aio] (deleted)' });
  try {
    t.mem.write(out, new StructWriter(8).u64(at).bytes);
  } catch (e) {
    space.unmap(at, at + PAGE_SIZE);
    throw e;
  }
  contextsOf(space).set(at, new AioContext(kernel, at, count));
  return 0;
}

function destroy(t: Task, id: number): number {
  const c = contextArg(t, id);
  contexts.get(t.space!)!.delete(id);
  c.destroy();
  t.space!.unmap(id, id + PAGE_SIZE);
  return 0;
}

function* submitOne(t: Task, c: AioContext, at: number): Blocking<void> {
  const r = new StructReader(t.mem.read(at, CONTROL_SIZE));
  const data = r.big();
  r.skip(4);
  const rwFlags = r.u32();
  const op = r.u16();
  const priority = r.u16();
  const fd = r.i32();
  const buf = r.u64();
  const length = r.i64();
  const offset = r.i64();
  const reserved = r.u64();
  const flags = r.u32();
  const resultFd = r.i32();
  if (reserved !== 0 || length < 0) fail(EINVAL);
  if (c.room <= 0) fail(EAGAIN);
  const file = t.files.get(fd);
  const request: Request = { at, data, resultFile: null };
  if (flags & FLAG_RESFD) {
    const f = t.files.get(resultFd);
    request.resultFile = f instanceof EventFile ? f.hold() : fail(EINVAL);
  }
  file.hold();
  try {
    if (flags & FLAG_IOPRIO) {
      const kind = priority >> 13;
      if (kind === 1 && !t.capable(CAP_SYS_ADMIN) && !t.capable(CAP_SYS_NICE)) fail(EPERM);
      if (kind > 3) fail(EINVAL);
    }
    let result = 0;
    switch (op) {
      case PREAD:
      case PWRITE:
      case PREADV:
      case PWRITEV: {
        const write = op === PWRITE || op === PWRITEV;
        if (write ? !file.writable : !file.readable) fail(EBADF);
        if (offset < 0) fail(EINVAL);
        const user = op === PREADV || op === PWRITEV ? new UserBuf(t.mem, readVecs(t.mem, buf, length)) : UserBuf.of(t.mem, buf, length);
        result = yield* outcome(t, () => transfer(t, file, user, file.seekable ? offset : null, rwFlags, write));
        break;
      }
      case FSYNC:
      case FDSYNC:
        if (buf !== 0 || length !== 0 || offset !== 0 || rwFlags !== 0) fail(EINVAL);
        result = yield* outcome(t, () => {
          file.sync(op === FDSYNC);
          return 0;
        });
        break;
      case POLL: {
        if (buf > 0xffff || length !== 0 || offset !== 0 || rwFlags !== 0) fail(EINVAL);
        const p = new PollRequest(t, c, request, file, buf);
        c.polls.add(p);
        yield* p.ask(t);
        return;
      }
      case NOOP:
      default:
        return fail(EINVAL);
    }
    c.complete(request, result);
  } catch (e) {
    request.resultFile?.drop();
    throw e;
  } finally {
    file.drop();
  }
}

/** What a read or write came to, errors included. */
function* outcome(t: Task, fn: () => Maybe<number>): Blocking<number> {
  try {
    const n = yield* settle(t.kernel.servedByPrograms > 0 ? t.kernel.patiently(t, fn) : fn());
    return n <= -512 ? -EINTR : n;
  } catch (e) {
    if (e instanceof Errno) return -e.errno;
    throw e;
  }
}

function* submit(t: Task, id: number, count: number, list: number): Blocking<number> {
  const c = contextArg(t, id);
  if (count < 0) fail(EINVAL);
  for (let i = 0; i < count; i++) {
    try {
      yield* submitOne(t, c, new StructReader(t.mem.read(list + i * 8, 8)).u64());
    } catch (e) {
      if (i > 0 && e instanceof Errno) return i;
      throw e;
    }
  }
  return count;
}

function* getEvents(t: Task, id: number, least: number, most: number, out: number, timeout: number, signalled: number): Blocking<number> {
  const deadline = optionalDeadline(t, timeout);
  const c = contextArg(t, id);
  if (least < 0 || most < 0 || least > most) fail(EINVAL);
  let done = 0;
  for (;;) {
    try {
      done += c.take(t, out + done * EVENT_SIZE, most - done);
    } catch (e) {
      if (done > 0 && e instanceof Errno && e.errno === EFAULT) return done;
      throw e;
    }
    if (done >= least || deadline <= t.kernel.now()) return done;
    if (c.gone) return done > 0 ? done : -EINVAL;
    const why = yield* t.sleep(c.arrived, { deadline });
    if (why === 'signal') return done > 0 ? done : signalled;
  }
}

function cancel(t: Task, id: number, at: number): number {
  t.mem.read(at, CONTROL_SIZE);
  const c = contextArg(t, id);
  for (const p of c.polls) {
    if (p.request.at !== at) continue;
    p.finish(0);
    return -EINPROGRESS;
  }
  return -EINVAL;
}

export const aioCalls: Table = {
  io_setup: (t, count, out) => setup(t, count % 2 ** 32 >>> 0, out),
  io_destroy: (t, id) => destroy(t, id),
  io_submit: (t, id, count, list) => submit(t, id, count, list),
  io_cancel: (t, id, at) => cancel(t, id, at),
  io_getevents: (t, id, least, most, out, timeout) => getEvents(t, id, least, most, out, timeout, -EINTR),
  io_pgetevents: (t, id, least, most, out, timeout, maskArg) => {
    if (maskArg !== 0) {
      const r = new StructReader(t.mem.read(maskArg, 16));
      const mask = r.u64();
      const size = r.u64();
      if (mask !== 0) useMask(t, readMask(t, mask, size));
    }
    return getEvents(t, id, least, most, out, timeout, -EINTR);
  },
};
