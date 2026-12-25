/**
 * One entry of a submission queue at work.
 *
 * It does what a system call does, and runs the same code for it. The thread
 * that it hands to that code is a stand-in for the one that submitted it: with
 * the same rights and files, but with a sleep of its own.
 */
import type { OpenFile } from '../../fs/vfs.ts';
import type { ByteString } from '../../lib/bytes.ts';
import type { Cred } from '../cred.ts';
import type { FileTable } from '../context.ts';
import { ECANCELED, EFAULT, EINTR, Errno, fail, RESTART_IF_ALLOWED } from '../errno.ts';
import type { UserMemory } from '../iobuf.ts';
import type { Timer } from '../services.ts';
import type { Task } from '../task.ts';
import { PageNeeded } from '../../mm/watch.ts';
import { isBlocking, WaitQueue } from '../wait.ts';
import type { Blocking, Maybe, SleepOptions, Waiter, WakeReason } from '../wait.ts';
import { FILE_INDEX_ALLOC, OPS, SQE_CQE_SKIP_SUCCESS, SQE_IO_HARDLINK } from './abi.ts';
import type { OpName, Sqe } from './abi.ts';
import type { Op } from './ops.ts';
import type { Node, Ring } from './ring.ts';

/** Numbers under which a request knows the files that its entry names. No program can use them. */
export const FILE = -1001;
export const OTHER_FILE = -1002;

/** Where values of the kernel lie for calls that want an address. Behind everything that a program can map. */
const OWN = 2 ** 46;

/** The memory of the program, except that what was read at submission stays as it was. */
export class RequestMemory implements UserMemory {
  readonly space: UserMemory;
  private readonly pieces: { at: number; bytes: Uint8Array; view: DataView }[] = [];
  private next = OWN;

  constructor(space: UserMemory) {
    this.space = space;
  }
  private piece(at: number, length: number): { view: DataView; bytes: Uint8Array; off: number } | null {
    for (const p of this.pieces) if (at >= p.at && at + length <= p.at + p.bytes.length) return { view: p.view, bytes: p.bytes, off: at - p.at };
    return null;
  }
  private add(at: number, bytes: Uint8Array): void {
    this.pieces.unshift({ at, bytes, view: new DataView(bytes.buffer, bytes.byteOffset, bytes.length) });
  }
  /** The program may use this memory again as soon as the entry is submitted. */
  keep(at: number, length: number): void {
    if (length > 0) this.add(at, this.space.read(at, length));
  }
  keepString(at: number, max = 4096): void {
    const s = this.space.readString(at, max);
    this.keep(at, s.length + 1);
  }
  /** Give the kernel's own bytes an address. */
  own(bytes: Uint8Array): number {
    const at = this.next;
    this.next += bytes.length + 64;
    this.add(at, bytes);
    return at;
  }

  read(at: number, length: number): Uint8Array {
    const p = this.piece(at, length);
    return p ? p.bytes.slice(p.off, p.off + length) : this.space.read(at, length);
  }
  readInto(at: number, dst: Uint8Array): void {
    const p = this.piece(at, dst.length);
    if (p) dst.set(p.bytes.subarray(p.off, p.off + dst.length));
    else this.space.readInto(at, dst);
  }
  readSome(at: number, dst: Uint8Array): number {
    const p = this.piece(at, dst.length);
    if (!p) return this.space.readSome(at, dst);
    dst.set(p.bytes.subarray(p.off, p.off + dst.length));
    return dst.length;
  }
  write(at: number, data: Uint8Array): void {
    const p = at >= OWN ? this.piece(at, data.length) : null;
    if (p) p.bytes.set(data, p.off);
    else this.space.write(at, data);
  }
  writeSome(at: number, src: Uint8Array): number {
    if (at < OWN) return this.space.writeSome(at, src);
    this.write(at, src);
    return src.length;
  }
  zero(at: number, length: number): void {
    if (at >= OWN) this.write(at, new Uint8Array(length));
    else this.space.zero(at, length);
  }
  readU8(at: number): number {
    const p = this.piece(at, 1);
    return p ? p.view.getUint8(p.off) : this.space.readU8(at);
  }
  readU16(at: number): number {
    const p = this.piece(at, 2);
    return p ? p.view.getUint16(p.off, true) : this.space.readU16(at);
  }
  readU32(at: number): number {
    const p = this.piece(at, 4);
    return p ? p.view.getUint32(p.off, true) : this.space.readU32(at);
  }
  readI32(at: number): number {
    return this.readU32(at) | 0;
  }
  readI64(at: number): number {
    const p = this.piece(at, 8);
    return p ? p.view.getUint32(p.off, true) + p.view.getInt32(p.off + 4, true) * 2 ** 32 : this.space.readI64(at);
  }
  readU64(at: number): number {
    const p = this.piece(at, 8);
    return p ? p.view.getUint32(p.off, true) + p.view.getUint32(p.off + 4, true) * 2 ** 32 : this.space.readU64(at);
  }
  readBig(at: number): bigint {
    const p = this.piece(at, 8);
    return p ? p.view.getBigUint64(p.off, true) : this.space.readBig(at);
  }
  writeU8(at: number, v: number): void {
    const p = at >= OWN ? this.piece(at, 1) : null;
    if (p) p.view.setUint8(p.off, v);
    else this.space.writeU8(at, v);
  }
  writeU16(at: number, v: number): void {
    const p = at >= OWN ? this.piece(at, 2) : null;
    if (p) p.view.setUint16(p.off, v, true);
    else this.space.writeU16(at, v);
  }
  writeU32(at: number, v: number): void {
    const p = at >= OWN ? this.piece(at, 4) : null;
    if (p) p.view.setUint32(p.off, v, true);
    else this.space.writeU32(at, v);
  }
  writeU64(at: number, v: number | bigint): void {
    const p = at >= OWN ? this.piece(at, 8) : null;
    if (p) p.view.setBigUint64(p.off, BigInt.asUintN(64, BigInt(v)), true);
    else this.space.writeU64(at, v);
  }
  expect(at: number, length: number): void {
    if (at < OWN) this.space.expect(at, length);
  }
  readString(at: number, max?: number, tooLong?: number): ByteString {
    for (const p of this.pieces) {
      if (at < p.at || at >= p.at + p.bytes.length) continue;
      const end = p.bytes.indexOf(0, at - p.at);
      if (end < 0) break;
      let s = '';
      for (let i = at - p.at; i < end; i++) s += String.fromCharCode(p.bytes[i]!);
      return s;
    }
    return this.space.readString(at, max, tooLong);
  }
}

/** The files of the thread, together with those that the entry names in other ways. New ones may go to the ring instead. */
class RequestFiles implements FileTable {
  private readonly request: Request;
  constructor(request: Request) {
    this.request = request;
  }
  private get real(): Task['files'] {
    return this.request.owner.files;
  }
  get(fd: number, allowPath?: boolean): OpenFile {
    const { request } = this;
    if (fd === FILE) return request.file!;
    if (fd === OTHER_FILE) return request.otherFile!;
    return this.real.get(fd, allowPath);
  }
  peek(fd: number): OpenFile | undefined {
    return this.real.peek(fd);
  }
  reserve(min?: number): number {
    return this.request.slot === 0 ? this.real.reserve(min) : 0;
  }
  install(file: OpenFile, closeOnExec: boolean, min?: number): number {
    const { request } = this;
    if (request.slot === 0) return this.real.install(file, closeOnExec, min);
    const slot = request.nextSlot();
    const at = request.ring.install(file, slot);
    return request.tellsPlace && slot !== FILE_INDEX_ALLOC ? slot - 1 : at;
  }
  *installLater<T extends OpenFile | number>(work: Blocking<T>, closeOnExec: boolean): Blocking<number> {
    if (this.request.slot === 0) return yield* this.real.installLater(work, closeOnExec);
    const file = yield* work;
    return typeof file === 'number' ? file : this.install(file, closeOnExec);
  }
  close(fd: number): Maybe<number> {
    return this.real.close(fd);
  }
}

export class Request implements Waiter {
  readonly ring: Ring;
  readonly sqe: Sqe;
  readonly name: OpName | undefined;
  op: Op | null = null;
  /** The thread that submitted it, and who acts for that thread here. */
  readonly owner: Task;
  readonly task: Task;
  readonly mem: RequestMemory;
  data: bigint;
  file: OpenFile | null = null;
  otherFile: OpenFile | null = null;
  /** Where a new file goes in the table of the ring: the number plus 1, 0 for the table of the process. */
  slot = 0;
  /** The program wants to know the place, also when it chose that itself. */
  tellsPlace = false;
  /** Files and buffers of the ring that it uses. */
  readonly nodes: Node<unknown>[] = [];
  /** What it can do without the entry, prepared at submission. */
  plan: unknown = null;
  /** The only result that is a success, for the operations where less is a failure. */
  wanted: number | null = null;

  // ---- its place among others

  /** What starts after it. */
  next: Request | null = null;
  /** Limits its time, see IORING_OP_LINK_TIMEOUT. */
  limit: Request | null = null;
  /** It is part of a chain, so its failure has consequences. */
  linked = false;
  /** It waits for all before it, see IOSQE_IO_DRAIN. The first of a chain does so for the others. */
  drains = false;

  // ---- how it goes

  started = false;
  done = false;
  cancelled = false;
  /** Its thread is gone. */
  orphan = false;
  /** An error that was found at submission. */
  error = 0;
  /** It had to wait. */
  waited = false;
  /** Flags of the result. */
  resultFlags = 0;
  extra: [bigint, bigint] | null = null;
  /** The poll events that it wants to be woken for, 0 for all. */
  interest = 0;
  /** Others change it and wake it here. */
  readonly changed = new WaitQueue();
  private routine: Blocking<number> | null = null;
  private asleep = false;
  private reason: WakeReason | null = null;

  constructor(ring: Ring, sqe: Sqe, owner: Task) {
    this.ring = ring;
    this.sqe = sqe;
    this.owner = owner;
    this.data = sqe.data;
    this.name = OPS[sqe.op];
    this.mem = new RequestMemory(owner.mem);
    const constant = (value: unknown): PropertyDescriptor => ({ value, writable: true });
    this.task = Object.create(owner, {
      mem: constant(this.mem),
      space: constant(owner.space),
      files: constant(new RequestFiles(this)),
      cred: constant(owner.cred),
      resumeCall: constant(null),
      sleep: constant((queues: WaitQueue | readonly WaitQueue[], options?: SleepOptions) => this.sleep(queues, options)),
      interrupted: { get: () => this.cancelled },
      dying: { get: () => this.cancelled },
    }) as Task;
  }
  useCred(cred: Cred): void {
    (this.task as { cred: Cred }).cred = cred;
  }
  /** Where the next new file goes. */
  nextSlot(): number {
    return this.slot === FILE_INDEX_ALLOC ? this.slot : this.slot++;
  }

  // ---- running

  start(): void {
    this.started = true;
    let result: Maybe<number>;
    const { kernel } = this.ring;
    const run = (): Maybe<number> => this.op!.run(this);
    try {
      result = kernel.servedByPrograms > 0 ? kernel.patiently(this.task, run) : run();
    } catch (e) {
      result = this.failure(e);
    }
    if (isBlocking(result)) {
      this.routine = result;
      this.step();
    } else {
      this.finish(result);
    }
  }
  private step(): void {
    if (this.done || !this.routine) return;
    let result: number;
    try {
      const s = this.routine.next();
      if (!s.done) {
        this.waited = true;
        return;
      }
      result = s.value;
    } catch (e) {
      result = this.failure(e);
    }
    this.finish(result);
  }
  private failure(e: unknown): number {
    if (e instanceof Errno) return -e.errno;
    if (e instanceof PageNeeded) return -EFAULT;
    throw e;
  }
  /** End it without letting it do anything more. */
  private abandon(): void {
    if (this.done) return;
    this.cancelled = true;
    this.routine?.return(0);
    this.finish(-ECANCELED);
  }
  finish(result: number): void {
    if (this.done) return;
    if (this.cancelled && (result === -EINTR || result <= -RESTART_IF_ALLOWED)) result = -ECANCELED;
    this.done = true;
    this.routine = null;
    this.ring.finished(this, result);
  }
  /** One of several results. False when there is no room, then it has to be the last one. */
  more(result: number, flags: number): boolean {
    return this.ring.postMore(this, result, flags);
  }
  isFailure(result: number): boolean {
    return this.wanted === null ? result < 0 : result !== this.wanted;
  }
  /** Whether nobody hears about this result. */
  isSilent(failed: boolean): boolean {
    // Neither the end of a time limit nor that it was not needed is a failure.
    return (!failed || this.started && this.name === 'LINK_TIMEOUT') && (this.sqe.flags & SQE_CQE_SKIP_SUCCESS) !== 0;
  }
  get breaks(): boolean {
    return (this.sqe.flags & SQE_IO_HARDLINK) === 0;
  }

  // ---- waiting

  private *sleep(queues: WaitQueue | readonly WaitQueue[], options: SleepOptions = {}): Blocking<WakeReason> {
    if (this.cancelled && !options.uninterruptible) return 'signal';
    const list = queues instanceof WaitQueue ? [queues] : queues;
    this.reason = null;
    this.asleep = !options.uninterruptible;
    for (const q of list) q.add(this, options.exclusive);
    const { deadline } = options;
    let timer: Timer | null = null;
    if (deadline !== undefined && deadline !== Infinity) timer = this.ring.kernel.addTimer(deadline, () => this.wake('timeout'));
    try {
      while (this.reason === null) yield;
    } finally {
      for (const q of list) q.remove(this);
      timer?.cancel();
      this.asleep = false;
    }
    return this.reason;
  }
  /** Let others go first. */
  *pass(): Blocking<void> {
    this.ring.schedule(() => this.step());
    yield;
  }
  notify(events: number): boolean {
    if (events !== 0 && this.interest !== 0 && !(events & this.interest)) return false;
    return this.wake('event');
  }
  private wake(reason: WakeReason): boolean {
    if (this.reason !== null || this.done) return false;
    this.reason = reason;
    this.ring.schedule(() => {
      if (this.orphan && this.name !== 'TIMEOUT') this.abandon();
      else this.step();
    });
    return true;
  }
  /** Give up. It ends right here if it was waiting. */
  cancel(): void {
    this.cancelled = true;
    if (!this.started || this.done) return;
    if (this.asleep && this.reason === null) this.reason = 'signal';
    if (this.reason !== null) this.step();
  }

  /** Let go of everything it used. */
  release(): void {
    this.file?.drop();
    this.otherFile?.drop();
    this.file = this.otherFile = null;
    for (const n of this.nodes.splice(0)) n.drop();
  }
  use<T>(node: Node<T>): T {
    this.nodes.push(node.hold() as Node<unknown>);
    return node.value ?? fail(EFAULT);
  }
}
