/** Lets unmodified programs of this machine use the network of src/net, see remote.c. */
import { execFileSync, spawn } from 'node:child_process';
import * as fs from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import type { FileTable, ProcessIdentity, TaskContext } from '../../../src/kernel/context.ts';
import { Cred } from '../../../src/kernel/cred.ts';
import type { UserNamespace } from '../../../src/kernel/cred.ts';
import { EADDRINUSE, EBADF, ECONNREFUSED, EFAULT, EINVAL, EMFILE, ENAMETOOLONG, ENOENT, Errno, fail } from '../../../src/kernel/errno.ts';
import { UserBuf } from '../../../src/kernel/iobuf.ts';
import type { IoBuf, UserMemory } from '../../../src/kernel/iobuf.ts';
import type { SyscallName } from '../../../src/kernel/nr.ts';
import { POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLOUT, POLLPRI, POLLRDBAND, POLLRDNORM, POLLWRBAND, POLLWRNORM, WaitQueue } from '../../../src/kernel/wait.ts';
import type { Blocking, Maybe, SleepOptions, WakeReason } from '../../../src/kernel/wait.ts';
import { fromBytes, toBytes, view } from '../../../src/lib/bytes.ts';
import { OpenFile } from '../../../src/fs/vfs.ts';
import type { Inode } from '../../../src/fs/vfs.ts';
import { NetNamespace } from '../../../src/net/namespace.ts';
import { procNetFiles } from '../../../src/net/procfs.ts';
import { SocketInode } from '../../../src/net/sockfs.ts';
import { netSysctls } from '../../../src/net/sysctl.ts';
import type { NetSysctl } from '../../../src/net/sysctl.ts';
import { openTun } from '../../../src/net/tun.ts';
import { socketSyscalls } from '../../../src/net/syscalls.ts';
import { RealKernel } from './realtime.ts';

const EVENT = 184;
const [RESPOND, CONTINUE, ADD_SOCKET, GET_FILE, ADD_FILE, CLOSE_FILE, POLL, KILL, LOOKUP, VALID] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
/** In the order of remote.c. */
const CALLS = [
  'socket', 'socketpair', 'bind', 'listen', 'accept', 'accept4', 'connect', 'getsockname', 'getpeername',
  'sendto', 'recvfrom', 'setsockopt', 'getsockopt', 'shutdown', 'sendmsg', 'recvmsg', 'sendmmsg', 'recvmmsg',
  'read', 'write', 'readv', 'writev', 'ioctl', 'fcntl', 'ppoll', 'pselect6', 'openat', 'poll', 'select', 'open',
] as const;
const O_NONBLOCK = 0o4000;
const FIONBIO = 0x5421;

/** Memory of another process. */
class RemoteMemory implements UserMemory {
  private readonly fd: number;
  private readonly small = new Uint8Array(8);
  private readonly dv = view(this.small);
  constructor(tid: number) {
    this.fd = fs.openSync(`/proc/${tid}/mem`, 'r+');
  }
  close(): void {
    fs.closeSync(this.fd);
  }
  readSome(addr: number, dst: Uint8Array): number {
    let done = 0;
    try {
      while (done < dst.length) {
        const n = fs.readSync(this.fd, dst, done, dst.length - done, addr + done);
        if (n <= 0) break;
        done += n;
      }
    } catch {
      // The rest is not mapped.
    }
    return done;
  }
  writeSome(addr: number, src: Uint8Array): number {
    let done = 0;
    try {
      while (done < src.length) {
        const n = fs.writeSync(this.fd, src, done, src.length - done, addr + done);
        // Nothing can be written once the process is gone.
        if (n <= 0) break;
        done += n;
      }
    } catch {
      // Same.
    }
    return done;
  }
  readInto(addr: number, dst: Uint8Array): void {
    if (this.readSome(addr, dst) !== dst.length) fail(EFAULT);
  }
  read(addr: number, length: number): Uint8Array {
    const b = new Uint8Array(length);
    this.readInto(addr, b);
    return b;
  }
  write(addr: number, data: Uint8Array): void {
    if (this.writeSome(addr, data) !== data.length) fail(EFAULT);
  }
  zero(addr: number, length: number): void {
    this.write(addr, new Uint8Array(length));
  }
  private get(addr: number, n: number): DataView {
    this.readInto(addr, this.small.subarray(0, n));
    return this.dv;
  }
  readU8(a: number): number {
    return this.get(a, 1).getUint8(0);
  }
  readU16(a: number): number {
    return this.get(a, 2).getUint16(0, true);
  }
  readU32(a: number): number {
    return this.get(a, 4).getUint32(0, true);
  }
  readI32(a: number): number {
    return this.get(a, 4).getInt32(0, true);
  }
  readI64(a: number): number {
    return Number(this.get(a, 8).getBigInt64(0, true));
  }
  readU64(a: number): number {
    return Number(this.get(a, 8).getBigUint64(0, true));
  }
  readBig(a: number): bigint {
    return this.get(a, 8).getBigUint64(0, true);
  }
  writeU8(a: number, v: number): void {
    this.write(a, Uint8Array.of(v));
  }
  writeU16(a: number, v: number): void {
    this.write(a, Uint8Array.of(v, v >> 8));
  }
  writeU32(a: number, v: number): void {
    this.dv.setUint32(0, v, true);
    this.write(a, this.small.subarray(0, 4));
  }
  writeU64(a: number, v: number | bigint): void {
    this.dv.setBigUint64(0, BigInt.asUintN(64, BigInt(v)), true);
    this.write(a, this.small);
  }
  /** The program is stopped while we work, and all of its memory is there. */
  expect(): void {}
  readString(addr: number, max = 4096): string {
    const b = new Uint8Array(max);
    const n = this.readSome(addr, b);
    const end = b.subarray(0, n).indexOf(0);
    if (end >= 0) return fromBytes(b, 0, end);
    return fail(n < max ? EFAULT : ENAMETOOLONG);
  }
}

/** A file of the real kernel that travels through one of our sockets. */
class ForeignFile extends OpenFile {
  readonly handle: number;
  private readonly runner: Run;
  constructor(runner: Run, inode: Inode, handle: number) {
    super(inode, null, 2);
    this.runner = runner;
    this.handle = handle;
  }
  override release(): void {
    this.runner.command(CLOSE_FILE, this.handle);
  }
}

/** A text of /proc or /sys, or a setting that can be written. */
class TextFile extends OpenFile {
  private text: string;
  private readonly store: NetSysctl['set'];
  constructor(inode: Inode, text: string, store: NetSysctl['set']) {
    super(inode, null, 2);
    this.text = text;
    this.store = store;
  }
  override read(_task: TaskContext, buf: IoBuf): number {
    const n = buf.put(toBytes(this.text.slice(0, buf.left)));
    this.text = this.text.slice(n);
    return n;
  }
  override write(_task: TaskContext, buf: IoBuf): number {
    const b = buf.takeAll();
    if (!this.store) return -EINVAL;
    return b.length === 0 ? 0 : (this.store(fromBytes(b)) ?? b.length);
  }
}

/** The descriptor that the real kernel would give out next. */
function freeDescriptor(tid: number, min: number): number {
  const used = new Set(fs.readdirSync(`/proc/${tid}/fd`).map(Number));
  let fd = min;
  while (used.has(fd)) fd++;
  const most = Number(/^Max open files\s+(\d+)/m.exec(fs.readFileSync(`/proc/${tid}/limits`, 'latin1'))![1]);
  return fd < most ? fd : fail(EMFILE);
}
const link = (path: string): string => {
  try {
    return fs.readlinkSync(path);
  } catch {
    return '';
  }
};

class RemoteTask implements TaskContext {
  readonly kernel: RealKernel;
  readonly tid: number;
  readonly pid: number;
  readonly mem: RemoteMemory;
  readonly cred: Cred;
  readonly identity: ProcessIdentity;
  readonly netns: NetNamespace;
  readonly files: FileTable;
  signalled = false;
  readonly signalQueue = new WaitQueue();
  /** Files of the real kernel that this call looked up. They are given back when it ends. */
  private readonly borrowed: ForeignFile[] = [];
  private readonly run: Run;

  constructor(run: Run, id: bigint, tid: number, pid: number) {
    this.run = run;
    this.kernel = run.world.kernel;
    this.tid = tid;
    this.pid = pid;
    this.mem = new RemoteMemory(tid);
    const status = fs.readFileSync(`/proc/${tid}/status`, 'latin1');
    const [uid, euid, suid, fsuid] = /Uid:\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)/.exec(status)!.slice(1).map(Number);
    const [gid, egid, sgid, fsgid] = /Gid:\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)/.exec(status)!.slice(1).map(Number);
    const effective = BigInt(`0x${/CapEff:\s+(\w+)/.exec(status)![1]}`);
    this.cred = new Cred(this.kernel.initUserns, { uid, euid, suid, fsuid, gid, egid, sgid, fsgid, effective, permitted: effective });
    this.identity = run.world.identity(pid);
    this.netns = run.world.namespaceOf(link(`/proc/${tid}/ns/net`));
    this.files = {
      get: (fd) => {
        const file = run.fileAt(tid, fd);
        if (file instanceof ForeignFile) this.borrowed.push(file);
        return file;
      },
      reserve: (min = 0) => freeDescriptor(tid, min),
      install: (file, closeOnExec) => run.install(id, file, closeOnExec),
      installLater: function* (work, closeOnExec) {
        const file = yield* work;
        return typeof file === 'number' ? file : run.install(id, file, closeOnExec);
      },
      close: () => 0,
    };
  }
  finish(): void {
    for (const f of this.borrowed) f.drop();
    this.mem.close();
  }
  capable(cap: number, ns: UserNamespace = this.kernel.initUserns): boolean {
    return this.cred.capable(cap, ns);
  }
  limit(resource: number): number {
    return resource === 7 ? 1024 : Infinity;
  }
  raise(signal: number): void {
    this.run.command(KILL, this.pid, signal);
  }
  sleep(queues: WaitQueue | readonly WaitQueue[], options?: SleepOptions): Blocking<WakeReason> {
    return this.kernel.sleep(this, queues, options);
  }
  interrupt(): void {
    this.signalled = true;
    this.signalQueue.wakeAll();
  }
  findProcess(pid: number): ProcessIdentity | null {
    return fs.existsSync(`/proc/${pid}`) ? this.run.world.identity(pid) : null;
  }
  findNetns(how: 'pid' | 'fd', n: number): NetNamespace | null {
    const name = link(how === 'pid' ? `/proc/${n}/ns/net` : `/proc/${this.tid}/fd/${n}`);
    return name.startsWith('net:') ? this.run.world.namespaceOf(name) : null;
  }
  private real(path: string): string {
    return path.startsWith('/') ? path : resolve(link(`/proc/${this.tid}/cwd`), path);
  }
  createSocketFile(path: string): Inode {
    const at = this.real(path);
    try {
      fs.closeSync(fs.openSync(at, 'wx'));
    } catch (e) {
      const { code, errno } = e as NodeJS.ErrnoException;
      fail(code === 'EEXIST' ? EADDRINUSE : -errno!);
    }
    const inode = new SocketInode(this.netns.stack.sockfs, fs.statSync(at).ino, 0o140755);
    this.run.world.socketFiles.set(inode.ino, inode);
    return inode;
  }
  findSocketFile(path: string): Inode {
    let ino: number;
    try {
      ({ ino } = fs.statSync(this.real(path)));
    } catch (e) {
      return fail(-(e as NodeJS.ErrnoException).errno!);
    }
    return this.run.world.socketFiles.get(ino) ?? fail(ECONNREFUSED);
  }
}

/** The network that programs see. Programs in the same real namespace share one of ours. */
export class RealWorld {
  readonly kernel = new RealKernel();
  readonly socketFiles = new Map<number, Inode>();
  private readonly namespaces = new Map<string, NetNamespace>();
  private readonly identities = new Map<number, ProcessIdentity>();
  private nextInum = 4026532000;
  /** Files of /proc/net and /proc/sys/net. */
  textFile(ns: NetNamespace, path: string): { text: string; store?: NetSysctl['set'] } | null {
    const name = /^\/proc\/(?:self\/|thread-self\/|\d+\/)?net\/([\w/]+)$/.exec(path)?.[1];
    const file = name && procNetFiles(ns)[name];
    if (file) return { text: file() };
    const s = netSysctls(ns).find((o) => `/proc/sys/${o.path}` === path);
    return s ? { text: `${s.get()}\n`, store: s.set ?? undefined } : null;
  }

  /** The namespace where programs start. Its loopback device is up. */
  readonly home: NetNamespace;
  /** Set when a program starts, whose real namespace we have not seen yet. */
  starting: NetNamespace | null = null;

  /** Most records come from a machine without IPv6. */
  private readonly ipv6: boolean;

  constructor(ipv6 = false) {
    this.ipv6 = ipv6;
    // The first namespace of a system is special. What was recorded ran in a later one.
    new NetNamespace(this.nextInum++, this.kernel, this.kernel.initUserns);
    this.home = this.namespaceOf('net:[0]');
    this.home.setUp(this.home.lo, true);
  }
  /** Our counterpart of a real namespace. */
  namespaceOf(name: string): NetNamespace {
    let ns = this.namespaces.get(name);
    if (!ns) this.namespaces.set(name, (ns = this.starting ?? new NetNamespace(this.nextInum++, this.kernel, this.kernel.initUserns)));
    if (!this.ipv6) ns.sysctl.default6.disable_ipv6 = 1;
    this.starting = null;
    return ns;
  }
  identity(pid: number): ProcessIdentity {
    let i = this.identities.get(pid);
    if (!i) this.identities.set(pid, (i = { pidSeenBy: () => pid }));
    return i;
  }
}

export interface Outcome {
  out: string;
  status: number;
}

class Run {
  readonly world: RealWorld;
  private readonly events: number;
  private readonly commands: number;
  private readonly replies: number;
  private readonly files = new Map<number, OpenFile>();
  /** Calls that did not end yet, by thread. */
  private readonly waiting = new Map<number, { id: bigint; task: RemoteTask }>();
  extra = 0;
  ended: ((status: number) => void) | null = null;

  constructor(world: RealWorld, dir: string) {
    this.world = world;
    this.events = fs.openSync(join(dir, 'events'), 'r+');
    this.commands = fs.openSync(join(dir, 'commands'), 'r+');
    this.replies = fs.openSync(join(dir, 'replies'), 'r+');
    this.listen();
    // Programs that were killed do not say goodbye.
    const watch = setInterval(() => {
      for (const [tid, w] of this.waiting) if (!this.command(VALID, w.id)) this.forget(tid);
    }, 50);
    this.stop = () => {
      clearInterval(watch);
      for (const tid of [...this.waiting.keys()]) this.forget(tid);
      for (const f of this.files.values()) f.drop();
      this.files.clear();
    };
  }
  readonly stop: () => void;
  close(): void {
    // The reader is woken with a last event.
    this.closing = true;
    fs.writeSync(this.events, new Uint8Array(EVENT));
  }
  private closing = false;

  private listen(): void {
    const buf = Buffer.alloc(EVENT);
    const next = (): void =>
      fs.read(this.events, buf, 0, EVENT, null, (e, n) => {
        if (e || n !== EVENT || this.closing) {
          for (const fd of [this.events, this.commands, this.replies]) fs.closeSync(fd);
          return;
        }
        const kind = buf.readUInt32LE(0);
        if (kind === 1) this.onCall(buf);
        else if (kind === 2) {
          const ino = Number(buf.readBigInt64LE(24));
          const f = this.files.get(ino);
          this.files.delete(ino);
          f?.drop();
          this.world.kernel.run();
        } else this.ended?.(buf.readInt32LE(4));
        next();
      });
    next();
  }

  command(op: number, a: number | bigint = 0, b = 0, c = 0): number {
    const m = Buffer.alloc(40);
    m.writeBigUInt64LE(BigInt(op), 0);
    m.writeBigUInt64LE(BigInt.asUintN(64, BigInt(a)), 8);
    m.writeBigInt64LE(BigInt(b), 16);
    m.writeBigInt64LE(BigInt(c), 24);
    fs.writeSync(this.commands, m);
    const r = Buffer.alloc(16);
    fs.readSync(this.replies, r, 0, 16, null);
    this.extra = Number(r.readBigInt64LE(8));
    return Number(r.readBigInt64LE(0));
  }

  fileAt(tid: number, fd: number): OpenFile {
    const ino = this.command(LOOKUP, tid, fd);
    if (ino > 0) return this.files.get(ino)!;
    if (ino < 0) return fail(EBADF);
    const handle = this.command(GET_FILE, tid, fd);
    if (handle < 0) return fail(EBADF);
    return new ForeignFile(this, new SocketInode(this.world.namespaceOf('net:[0]').stack.sockfs, handle, 0o100644), handle);
  }
  install(id: bigint, file: OpenFile, closeOnExec: boolean): number {
    if (file instanceof ForeignFile) {
      const fd = this.command(ADD_FILE, id, file.handle, closeOnExec ? 1 : 0);
      file.drop();
      return fd < 0 ? fail(-fd) : fd;
    }
    const fd = this.command(ADD_SOCKET, id, closeOnExec ? 1 : 0);
    if (fd < 0) return fail(-fd);
    this.files.set(this.extra, file);
    return fd;
  }

  private forget(tid: number): void {
    const w = this.waiting.get(tid);
    if (!w) return;
    this.waiting.delete(tid);
    w.task.interrupt();
    this.world.kernel.run();
  }

  private onCall(b: Buffer): void {
    const name = CALLS[b.readInt32LE(4)]!;
    const id = b.readBigUInt64LE(8);
    const tid = b.readInt32LE(16);
    const pid = b.readInt32LE(20);
    const ino = Number(b.readBigInt64LE(24));
    const args: number[] = [];
    for (let i = 0; i < 6; i++) args.push(Number(b.readBigInt64LE(32 + i * 8)));
    const path = b.toString('latin1', 80, b.indexOf(0, 80));
    this.forget(tid);
    let task: RemoteTask;
    try {
      task = new RemoteTask(this, id, tid, pid);
    } catch {
      return; // It is gone already.
    }
    this.waiting.set(tid, { id, task });
    let routine: Maybe<number | null>;
    const failed = (e: unknown): number => {
      if (e instanceof Errno) return -e.errno;
      console.error(`${name}(${args.join(', ')})`, e);
      return -38;
    };
    try {
      routine = this.dispatch(task, name, args, ino, path);
    } catch (e) {
      routine = failed(e);
    }
    this.world.kernel.drive(routine, (value, error) => {
      if (this.waiting.get(tid)?.id === id) this.waiting.delete(tid);
      task.finish();
      const r = error === undefined ? value! : failed(error);
      if (process.env.NET_TRACE) console.error(`[${pid}] ${name}(${args.slice(0, 4).join(', ')}) ${path} = ${r === null ? '?' : r < 0 ? new Errno(-r).name : r}`);
      if (r === null) this.command(CONTINUE, id);
      else this.command(RESPOND, id, r < 0 ? 0 : r, r < 0 ? r : 0);
    });
    this.world.kernel.run();
  }

  private dispatch(task: RemoteTask, name: (typeof CALLS)[number], args: number[], ino: number, path: string): Maybe<number | null> {
    const [a, b, c, d, e, f] = args as [number, number, number, number, number, number];
    const file = this.files.get(ino);
    const { mem } = task;
    switch (name) {
      case 'read': return file!.read(task, UserBuf.of(mem, b, c), 0, file!.nonBlocking);
      case 'write': return file!.write(task, UserBuf.of(mem, b, c), 0, file!.nonBlocking);
      case 'readv': return file!.read(task, new UserBuf(mem, vecs(mem, b, c)), 0, file!.nonBlocking);
      case 'writev': return file!.write(task, new UserBuf(mem, vecs(mem, b, c)), 0, file!.nonBlocking);
      case 'ioctl':
        if ((b >>> 0) === FIONBIO) {
          this.setNonBlocking(file!, mem.readU32(c) !== 0);
          return 0;
        }
        return file!.ioctl(task, b >>> 0, c);
      case 'fcntl':
        if (b === 4) this.setNonBlocking(file!, (c & O_NONBLOCK) !== 0);
        else if (b === 3) return file!.flags;
        return null;
      case 'open':
      case 'openat': {
        if (path === '/dev/net/tun') return this.install(this.waiting.get(task.tid)!.id, openTun(task, new SocketInode(task.netns.stack.sockfs, 9, 0o20666), null), true);
        const text = this.world.textFile(task.netns, path);
        if (!text) return -ENOENT;
        return this.install(task === null ? 0n : this.waiting.get(task.tid)!.id, new TextFile(new SocketInode(task.netns.stack.sockfs, 9, 0o100444), text.text, text.store ?? null), false);
      }
      case 'poll':
      case 'ppoll': {
        let deadline = c < 0 ? Infinity : task.kernel.now() + (c | 0) * 1e6;
        if (name === 'poll' && (c | 0) < 0) deadline = Infinity;
        if (name === 'ppoll') deadline = c === 0 ? Infinity : task.kernel.now() + mem.readI64(c) * 1e9 + mem.readI64(c + 8);
        return this.poll(task, a, b, deadline);
      }
      case 'select':
      case 'pselect6': {
        const unit = name === 'select' ? 1e3 : 1;
        const deadline = e === 0 ? Infinity : task.kernel.now() + mem.readI64(e) * 1e9 + mem.readI64(e + 8) * unit;
        return this.select(task, a, [b, c, d], deadline);
      }
      default: return socketSyscalls[name as SyscallName]!(task, a, b, c, d, e, f);
    }
  }
  private setNonBlocking(file: OpenFile, on: boolean): void {
    file.flags = on ? file.flags | O_NONBLOCK : file.flags & ~O_NONBLOCK;
  }

  /** Waits for a mixture of our files and real ones. The latter are asked again and again. */
  private *watch(task: RemoteTask, wanted: { fd: number; events: number; got: number }[], deadline: number): Blocking<number> {
    const files = wanted.map((w) => {
      const ino = w.fd < 0 ? -2 : this.command(LOOKUP, task.tid, w.fd);
      return ino > 0 ? this.files.get(ino)! : ino;
    });
    const foreign = files.some((f) => f === 0);
    let pause = 0.2e6;
    for (;;) {
      let ready = 0;
      wanted.forEach((w, i) => {
        const f = files[i]!;
        if (f === -2) w.got = 0;
        else if (f === -1) w.got = POLLNVAL;
        else if (f === 0) w.got = this.command(POLL, task.tid, w.fd, w.events);
        else w.got = (f as OpenFile).poll(task) & (w.events | POLLERR | POLLHUP);
        if (w.got) ready++;
      });
      const now = task.kernel.now();
      if (ready > 0 || now >= deadline) return ready;
      const queues = files.flatMap((f) => (typeof f === 'object' ? [...f.pollQueues(task)] : []));
      pause = Math.min(pause * 1.5, 20e6);
      const why = yield* task.sleep(queues, { deadline: foreign ? Math.min(deadline, now + pause) : deadline });
      if (why === 'signal') return -4;
    }
  }
  private *poll(task: RemoteTask, at: number, count: number, deadline: number): Blocking<number> {
    const wanted = [];
    for (let i = 0; i < count; i++) wanted.push({ fd: task.mem.readI32(at + i * 8), events: task.mem.readU16(at + i * 8 + 4), got: 0 });
    const n = yield* this.watch(task, wanted, deadline);
    if (n >= 0) wanted.forEach((w, i) => task.mem.writeU16(at + i * 8 + 6, w.got));
    return n;
  }
  private *select(task: RemoteTask, count: number, sets: number[], deadline: number): Blocking<number> {
    const masks = [POLLIN | POLLRDNORM | POLLRDBAND | POLLHUP | POLLERR, POLLOUT | POLLWRNORM | POLLWRBAND | POLLERR, POLLPRI];
    const size = Math.ceil(count / 64) * 8;
    const bits = sets.map((s) => (s === 0 ? null : task.mem.read(s, size)));
    const wanted: { fd: number; events: number; got: number }[] = [];
    for (let fd = 0; fd < count; fd++) {
      let events = 0;
      bits.forEach((b, i) => {
        if (b && b[fd >> 3]! & (1 << (fd & 7))) events |= masks[i]!;
      });
      if (events) wanted.push({ fd, events, got: 0 });
    }
    // Hang-ups that nobody asked for do not count, so ask until something fits.
    const n = yield* this.watch(task, wanted, deadline);
    if (n < 0) return n;
    if (wanted.some((w) => w.got & POLLNVAL)) return -EBADF;
    let total = 0;
    bits.forEach((b, i) => {
      if (!b) return;
      const out = new Uint8Array(size);
      for (const w of wanted) {
        if (!(b[w.fd >> 3]! & (1 << (w.fd & 7))) || !(w.got & masks[i]!)) continue;
        out[w.fd >> 3]! |= 1 << (w.fd & 7);
        total++;
      }
      task.mem.write(sets[i]!, out);
    });
    return total;
  }
}

function vecs(mem: UserMemory, at: number, count: number): { addr: number; length: number }[] {
  const list = [];
  for (let i = 0; i < count; i++) list.push({ addr: mem.readU64(at + i * 16), length: mem.readU64(at + i * 16 + 8) });
  return list;
}

let helper: string | null | undefined;
/** The helper program, or null when this machine cannot run it. */
export function remoteHelper(): string | null {
  if (helper !== undefined) return helper;
  helper = null;
  if (process.platform !== 'linux' || process.getuid?.() !== 0) return helper;
  try {
    const out = join(fs.mkdtempSync(join(tmpdir(), 'linux-ts-')), 'remote');
    execFileSync('gcc', ['-O1', '-o', out, join(import.meta.dirname, 'remote.c')], { stdio: 'pipe' });
    execFileSync('unshare', ['-n', 'true'], { stdio: 'pipe' });
    helper = out;
  } catch {
    // Not possible here.
  }
  return helper;
}

/** Run a command against our network. It starts in a fresh real namespace, so it can do no harm. */
export async function runRemote(world: RealWorld, command: string[], env: Record<string, string> = {}): Promise<Outcome> {
  world.starting = world.home;
  const dir = fs.mkdtempSync(join(tmpdir(), 'linux-ts-run-'));
  execFileSync('mkfifo', ['events', 'commands', 'replies'].map((n) => join(dir, n)));
  const run = new Run(world, dir);
  try {
    const child = spawn('unshare', ['-n', remoteHelper()!, join(dir, 'events'), join(dir, 'commands'), join(dir, 'replies'), ...command], {
      env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'],
    });
    let out = '';
    child.stdout.on('data', (d: Buffer) => (out += d.toString('latin1')));
    child.stderr.on('data', (d: Buffer) => (out += d.toString('latin1')));
    const closed = Promise.all([child.stdout, child.stderr].map((s) => new Promise((r) => s.on('close', r))));
    const status = await new Promise<number>((r) => {
      run.ended = r;
      child.on('exit', (code) => r(code ?? 255));
    });
    run.stop();
    child.kill('SIGTERM');
    await closed;
    return { out, status };
  } finally {
    run.close();
    fs.rmSync(dir, { recursive: true });
  }
}

/** The same command on the real kernel, in a namespace of its own whose loopback device is up. */
export async function runNative(command: string[], env: Record<string, string> = {}): Promise<Outcome> {
  const up = "import fcntl,socket,struct\ns=socket.socket(2,2)\nfcntl.ioctl(s,0x8914,struct.pack('16sh14x',b'lo',1))";
  const child = spawn('unshare', ['-n', 'sh', '-c', 'python3 -c "$0"; exec "$@"', up, ...command], { env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
  let out = '';
  child.stdout.on('data', (d: Buffer) => (out += d.toString('latin1')));
  child.stderr.on('data', (d: Buffer) => (out += d.toString('latin1')));
  const status = await new Promise<number>((r) => child.on('close', (code) => r(code ?? 255)));
  return { out, status };
}
