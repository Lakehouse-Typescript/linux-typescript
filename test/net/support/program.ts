/** Programs that make socket calls, for tests. */
import { FakeKernel, FakeTask } from '../../support/fake.ts';
import type { FakeTaskOptions, Job } from '../../support/fake.ts';
import type { Inode } from '../../../src/fs/vfs.ts';
import { Errno, errnoName } from '../../../src/kernel/errno.ts';
import type { SyscallName } from '../../../src/kernel/nr.ts';
import { isBlocking } from '../../../src/kernel/wait.ts';
import type { Blocking, Maybe } from '../../../src/kernel/wait.ts';
import { fromBytes, toBytes } from '../../../src/lib/bytes.ts';
import { StructReader, StructWriter } from '../../../src/lib/struct.ts';
import { parseIp } from '../../../src/net/addr.ts';
import { inetAddress, readInet } from '../../../src/net/sockaddr.ts';
import { formatIp } from '../../../src/net/addr.ts';
import { NetNamespace } from '../../../src/net/namespace.ts';
import { socketSyscalls } from '../../../src/net/syscalls.ts';
import { SocketInode } from '../../../src/net/sockfs.ts';

let nextInum = 4026531840;

/** A kernel with one network, whose loopback device is up. */
export class World {
  readonly kernel = new FakeKernel(16);
  readonly ns: NetNamespace;
  readonly files = new Map<string, Inode>();

  constructor(up = true) {
    this.ns = this.namespace(up);
  }
  namespace(up = true): NetNamespace {
    const ns = new NetNamespace(nextInum++, this.kernel, this.kernel.initUserns);
    if (up) ns.setUp(ns.lo, true);
    return ns;
  }
  program(options: FakeTaskOptions = {}): Program {
    return new Program(this, options);
  }
  /** Let `seconds` pass. */
  pass(seconds: number): void {
    this.kernel.run(this.kernel.now() + seconds * 1e9);
  }
  /** Do everything that needs no time. */
  settle(): void {
    this.kernel.run(this.kernel.now());
  }
}

export const inet = (ip: string, port: number): Uint8Array => {
  const parsed = parseIp(ip)!;
  return inetAddress(typeof parsed === 'number' ? 2 : 10, { ip: parsed, port, scope: 0 });
};
export const unix = (path: string): Uint8Array => new StructWriter(2 + path.length).u16(1).raw(toBytes(path)).bytes;
export const showAddress = (b: Uint8Array): string => {
  const family = b[0]! | (b[1]! << 8);
  if (family === 1) return fromBytes(b, 2, b.length);
  if (family === 17) return `device ${b[4]} kind ${b[10]}`;
  const e = readInet(b, family);
  return `${formatIp(e.ip)}:${e.port}`;
};

export interface Received {
  n: number;
  data: Uint8Array;
  text: string;
  from: string;
  flags: number;
  controls: { level: number; type: number; data: Uint8Array }[];
}

type Argument = number | Uint8Array | string;

export const nameOf = (result: number): string | number => (result < 0 ? (errnoName(-result)) : result);

export class Program {
  readonly world: World;
  readonly task: FakeTask;
  private free = 64;

  constructor(world: World, options: FakeTaskOptions) {
    this.world = world;
    this.task = new FakeTask(world.kernel, { netns: world.ns, ...options }, world.files);
    this.task.makeSocketFile = () => new SocketInode(world.ns.stack.sockfs, 5, 0o140755);
  }

  /** Put something into the program's memory. */
  place(b: Uint8Array | string): number {
    if (typeof b === 'string') b = toBytes(b);
    const at = this.room(b.length);
    this.task.mem.write(at, b);
    return at;
  }
  room(size: number): number {
    // Memory is used in a circle. No call keeps an address after it returned.
    if (this.free + size > this.task.mem.bytes.length) this.free = 64;
    const at = this.free;
    this.free = (this.free + size + 15) & ~15;
    return at;
  }

  private begin(name: SyscallName, args: Argument[]): Maybe<number> {
    const [a = 0, b = 0, c = 0, d = 0, e = 0, f = 0] = args.map((x) => (typeof x === 'number' ? x : this.place(x)));
    try {
      const r = socketSyscalls[name]!(this.task, a, b, c, d, e, f);
      return isBlocking(r) ? catching(r) : r;
    } catch (error) {
      if (error instanceof Errno) return -error.errno;
      throw error;
    }
  }
  /** Make a system call and wait for its end. Byte strings are passed by address. */
  call(name: SyscallName, ...args: Argument[]): number {
    return this.world.kernel.complete(this.begin(name, args));
  }
  /** A system call as part of a longer routine, for `kernel.spawn`. */
  *step(name: SyscallName, ...args: Argument[]): Blocking<number> {
    const r = this.begin(name, args);
    return isBlocking(r) ? yield* r : r;
  }
  /** Another thread: the same descriptors, but memory of its own for calls that sleep. */
  thread(): Program {
    const t = new Program(this.world, { netns: this.task.netns });
    (t.task as { files: unknown }).files = this.task.files;
    return t;
  }
  /** Make a system call in the background. */
  start(name: SyscallName, ...args: Argument[]): Job<number> {
    return this.world.kernel.spawn(this.begin(name, args));
  }

  // ---- shorter ways to say it

  socket(family: number, type: number, protocol = 0): number {
    return this.call('socket', family, type, protocol);
  }
  pair(type = 1): [number, number] {
    const at = this.room(8);
    const r = this.call('socketpair', 1, type, 0, at);
    if (r < 0) throw new Error(String(nameOf(r)));
    return [this.task.mem.readI32(at), this.task.mem.readI32(at + 4)];
  }
  bind(fd: number, address: Uint8Array): number {
    return this.call('bind', fd, address, address.length);
  }
  connect(fd: number, address: Uint8Array): number {
    return this.call('connect', fd, address, address.length);
  }
  send(fd: number, data: Uint8Array | string, flags = 0, to?: Uint8Array): number {
    return this.call('sendto', fd, data, data.length, flags, to ?? 0, to?.length ?? 0);
  }
  /** recvfrom. Returns the data, or the name of the error. */
  recv(fd: number, size = 65536, flags = 0): string {
    const at = this.room(size);
    const n = this.call('recvfrom', fd, at, size, flags, 0, 0);
    return n < 0 ? String(nameOf(n)) : fromBytes(this.task.mem.read(at, Math.min(n, size)));
  }
  recvBytes(fd: number, size = 65536, flags = 0): Uint8Array {
    const at = this.room(size);
    const n = this.call('recvfrom', fd, at, size, flags, 0, 0);
    if (n < 0) throw new Error(String(nameOf(n)));
    return this.task.mem.read(at, n);
  }
  sendmsg(fd: number, data: Uint8Array | string, controls: { level: number; type: number; data: Uint8Array }[], flags = 0, to?: Uint8Array): number {
    return this.call('sendmsg', fd, this.header([data], controls, to), flags);
  }
  header(parts: (Uint8Array | string)[], controls: { level: number; type: number; data: Uint8Array }[] = [], to?: Uint8Array): number {
    const iov = new StructWriter(parts.length * 16);
    for (const p of parts) iov.u64(this.place(p)).u64(p.length);
    const raw = concatControls(controls);
    const w = new StructWriter(56);
    w.u64(to ? this.place(to) : 0).u32(to?.length ?? 0).u32(0).u64(this.place(iov.bytes)).u64(parts.length);
    w.u64(raw.length ? this.place(raw) : 0).u64(raw.length).u32(0);
    return this.place(w.bytes);
  }
  recvmsg(fd: number, size = 65536, flags = 0, controlSize = 1024): Received | string {
    const { mem } = this.task;
    const data = this.room(size);
    const name = this.room(128);
    const control = this.room(controlSize);
    const iov = this.place(new StructWriter(16).u64(data).u64(size).bytes);
    const h = this.place(new StructWriter(56).u64(name).u32(128).u32(0).u64(iov).u64(1).u64(control).u64(controlSize).u32(0).bytes);
    const n = this.call('recvmsg', fd, h, flags);
    if (n < 0) return String(nameOf(n));
    const nameLength = mem.readU32(h + 8);
    const bytes = mem.read(data, Math.min(n, size));
    return {
      n, data: bytes, text: fromBytes(bytes), from: nameLength ? showAddress(mem.read(name, nameLength)) : '', flags: mem.readU32(h + 48),
      controls: splitControls(mem.read(control, mem.readU64(h + 40))),
    };
  }
  /** Some options want to know something first, which is `ask`. */
  getsockopt(fd: number, level: number, name: number, size = 4, ask?: Uint8Array): Uint8Array | string {
    const at = this.room(size);
    if (ask) this.task.mem.write(at, ask);
    const length = this.place(new StructWriter(4).u32(size).bytes);
    const r = this.call('getsockopt', fd, level, name, at, length);
    return r < 0 ? String(nameOf(r)) : this.task.mem.read(at, this.task.mem.readU32(length));
  }
  optionInt(fd: number, level: number, name: number): number | string {
    const v = this.getsockopt(fd, level, name);
    return typeof v === 'string' ? v : new DataView(v.buffer, v.byteOffset).getInt32(0, true);
  }
  setsockopt(fd: number, level: number, name: number, value: number | Uint8Array): number {
    const b = typeof value === 'number' ? new StructWriter(4).u32(value >>> 0).bytes : value;
    return this.call('setsockopt', fd, level, name, b, b.length);
  }
  nameOf(fd: number, peer = false): string {
    const at = this.room(128);
    const length = this.place(new StructWriter(4).u32(128).bytes);
    const r = this.call(peer ? 'getpeername' : 'getsockname', fd, at, length);
    return r < 0 ? String(nameOf(r)) : showAddress(this.task.mem.read(at, this.task.mem.readU32(length)));
  }
  port(fd: number): number {
    return Number(this.nameOf(fd).split(':').at(-1));
  }
  poll(fd: number): number {
    return this.task.files.get(fd).poll(this.task);
  }
  nonBlocking(fd: number, on = true): void {
    const f = this.task.files.get(fd);
    f.flags = on ? f.flags | 0o4000 : f.flags & ~0o4000;
  }
  close(fd: number): void {
    this.task.files.close(fd);
  }
  /** A listening TCP socket. Returns its descriptor. */
  listen(address: Uint8Array, backlog = 16): number {
    const fd = this.socket(address[0]!, 1);
    const r = this.bind(fd, address);
    if (r < 0) throw new Error(String(nameOf(r)));
    this.call('listen', fd, backlog);
    return fd;
  }
}

function* catching(r: Blocking<number>): Blocking<number> {
  try {
    return yield* r;
  } catch (e) {
    if (e instanceof Errno) return -e.errno;
    throw e;
  }
}

function concatControls(controls: { level: number; type: number; data: Uint8Array }[]): Uint8Array {
  const w = new StructWriter(controls.reduce((n, c) => n + ((16 + c.data.length + 7) & ~7), 0));
  for (const c of controls) w.u64(16 + c.data.length).u32(c.level).u32(c.type).raw(c.data).align(8);
  return w.bytes;
}
export function splitControls(b: Uint8Array): Received['controls'] {
  const out: Received['controls'] = [];
  const r = new StructReader(b);
  while (r.left >= 16) {
    const start = r.pos;
    const length = r.u64();
    out.push({ level: r.i32(), type: r.i32(), data: r.raw(length - 16) });
    r.at(Math.min(b.length, start + ((length + 7) & ~7)));
  }
  return out;
}
