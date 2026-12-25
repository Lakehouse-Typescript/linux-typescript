/** Pseudoterminals, see pty(7) and the devpts documentation. */
import type { TaskContext } from '../kernel/context.ts';
import { EAGAIN, EINVAL, EIO, ENOSPC, fail, RESTART_IF_ALLOWED } from '../kernel/errno.ts';
import { KernelBuf } from '../kernel/iobuf.ts';
import type { IoBuf } from '../kernel/iobuf.ts';
import type { Kernel } from '../kernel/kernel.ts';
import type { Task } from '../kernel/task.ts';
import { POLLHUP, POLLIN, POLLOUT, POLLPRI, POLLRDNORM, POLLWRNORM, WaitQueue } from '../kernel/wait.ts';
import type { Blocking, Maybe } from '../kernel/wait.ts';
import { MemFs, MemInode } from '../fs/tmpfs.ts';
import type { FileSystemType, Inode, MountRequest, Path } from '../fs/vfs.ts';
import { makeDev, O_CLOEXEC, O_NOCTTY, O_NONBLOCK, OpenFile, S_IFCHR } from '../fs/vfs.ts';
import { ByteQueue, TCFLSH, Terminal, TerminalFile, terminalIoctl } from './terminal.ts';
import type { TerminalPort } from './terminal.ts';
import { HUPCL, Termios } from './termios.ts';

const PTS_MAJOR = 136;
const TIOCPKT = 0x5420;
const TIOCGPTN = 0x80045430;
const TIOCSPTLCK = 0x40045431;
const TIOCGPKT = 0x80045438;
const TIOCGPTLCK = 0x80045439;
const TIOCGPTPEER = 0x5441;
const TIOCSIG = 0x40045436;
const FIONREAD = 0x541b;
/** What a program may write before someone reads the other side. */
const CAPACITY = 65536;
/** What can be typed ahead, besides the 4095 bytes that the terminal itself keeps. */
const TYPED_CAPACITY = 16384;
/** Output this close to the reader is not flushed any more. */
const OUT_OF_REACH = 4095;

/** The wire between both sides. */
export class Pty implements TerminalPort {
  readonly index: number;
  readonly terminal: Terminal;
  readonly fs: DevPts;
  readonly inode: MemInode;
  private chunks: Uint8Array[] = [];
  private held = 0;
  /** Typed at the controlling side, for when the terminal has room. */
  private readonly typed = new ByteQueue();
  private passing = false;
  readonly roomQueue = new WaitQueue();
  readonly dataQueue = new WaitQueue();
  locked = true;
  masterOpen = true;
  /** Was the program side ever open? Without that there is nothing to hang up. */
  slaveSeen = false;
  packet = false;
  notices = 0;

  constructor(kernel: Kernel, fs: DevPts, index: number, inode: MemInode) {
    this.fs = fs;
    this.index = index;
    this.inode = inode;
    this.terminal = new Terminal(kernel, this, inode.rdev, `pts/${index}`);
    this.terminal.termios = this.fresh();
    this.terminal.inputTaken = () => {
      this.pass();
      this.dataQueue.wakeAll(POLLOUT | POLLWRNORM);
    };
  }

  get typeRoom(): number {
    return TYPED_CAPACITY - this.typed.length;
  }
  type(b: Uint8Array): void {
    this.typed.push(b);
    this.pass();
  }
  private pass(): void {
    const { terminal, typed } = this;
    if (this.passing) return;
    this.passing = true;
    while (typed.length > 0) {
      const part = typed.peek(Math.min(terminal.inputRoom, 512)).slice();
      if (part.length === 0) break;
      typed.drop(part.length);
      terminal.input(part);
    }
    this.passing = false;
  }
  flush(input: boolean, output: boolean): void {
    if (input) this.typed.clear();
    if (!output || this.held <= OUT_OF_REACH) return;
    const kept = new KernelBuf(new Uint8Array(OUT_OF_REACH));
    this.pull(kept);
    this.chunks = [kept.bytes];
    this.held = OUT_OF_REACH;
  }
  /** The same, asked by the controlling side. */
  flushFar(input: boolean, output: boolean): void {
    if (output) this.typed.clear();
    if (!input) return;
    this.chunks = [];
    this.held = 0;
    this.roomQueue.wakeAll(POLLOUT | POLLWRNORM);
  }

  fresh(): Termios {
    const t = new Termios();
    t.cflag &= ~HUPCL;
    return t;
  }
  room(): number {
    return CAPACITY - this.held;
  }
  output(b: Uint8Array): void {
    if (!this.masterOpen) return;
    this.chunks.push(b.slice());
    this.held += b.length;
    this.dataQueue.wakeAll(POLLIN | POLLRDNORM);
  }
  notice(bits: number): void {
    if (!this.packet) return;
    this.notices |= bits;
    this.dataQueue.wakeAll(POLLIN | POLLPRI);
  }
  closed(): void {
    this.dataQueue.wakeAll(POLLHUP | POLLIN);
  }
  get waiting(): number {
    return this.held;
  }
  pull(buf: IoBuf): number {
    let done = 0;
    while (buf.left > 0 && this.chunks.length > 0) {
      const c = this.chunks[0]!;
      const n = buf.put(c.length > buf.left ? c.subarray(0, buf.left) : c);
      done += n;
      if (n < c.length) this.chunks[0] = c.subarray(n);
      else this.chunks.shift();
      if (n === 0) break;
    }
    this.held -= done;
    if (done > 0) {
      this.terminal.sendEcho();
      this.roomQueue.wakeAll(POLLOUT | POLLWRNORM);
    }
    return done;
  }
}

/** The controlling side: what a terminal emulator or sshd holds. */
export class PtyMaster extends OpenFile {
  readonly pty: Pty;
  private readonly kernel: Kernel;

  constructor(kernel: Kernel, inode: Inode, path: Path | null, flags: number, pty: Pty) {
    super(inode, path, flags);
    this.kernel = kernel;
    this.pty = pty;
  }
  private get hungUp(): boolean {
    return this.pty.slaveSeen && this.pty.terminal.opens === 0;
  }

  override read(task: TaskContext, buf: IoBuf, _at: number, nonBlocking: boolean): Maybe<number> {
    const n = this.attempt(buf);
    if (n !== null) return n;
    if (nonBlocking || this.nonBlocking) return fail(EAGAIN);
    return this.waitRead(task, buf);
  }
  private attempt(buf: IoBuf): number | null {
    const { pty } = this;
    if (buf.left === 0) return 0;
    if (pty.packet && pty.notices !== 0) {
      buf.put(Uint8Array.of(pty.notices));
      pty.notices = 0;
      return 1;
    }
    if (pty.waiting > 0) {
      if (!pty.packet) return pty.pull(buf);
      buf.put(Uint8Array.of(0));
      return 1 + pty.pull(buf);
    }
    return this.hungUp ? fail(EIO) : null;
  }
  private *waitRead(task: TaskContext, buf: IoBuf): Blocking<number> {
    for (;;) {
      const n = this.attempt(buf);
      if (n !== null) return n;
      if ((yield* task.sleep(this.pty.dataQueue)) === 'signal') return -RESTART_IF_ALLOWED;
    }
  }

  override write(task: TaskContext, buf: IoBuf, _at: number, nonBlocking: boolean): Maybe<number> {
    const total = buf.left;
    if (this.type(buf) || !(nonBlocking || !!this.nonBlocking)) {
      if (buf.left === 0) return total;
      if (nonBlocking || this.nonBlocking) return total - buf.left;
      return this.waitWrite(task, buf, total);
    }
    return fail(EAGAIN);
  }
  /** Pass on what the terminal takes. True when that was anything. */
  private type(buf: IoBuf): boolean {
    let any = false;
    while (buf.left > 0) {
      const room = Math.min(this.pty.typeRoom, buf.left, 4096);
      if (room <= 0) break;
      const part = new Uint8Array(room);
      const got = buf.take(part);
      this.pty.type(part.subarray(0, got));
      any = true;
      if (got < room) break;
    }
    return any;
  }
  private *waitWrite(task: TaskContext, buf: IoBuf, total: number): Blocking<number> {
    while (buf.left > 0) {
      if (this.type(buf)) continue;
      if ((yield* task.sleep(this.pty.dataQueue)) === 'signal') return total - buf.left > 0 ? total - buf.left : -RESTART_IF_ALLOWED;
    }
    return total;
  }

  override poll(): number {
    const { pty } = this;
    let mask = 0;
    if (pty.waiting > 0) mask |= POLLIN | POLLRDNORM;
    if (pty.packet && pty.notices !== 0) mask |= POLLIN | POLLRDNORM | POLLPRI;
    if (pty.typeRoom > 0) mask |= POLLOUT | POLLWRNORM;
    if (this.hungUp) mask |= POLLHUP;
    return mask;
  }
  override announces(): boolean {
    return true;
  }
  override pollQueues(): readonly WaitQueue[] {
    return [this.pty.dataQueue];
  }

  override ioctl(task: TaskContext, request: number, arg: number): Maybe<number> {
    const t = task as Task;
    const { pty } = this;
    switch (request >>> 0) {
      case TIOCGPTN:
        t.mem.writeU32(arg, pty.index);
        return 0;
      case TIOCSPTLCK:
        pty.locked = t.mem.readI32(arg) !== 0;
        return 0;
      case TIOCGPTLCK:
        t.mem.writeU32(arg, pty.locked ? 1 : 0);
        return 0;
      case TIOCPKT:
        pty.packet = t.mem.readI32(arg) !== 0;
        pty.notices = 0;
        return 0;
      case TIOCGPKT:
        t.mem.writeU32(arg, pty.packet ? 1 : 0);
        return 0;
      case TIOCSIG:
        if (arg < 1 || arg > 31) fail(EINVAL);
        pty.terminal.signalForeground(arg);
        return 0;
      case TCFLSH:
        if (arg < 0 || arg > 2) fail(EINVAL);
        pty.flushFar(arg !== 1, arg !== 0);
        return 0;
      case FIONREAD:
        t.mem.writeU32(arg, pty.waiting);
        return 0;
      case TIOCGPTPEER: {
        const path = this.kernel.filesystems.placeOfPty(this.path!, pty);
        const file = openSlave(t, pty, path, arg & ~O_CLOEXEC);
        return t.files.install(file, (arg & O_CLOEXEC) !== 0);
      }
      default:
        return terminalIoctl(t, pty.terminal, request, arg, null);
    }
  }
  protected override release(): void {
    const { pty } = this;
    pty.masterOpen = false;
    pty.terminal.hangUp();
    pty.roomQueue.wakeAll(POLLOUT | POLLHUP);
    pty.fs.remove(pty);
  }
}

export function openSlave(t: Task, pty: Pty, path: Path, flags: number): TerminalFile {
  if (!pty.masterOpen || pty.locked) fail(EIO);
  const { terminal } = pty;
  if (terminal.exclusive && !t.capable(21)) fail(16);
  pty.slaveSeen = true;
  const f = new TerminalFile(pty.inode, path, flags & ~(O_NOCTTY | O_CLOEXEC), terminal);
  const p = t.process;
  // The first terminal that a session leader opens becomes its controlling terminal.
  if (!(flags & O_NOCTTY) && p.session === p.pid && !p.terminal && !terminal.session) terminal.attach(p);
  void O_NONBLOCK;
  return f;
}

/** One mount of devpts, with its own numbers. */
export class DevPts extends MemFs {
  readonly ptys = new Map<number, Pty>();
  private readonly machine: Kernel;
  private readonly options: { uid: number | null; gid: number | null; mode: number; ptmxmode: number; max: number };
  readonly ptmx: MemInode;

  constructor(type: FileSystemType, kernel: Kernel, options: DevPts['options']) {
    super(type, kernel, { mode: 0o755, magic: 0x1cd1 });
    this.machine = kernel;
    this.options = options;
    this.ptmx = this.root.create('ptmx', S_IFCHR | options.ptmxmode, { uid: 0, gid: 0 }, makeDev(5, 2)) as MemInode;
  }

  open(t: Task): Pty {
    let index = 0;
    while (this.ptys.has(index)) index++;
    const { devices } = this.machine;
    if (index >= this.options.max || devices.ptyCount >= devices.ptyLimit) fail(ENOSPC);
    const { uid, gid, mode } = this.options;
    const owner = { uid: uid ?? t.cred.fsuid, gid: gid ?? t.cred.fsgid };
    const inode = this.root.create(String(index), S_IFCHR | mode, owner, makeDev(PTS_MAJOR, index)) as MemInode;
    inode.pin();
    const pty = new Pty(this.machine, this, index, inode);
    this.ptys.set(index, pty);
    devices.ptyCount++;
    return pty;
  }
  remove(pty: Pty): void {
    this.ptys.delete(pty.index);
    this.machine.devices.ptyCount--;
    this.machine.filesystems.dropName(this, String(pty.index));
    this.root.unlink(String(pty.index), pty.inode);
    pty.inode.unpin();
  }
  override showOptions(): string {
    const { uid, gid, mode, ptmxmode } = this.options;
    return `${uid === null ? '' : `,uid=${uid}`}${gid === null ? '' : `,gid=${gid}`},mode=${mode.toString(8).padStart(3, '0')},ptmxmode=${ptmxmode.toString(8).padStart(3, '0')}`;
  }
}

export class DevPtsType implements FileSystemType {
  readonly name = 'devpts';
  readonly nodev = true;
  readonly userMountable = true;
  private readonly kernel: Kernel;
  constructor(kernel: Kernel) {
    this.kernel = kernel;
  }
  mount(r: MountRequest): DevPts {
    const o: DevPts['options'] = { uid: null, gid: null, mode: 0o600, ptmxmode: 0, max: 4096 };
    const { userns } = r.task.cred;
    for (const part of r.options.split(',')) {
      if (part === '') continue;
      const [key, value = ''] = part.split('=');
      const n = parseInt(value, key === 'mode' || key === 'ptmxmode' ? 8 : 10);
      switch (key) {
        case 'uid':
          o.uid = userns.needUid(n);
          break;
        case 'gid':
          o.gid = userns.needGid(n);
          break;
        case 'mode':
          o.mode = n & 0o777;
          break;
        case 'ptmxmode':
          o.ptmxmode = n & 0o777;
          break;
        case 'max':
          o.max = n;
          break;
        case 'newinstance':
          break;
        default:
          fail(EINVAL);
      }
    }
    return new DevPts(this, this.kernel, o);
  }
}
