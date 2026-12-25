/**
 * Terminals: line editing, special characters, job control. See termios(3),
 * ioctl_tty(2), credentials(7) and pty(7).
 */
import { CAP_SYS_ADMIN, CAP_SYS_TTY_CONFIG } from '../kernel/cred.ts';
import type { TaskContext } from '../kernel/context.ts';
import { EAGAIN, EINVAL, EIO, ENOTTY, EPERM, ESRCH, fail, RESTART_IF_ALLOWED } from '../kernel/errno.ts';
import type { IoBuf } from '../kernel/iobuf.ts';
import type { Kernel } from '../kernel/kernel.ts';
import type { Pid } from '../kernel/pid.ts';
import { SI_KERNEL, SIG_IGN, sigBit, SIGCONT, SIGHUP, SIGINT, SIGQUIT, SIGTSTP, SIGTTIN, SIGTTOU, SIGWINCH } from '../kernel/signals.ts';
import type { Process, Task } from '../kernel/task.ts';
import { POLLERR, POLLHUP, POLLIN, POLLOUT, POLLRDNORM, POLLWRNORM, WaitQueue } from '../kernel/wait.ts';
import type { Blocking, Maybe } from '../kernel/wait.ts';
import { StructReader, StructWriter } from '../lib/struct.ts';
import { OpenFile } from '../fs/vfs.ts';
import type { Inode, Path } from '../fs/vfs.ts';
import * as T from './termios.ts';
import { Locks, Termios } from './termios.ts';
import type { WinSize } from './termios.ts';

const NL = 10;
const CR = 13;
const TAB = 9;
const BS = 8;
const BELL = 7;
const DEL = 127;
/** Longest line that can be edited, see termios(3). */
const MAX_LINE = 4095;
const DISABLED = 0;

/** Bytes waiting to be read, first in first out. */
export class ByteQueue {
  private data = new Uint8Array(4096);
  private head = 0;
  private tail = 0;
  /** Bytes taken out since the beginning. */
  taken = 0;
  get length(): number {
    return this.tail - this.head;
  }
  push(b: ArrayLike<number>): void {
    if (this.tail + b.length > this.data.length) {
      const size = Math.max(4096, (this.length + b.length) * 2);
      const next = size > this.data.length ? new Uint8Array(size) : this.data;
      next.set(this.data.subarray(this.head, this.tail));
      this.tail -= this.head;
      this.head = 0;
      this.data = next;
    }
    this.data.set(b, this.tail);
    this.tail += b.length;
  }
  peek(n: number): Uint8Array {
    return this.data.subarray(this.head, this.head + Math.min(n, this.length));
  }
  drop(n: number): void {
    this.head += n;
    this.taken += n;
    if (this.head === this.tail) this.head = this.tail = 0;
  }
  clear(): void {
    this.drop(this.length);
  }
}

/** Where the output of a terminal goes: the other side of a pty, or the host. */
export interface TerminalPort {
  /** How many bytes can be taken right now. */
  room(): number;
  output(b: Uint8Array): void;
  /** Woken when room came back. */
  readonly roomQueue: WaitQueue;
  /** Tell the other side about flushes and flow control (packet mode). */
  notice?(bits: number): void;
  /** Forget what is on its way: tcflush(3). */
  flush?(input: boolean, output: boolean): void;
  /** The last user of the terminal side closed it. */
  closed?(): void;
  /** A hangup brings the settings back to what they were in the beginning. */
  fresh?(): Termios;
}

export const TIOCPKT_FLUSHREAD = 1;
export const TIOCPKT_FLUSHWRITE = 2;
export const TIOCPKT_STOP = 4;
export const TIOCPKT_START = 8;
export const TIOCPKT_NOSTOP = 16;
export const TIOCPKT_DOSTOP = 32;

export class Terminal {
  readonly kernel: Kernel;
  readonly port: TerminalPort;
  /** For /proc/PID/stat and stat(2). */
  readonly dev: number;
  readonly name: string;
  termios = new Termios();
  /** Settings that nobody may change. */
  readonly locks = new Locks();
  size: WinSize = { rows: 24, cols: 80, xpixel: 0, ypixel: 0 };

  /** Input ready for reading. */
  private readonly ready = new ByteQueue();
  /** Ends of the complete lines in `ready`, counted from the beginning of time. */
  private lines: { end: number; eof: boolean }[] = [];
  /** The line being typed. */
  private edit: number[] = [];
  private literalNext = false;
  private column = 0;
  /** Column where the line being typed began. */
  private editColumn = 0;
  /** Output is held back: Ctrl-S or tcflow(3). */
  stopped = false;
  private inputBlocked = false;

  session: Pid | null = null;
  foreground: Pid | null = null;
  exclusive = false;
  opens = 0;
  /** Files opened before a hangup are dead, later ones work again. */
  hangups = 0;
  /** Files that work. */
  live = 0;
  /** Those of /dev/console: a hangup does not reach them, since the messages of the system go there. */
  lasting = 0;
  /** Typed after a hangup, while nobody had the terminal open. */
  private late: number[] = [];
  private echoes: Uint8Array[] = [];
  readonly inputQueue = new WaitQueue();
  readonly outputQueue = new WaitQueue();

  constructor(kernel: Kernel, port: TerminalPort, dev: number, name: string) {
    this.kernel = kernel;
    this.port = port;
    this.dev = dev;
    this.name = name;
  }

  private flag(bit: number): boolean {
    return (this.termios.lflag & bit) !== 0;
  }

  // -------------------------------------------------------------------------
  // Input: from the keyboard or the other side of a pty
  // -------------------------------------------------------------------------

  /** How many bytes the terminal would accept now. */
  get inputRoom(): number {
    const { ready, edit } = this;
    // While a line can still be ended or edited, there has to be room for the characters that do it.
    if (this.flag(T.ICANON) && this.lines.length === 0) return MAX_LINE;
    return Math.max(0, MAX_LINE - ready.length - edit.length);
  }

  input(bytes: Uint8Array): void {
    if (this.hangups > 0 && this.live === 0) return void this.late.push(...bytes);
    if (this.late.length > 0) bytes = Uint8Array.from([...this.late.splice(0), ...bytes]);
    const before = this.lines.length;
    const raw: number[] = [];
    const { iflag, lflag } = this.termios;
    const plain = (iflag & (T.ISTRIP | T.INLCR | T.IGNCR | T.ICRNL | T.IUCLC | T.IXON | T.PARMRK)) === 0;
    if (plain && (lflag & (T.ISIG | T.ICANON | T.ECHO)) === 0) {
      this.ready.push(bytes);
    } else {
      for (const c of bytes) this.key(c, raw);
      if (raw.length > 0) this.ready.push(raw);
    }
    if (this.readable() || this.lines.length !== before) this.inputQueue.wakeAll(POLLIN | POLLRDNORM);
  }

  private is(c: number, index: number): boolean {
    const cc = this.termios.cc[index]!;
    return cc !== DISABLED && c === cc;
  }

  private key(c: number, raw: number[]): void {
    const { iflag } = this.termios;
    if (this.literalNext) {
      this.literalNext = false;
      this.accept(c, raw, true);
      return;
    }
    if (iflag & T.ISTRIP) c &= 0x7f;
    if (iflag & T.IUCLC && this.flag(T.IEXTEN) && c >= 65 && c <= 90) c += 32;
    if (iflag & T.IXON && !this.flag(T.EXTPROC)) {
      if (this.is(c, T.VSTART)) return this.flow(false);
      if (this.is(c, T.VSTOP)) return this.flow(true);
      if (this.stopped && iflag & T.IXANY) this.flow(false);
    }
    if (this.flag(T.ISIG)) {
      const signal = this.is(c, T.VINTR) ? SIGINT : this.is(c, T.VQUIT) ? SIGQUIT : this.is(c, T.VSUSP) ? SIGTSTP : 0;
      if (signal !== 0) {
        if (!this.flag(T.NOFLSH)) {
          this.flushInput();
          raw.length = 0;
          this.port.notice?.(TIOCPKT_FLUSHREAD | TIOCPKT_FLUSHWRITE);
        }
        if (this.stopped && iflag & T.IXON) this.flow(false);
        if (this.flag(T.ECHO)) this.echo(c);
        this.signalForeground(signal);
        return;
      }
    }
    if (c === CR) {
      if (iflag & T.IGNCR) return;
      if (iflag & T.ICRNL) c = NL;
    } else if (c === NL && iflag & T.INLCR) {
      c = CR;
    }
    this.accept(c, raw, false);
  }

  /** A character that is not a signal or flow control. */
  private accept(c: number, raw: number[], literal: boolean): void {
    const { iflag, cc } = this.termios;
    if (!this.flag(T.ICANON)) {
      if (this.flag(T.ECHO)) this.echo(c);
      else if (c === NL && this.flag(T.ECHONL)) this.emit([NL], true);
      if (iflag & T.PARMRK && c === 0xff) raw.push(0xff);
      raw.push(c);
      return;
    }
    if (!literal) {
      if (this.is(c, T.VERASE)) return this.erase('char');
      if (this.is(c, T.VKILL)) return this.erase('line');
      if (this.flag(T.IEXTEN)) {
        if (this.is(c, T.VWERASE)) return this.erase('word');
        if (this.is(c, T.VLNEXT)) {
          this.literalNext = true;
          if (this.flag(T.ECHO) && this.flag(T.ECHOCTL)) this.emit([94, BS], false);
          return;
        }
        if (this.is(c, T.VREPRINT) && this.flag(T.ECHO)) {
          this.echo(c);
          this.emit([NL], true);
          this.editColumn = this.column;
          for (const x of this.edit) this.echo(x);
          return;
        }
      }
      const isEof = this.is(c, T.VEOF);
      const isEol = c === NL || this.is(c, T.VEOL) || (this.flag(T.IEXTEN) && this.is(c, T.VEOL2));
      if (isEof || isEol) {
        if (isEol) {
          if (this.flag(T.ECHO) || (c === NL && this.flag(T.ECHONL))) this.echo(c);
          this.edit.push(c);
        }
        this.finishLine(isEof);
        return;
      }
    }
    void cc;
    if (this.edit.length + this.ready.length >= MAX_LINE) {
      if (iflag & T.IMAXBEL) this.emit([BELL], false);
      return;
    }
    if (this.edit.length === 0) this.editColumn = this.column;
    this.edit.push(c);
    if (this.flag(T.ECHO)) this.echo(c);
  }

  private finishLine(eof: boolean): void {
    this.ready.push(this.edit);
    this.edit = [];
    this.lines.push({ end: this.ready.taken + this.ready.length, eof });
  }

  /** Is this the second or later byte of a character? */
  private continues(c: number): boolean {
    return (this.termios.iflag & T.IUTF8) !== 0 && (c & 0xc0) === 0x80;
  }

  private erase(what: 'char' | 'word' | 'line'): void {
    const { edit } = this;
    if (edit.length === 0) return;
    const echo = this.flag(T.ECHO);
    if (what === 'line' && (!this.flag(T.ECHOK) || !this.flag(T.ECHOKE) || !this.flag(T.ECHOE))) {
      this.edit = [];
      if (!echo) return;
      this.echo(this.termios.cc[T.VKILL]!);
      if (this.flag(T.ECHOK)) this.emit([NL], true);
      return;
    }
    let seenWord = false;
    while (edit.length > 0) {
      const c = edit[edit.length - 1]!;
      if (what === 'word') {
        const inWord = (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95 || c >= 128;
        if (!inWord && seenWord) break;
        if (inWord) seenWord = true;
      }
      edit.pop();
      while (this.continues(c) && edit.length > 0) {
        const lead = edit.pop()!;
        if (!this.continues(lead)) break;
      }
      if (echo) this.rubOut(c);
      if (what === 'char') break;
    }
  }

  /** Take a character off the screen. */
  private rubOut(c: number): void {
    if (!this.flag(T.ECHOE)) return this.echo(this.termios.cc[T.VERASE]!);
    let width = 1;
    if (c === TAB) {
      // Where the cursor was before the tab follows from what is still there.
      let col = this.editColumn;
      for (const x of this.edit) col += this.width(x, col);
      width = this.column - col;
      const back: number[] = [];
      for (let i = 0; i < width; i++) back.push(BS);
      this.emit(back, false);
      this.column = col;
      return;
    }
    if (c < 32 || c === DEL) width = this.flag(T.ECHOCTL) ? 2 : 0;
    const out: number[] = [];
    for (let i = 0; i < width; i++) out.push(BS, 32, BS);
    if (out.length > 0) this.emit(out, false);
    this.column -= width;
  }
  private width(c: number, column: number): number {
    if (c === TAB) return 8 - (column % 8);
    if (c < 32 || c === DEL) return this.flag(T.ECHOCTL) ? 2 : 0;
    return this.continues(c) ? 0 : 1;
  }

  private echo(c: number): void {
    if (this.flag(T.ECHOCTL) && ((c < 32 && c !== NL && c !== TAB) || c === DEL)) {
      this.emit([94, c ^ 64], false);
      this.column += 2;
    } else {
      this.emit([c], true);
    }
  }

  /** Echo and answers do not wait for room, what does not fit is lost. */
  private emit(out: number[], cooked: boolean): void {
    const b = cooked ? this.cook(Uint8Array.from(out)).bytes : Uint8Array.from(out);
    this.echoes.push(b);
    this.sendEcho();
    while (this.echoes.length > MAX_LINE) this.echoes.pop();
  }
  /** Echo waits like everything else while output is stopped or the other side is full. */
  sendEcho(): void {
    while (!this.stopped && this.echoes.length > 0 && this.echoes[0]!.length <= this.port.room()) this.port.output(this.echoes.shift()!);
  }

  private flow(stop: boolean): void {
    if (this.stopped === stop) return;
    this.stopped = stop;
    this.port.notice?.(stop ? TIOCPKT_STOP : TIOCPKT_START);
    if (stop) return;
    this.sendEcho();
    this.outputQueue.wakeAll(POLLOUT | POLLWRNORM);
  }

  flushInput(): void {
    this.ready.clear();
    this.lines = [];
    this.edit = [];
    this.inputDrained();
  }

  // -------------------------------------------------------------------------
  // Output
  // -------------------------------------------------------------------------

  /** Apply output processing to as many bytes as give at most `room` bytes. */
  private cook(src: Uint8Array, room = Infinity): { bytes: Uint8Array; used: number } {
    const { oflag } = this.termios;
    if (!(oflag & T.OPOST)) {
      const n = Math.min(src.length, room);
      return { bytes: src.subarray(0, n), used: n };
    }
    const out: number[] = [];
    let used = 0;
    for (; used < src.length; used++) {
      let c = src[used]!;
      const at = out.length;
      if (c === NL) {
        if (oflag & T.ONLRET) this.column = 0;
        if (oflag & T.ONLCR) {
          this.column = 0;
          out.push(CR, NL);
        } else out.push(NL);
      } else if (c === CR) {
        if (oflag & T.ONOCR && this.column === 0) continue;
        if (oflag & T.OCRNL) {
          c = NL;
          if (oflag & T.ONLRET) this.column = 0;
        } else this.column = 0;
        out.push(c);
      } else if (c === TAB) {
        const n = 8 - (this.column % 8);
        this.column += n;
        if ((oflag & T.TABDLY) === T.TABDLY) for (let i = 0; i < n; i++) out.push(32);
        else out.push(c);
      } else if (c === BS) {
        if (this.column > 0) this.column--;
        out.push(c);
      } else {
        if (oflag & T.OLCUC && c >= 97 && c <= 122) c -= 32;
        if (c >= 32 && c !== DEL && !this.continues(c)) this.column++;
        out.push(c);
      }
      if (out.length > room) {
        out.length = at;
        break;
      }
    }
    return { bytes: Uint8Array.from(out), used };
  }

  /** Write what fits, returns the bytes consumed. */
  write(b: Uint8Array): number {
    if (this.stopped) return 0;
    this.sendEcho();
    const room = this.port.room();
    if (room <= 0) return 0;
    const { bytes, used } = this.cook(b, room);
    if (bytes.length > 0) this.port.output(bytes);
    return used;
  }

  // -------------------------------------------------------------------------
  // Reading
  // -------------------------------------------------------------------------

  readable(): boolean {
    if (this.flag(T.ICANON)) return this.lines.length > 0;
    const { cc } = this.termios;
    return this.ready.length >= (cc[T.VTIME] === 0 && cc[T.VMIN]! > 0 ? cc[T.VMIN]! : 1);
  }
  get readyBytes(): number {
    return this.flag(T.ICANON) ? (this.lines.length > 0 ? this.lines[this.lines.length - 1]!.end - this.ready.taken : 0) : this.ready.length;
  }

  /** One line, or part of it if the buffer is small. */
  takeLine(buf: IoBuf): number {
    const line = this.lines[0]!;
    const n = Math.min(buf.left, line.end - this.ready.taken);
    const got = n > 0 ? buf.put(this.ready.peek(n)) : 0;
    this.ready.drop(got);
    // After a short read that ends right before an end-of-file mark, the mark itself is used up too.
    if (this.ready.taken === line.end) this.lines.shift();
    this.inputDrained();
    return got;
  }
  takeRaw(buf: IoBuf): number {
    const got = this.ready.length > 0 ? buf.put(this.ready.peek(buf.left)) : 0;
    this.ready.drop(got);
    this.inputDrained();
    return got;
  }
  get rawLength(): number {
    return this.ready.length;
  }
  private inputDrained(): void {
    this.inputTaken?.();
  }
  /** Set by the other side of a pty that waits for room. */
  inputTaken: (() => void) | null = null;

  // -------------------------------------------------------------------------
  // Settings
  // -------------------------------------------------------------------------

  change(wanted: Termios): void {
    const was = this.termios;
    const next = this.locks.apply(wanted, was);
    this.termios = next;
    const wasCanonical = (was.lflag & T.ICANON) !== 0;
    const isCanonical = (next.lflag & T.ICANON) !== 0;
    if (wasCanonical && !isCanonical) {
      // Whatever was typed so far can be read now.
      this.ready.push(this.edit);
      this.edit = [];
      this.lines = [];
      if (this.ready.length > 0) this.inputQueue.wakeAll(POLLIN | POLLRDNORM);
    } else if (!wasCanonical && isCanonical && this.ready.length > 0) {
      this.lines = [{ end: this.ready.taken + this.ready.length, eof: false }];
    }
    if (this.stopped && !(next.iflag & T.IXON) && was.iflag & T.IXON) this.flow(false);
    const stops = (t: Termios): boolean => (t.iflag & T.IXON) !== 0 && t.cc[T.VSTOP] === 19 && t.cc[T.VSTART] === 17;
    if (stops(was) !== stops(next)) this.port.notice?.(stops(next) ? TIOCPKT_DOSTOP : TIOCPKT_NOSTOP);
    this.inputDrained();
  }

  resize(size: WinSize): void {
    const old = this.size;
    if (old.rows === size.rows && old.cols === size.cols && old.xpixel === size.xpixel && old.ypixel === size.ypixel) return;
    this.size = size;
    this.signalForeground(SIGWINCH);
  }

  setStopped(stop: boolean): void {
    this.flow(stop);
  }
  blockInput(on: boolean): void {
    this.inputBlocked = on;
  }
  get inputIsBlocked(): boolean {
    return this.inputBlocked;
  }

  // -------------------------------------------------------------------------
  // Sessions and jobs
  // -------------------------------------------------------------------------

  signalForeground(signo: number): void {
    if (this.foreground) this.kernel.signals.sendToGroup(this.foreground.group, { signo, code: SI_KERNEL });
  }

  /** Become the controlling terminal of a session. */
  attach(p: Process): void {
    this.session = p.session;
    this.foreground = p.group;
    p.terminal = this;
  }

  /** The leader of the session that controls this terminal is gone, or gave it up. */
  sessionEnded(p: Process): void {
    if (this.session !== p.session) return;
    this.signalForeground(SIGHUP);
    this.signalForeground(SIGCONT);
    this.release();
  }
  /** Nobody is controlled by this terminal any more. */
  release(): void {
    const { session } = this;
    if (session) for (const m of session.session) if (m.terminal === this) m.terminal = null;
    this.session = this.foreground = null;
  }

  hangUp(): void {
    this.hangups++;
    this.live = this.lasting;
    this.echoes = [];
    this.flushInput();
    this.termios = this.port.fresh?.() ?? this.termios;
    const leader = this.session?.process;
    if (leader) {
      this.kernel.signals.sendToProcess(leader, { signo: SIGHUP, code: SI_KERNEL });
      this.kernel.signals.sendToProcess(leader, { signo: SIGCONT, code: SI_KERNEL });
    }
    this.signalForeground(SIGHUP);
    this.release();
    this.inputQueue.wakeAll(POLLHUP | POLLIN | POLLOUT | POLLERR);
    this.outputQueue.wakeAll(POLLHUP | POLLIN | POLLOUT | POLLERR);
  }

  /**
   * Background jobs are stopped when they read, or change the terminal, see
   * credentials(7) and termios(3). True when the caller may go on.
   */
  mayUse(t: Task, signo: number): boolean {
    const p = t.process;
    if (p.terminal !== this || !this.foreground || p.group === this.foreground) return true;
    const ignored = (t.blocked & sigBit(signo)) !== 0n || t.handlers.actions[signo]!.handler === SIG_IGN;
    if (signo === SIGTTIN) {
      if (ignored || this.kernel.processes.isOrphaned(p.group)) fail(EIO);
    } else {
      if (ignored) return true;
      if (this.kernel.processes.isOrphaned(p.group)) fail(EIO);
    }
    this.kernel.signals.sendToGroup(p.group.group, { signo, code: SI_KERNEL });
    return false;
  }
}

// Requests, see ioctl_tty(2).
const TCGETS = 0x5401;
const TCSETS = 0x5402;
const TCSETSW = 0x5403;
const TCSETSF = 0x5404;
const TCGETA = 0x5405;
const TCSETA = 0x5406;
const TCSETAW = 0x5407;
const TCSETAF = 0x5408;
const TCSBRK = 0x5409;
const TCXONC = 0x540a;
export const TCFLSH = 0x540b;
const TIOCEXCL = 0x540c;
const TIOCNXCL = 0x540d;
const TIOCSCTTY = 0x540e;
const TIOCGPGRP = 0x540f;
const TIOCSPGRP = 0x5410;
const TIOCOUTQ = 0x5411;
const TIOCSTI = 0x5412;
const TIOCGWINSZ = 0x5413;
const TIOCSWINSZ = 0x5414;
const FIONREAD = 0x541b;
const TIOCNOTTY = 0x5422;
const TIOCSETD = 0x5423;
const TIOCGETD = 0x5424;
const TCSBRKP = 0x5425;
const TIOCSBRK = 0x5427;
const TIOCCBRK = 0x5428;
const TIOCGSID = 0x5429;
const TIOCGLCKTRMIOS = 0x5456;
const TIOCSLCKTRMIOS = 0x5457;
const TCGETS2 = 0x802c542a;
const TCSETS2 = 0x402c542b;
const TCSETSW2 = 0x402c542c;
const TCSETSF2 = 0x402c542d;
const TIOCVHANGUP = 0x5437;
const TIOCGDEV = 0x80045432;
const TIOCGEXCL = 0x80045440;

/** An open terminal: a console or the program side of a pty. */
export class TerminalFile extends OpenFile {
  readonly terminal: Terminal;

  private readonly hangups: number;
  private readonly lasting: boolean;

  constructor(inode: Inode, path: Path | null, flags: number, terminal: Terminal, lasting = false) {
    super(inode, path, flags);
    this.terminal = terminal;
    this.hangups = terminal.hangups;
    this.lasting = lasting;
    terminal.opens++;
    terminal.live++;
    if (lasting) terminal.lasting++;
  }
  private get hungUp(): boolean {
    return !this.lasting && this.hangups !== this.terminal.hangups;
  }

  override read(task: TaskContext, buf: IoBuf, _at: number, nonBlocking: boolean): Maybe<number> {
    const t = task as Task;
    const tty = this.terminal;
    if (this.hungUp) return 0;
    if (!tty.mayUse(t, SIGTTIN)) return -RESTART_IF_ALLOWED;
    if (buf.left === 0) return 0;
    const now = nonBlocking || this.nonBlocking;
    if (tty.termios.lflag & T.ICANON) {
      if (tty.readable()) return tty.takeLine(buf);
      if (now) return fail(EAGAIN);
      return this.waitLine(t, buf);
    }
    const min = tty.termios.cc[T.VMIN]!;
    const time = tty.termios.cc[T.VTIME]!;
    if (tty.rawLength > 0 && (tty.rawLength >= Math.min(min, buf.left) || now)) return tty.takeRaw(buf);
    if (now) return fail(EAGAIN);
    if (min === 0 && time === 0) return 0;
    return this.waitRaw(t, buf, min, time);
  }

  private *waitLine(t: Task, buf: IoBuf): Blocking<number> {
    const tty = this.terminal;
    for (;;) {
      if (this.hungUp) return 0;
      if (!(tty.termios.lflag & T.ICANON)) {
        if (tty.rawLength > 0) return tty.takeRaw(buf);
      } else if (tty.readable()) {
        return tty.takeLine(buf);
      }
      if ((yield* t.sleep(tty.inputQueue)) === 'signal') return -RESTART_IF_ALLOWED;
      if (!tty.mayUse(t, SIGTTIN)) return -RESTART_IF_ALLOWED;
    }
  }

  /** The four ways of termios(3) to end a read in noncanonical mode. */
  private *waitRaw(t: Task, buf: IoBuf, min: number, time: number): Blocking<number> {
    const tty = this.terminal;
    const wanted = Math.min(min, buf.left);
    const tick = time * 1e8;
    let deadline = min === 0 ? t.kernel.now() + tick : Infinity;
    let seen = tty.rawLength;
    if (seen > 0 && time > 0) deadline = t.kernel.now() + tick;
    let done = 0;
    for (;;) {
      if (this.hungUp) return done;
      if (tty.rawLength > 0 && (min === 0 || tty.rawLength >= wanted)) return tty.takeRaw(buf);
      const why = yield* t.sleep(tty.inputQueue, { deadline });
      if (why === 'signal') {
        if (tty.rawLength > 0) done = tty.takeRaw(buf);
        return done > 0 ? done : -RESTART_IF_ALLOWED;
      }
      if (why === 'timeout') return tty.rawLength > 0 ? tty.takeRaw(buf) : 0;
      if (min > 0 && time > 0 && tty.rawLength > seen) deadline = t.kernel.now() + tick;
      seen = tty.rawLength;
      if (tty.termios.lflag & T.ICANON) return yield* this.waitLine(t, buf);
    }
  }

  override write(task: TaskContext, buf: IoBuf, _at: number, nonBlocking: boolean): Maybe<number> {
    const t = task as Task;
    const tty = this.terminal;
    if (this.hungUp) return fail(EIO);
    if (tty.termios.lflag & T.TOSTOP && !tty.mayUse(t, SIGTTOU)) return -RESTART_IF_ALLOWED;
    const total = buf.left;
    let rest: Uint8Array | null = null;
    while (buf.left > 0) {
      const part = new Uint8Array(Math.min(buf.left, 4096));
      const got = buf.take(part);
      const b = part.subarray(0, got);
      const n = tty.write(b);
      if (n < got) {
        rest = b.subarray(n);
        break;
      }
      if (got < part.length) return total - buf.left;
    }
    if (rest === null) return total;
    const done = total - buf.left - rest.length;
    if (nonBlocking || this.nonBlocking) return done > 0 ? done : fail(EAGAIN);
    return this.waitWrite(t, buf, rest, total);
  }
  private *waitWrite(t: Task, buf: IoBuf, rest: Uint8Array, total: number): Blocking<number> {
    const tty = this.terminal;
    for (;;) {
      if (this.hungUp) return total - buf.left - rest.length || fail(EIO);
      const n = tty.write(rest);
      rest = rest.subarray(n);
      if (rest.length === 0) {
        if (buf.left === 0) return total;
        const part = new Uint8Array(Math.min(buf.left, 4096));
        rest = part.subarray(0, buf.take(part));
        if (rest.length === 0) return total - buf.left;
        continue;
      }
      if (n > 0) continue;
      if ((yield* t.sleep([tty.outputQueue, tty.port.roomQueue])) === 'signal') {
        const done = total - buf.left - rest.length;
        return done > 0 ? done : -RESTART_IF_ALLOWED;
      }
    }
  }

  override poll(): number {
    const tty = this.terminal;
    if (this.hungUp) return POLLIN | POLLOUT | POLLERR | POLLHUP | POLLRDNORM | POLLWRNORM;
    let mask = 0;
    if (tty.readable()) mask |= POLLIN | POLLRDNORM;
    if (!tty.stopped && tty.port.room() > 0) mask |= POLLOUT | POLLWRNORM;
    return mask;
  }
  override announces(): boolean {
    return true;
  }
  override pollQueues(): readonly WaitQueue[] {
    return [this.terminal.inputQueue, this.terminal.outputQueue, this.terminal.port.roomQueue];
  }

  override ioctl(task: TaskContext, request: number, arg: number): Maybe<number> {
    if (this.hungUp) return fail(EIO);
    return terminalIoctl(task as Task, this.terminal, request, arg, this);
  }

  protected override release(): void {
    const tty = this.terminal;
    if (!this.hungUp) tty.live--;
    if (this.lasting) tty.lasting--;
    if (--tty.opens === 0) {
      tty.exclusive = false;
      tty.port.closed?.();
    }
  }
}

/** Requests that work on either side of a pty. */
export function terminalIoctl(t: Task, tty: Terminal, request: number, arg: number, file: TerminalFile | null): number {
  const { mem } = t;
  request >>>= 0;
  /** A background job that changes settings is stopped. */
  const change = (): boolean => file === null || tty.mayUse(t, SIGTTOU);
  switch (request) {
    case TCGETS:
    case TCGETS2:
      mem.write(arg, tty.termios.encode(request === TCGETS2));
      return 0;
    case TIOCGLCKTRMIOS:
      mem.write(arg, tty.locks.bytes);
      return 0;
    case TIOCSLCKTRMIOS:
      if (!t.capable(CAP_SYS_ADMIN)) fail(EPERM);
      tty.locks.bytes.set(mem.read(arg, tty.locks.bytes.length));
      return 0;
    case TCSETS:
    case TCSETSW:
    case TCSETSF:
    case TCSETS2:
    case TCSETSW2:
    case TCSETSF2: {
      const next = Termios.decode(mem.read(arg, Termios.size(request >= 0x40000000)), tty.termios);
      if (!change()) return -RESTART_IF_ALLOWED;
      if (request === TCSETSF || request === TCSETSF2) tty.flushInput();
      tty.change(next);
      return 0;
    }
    case TCGETA: {
      const o = tty.termios;
      mem.write(arg, new StructWriter(18).u16(o.iflag & 0xffff).u16(o.oflag & 0xffff).u16(o.cflag & 0xffff).u16(o.lflag & 0xffff).u8(o.line).raw(o.cc.subarray(0, 8)).bytes);
      return 0;
    }
    case TCSETA:
    case TCSETAW:
    case TCSETAF: {
      const r = new StructReader(mem.read(arg, 18));
      const next = tty.termios.copy();
      const low = (old: number): number => ((old & ~0xffff) | r.u16()) >>> 0;
      next.iflag = low(next.iflag);
      next.oflag = low(next.oflag);
      next.cflag = low(next.cflag);
      next.lflag = low(next.lflag);
      next.line = r.u8();
      next.cc.set(r.raw(8));
      if (!change()) return -RESTART_IF_ALLOWED;
      if (request === TCSETAF) tty.flushInput();
      tty.change(next);
      return 0;
    }
    case TCSBRK:
    case TCSBRKP:
    case TIOCSBRK:
    case TIOCCBRK:
      return change() ? 0 : -RESTART_IF_ALLOWED;
    case TCXONC:
      if (!change()) return -RESTART_IF_ALLOWED;
      if (arg === 0 || arg === 1) tty.setStopped(arg === 0);
      else if (arg === 2 || arg === 3) tty.blockInput(arg === 2);
      else fail(EINVAL);
      return 0;
    case TCFLSH:
      if (!change()) return -RESTART_IF_ALLOWED;
      if (arg < 0 || arg > 2) fail(EINVAL);
      tty.port.flush?.(arg !== 1, arg !== 0);
      if (arg !== 1) tty.flushInput();
      tty.port.notice?.(arg === 0 ? TIOCPKT_FLUSHREAD : arg === 1 ? TIOCPKT_FLUSHWRITE : 3);
      return 0;
    case TIOCEXCL:
      tty.exclusive = true;
      return 0;
    case TIOCNXCL:
      tty.exclusive = false;
      return 0;
    case TIOCGEXCL:
      mem.writeU32(arg, tty.exclusive ? 1 : 0);
      return 0;
    case TIOCSCTTY: {
      const p = t.process;
      if (file === null) fail(EINVAL);
      if (tty.session === p.session && p.session === p.pid) return 0;
      if (p.session !== p.pid || p.terminal) fail(EPERM);
      if (tty.session) {
        if (arg !== 1 || !t.capable(CAP_SYS_ADMIN)) fail(EPERM);
        tty.release();
      }
      if (!file!.readable && !t.capable(CAP_SYS_ADMIN)) fail(EPERM);
      tty.attach(p);
      return 0;
    }
    case TIOCNOTTY: {
      const p = t.process;
      if (p.terminal !== tty) fail(ENOTTY);
      if (p.session === p.pid) tty.sessionEnded(p);
      else p.terminal = null;
      return 0;
    }
    case TIOCGPGRP: {
      if (file !== null && t.process.terminal !== tty) fail(ENOTTY);
      mem.writeU32(arg, tty.foreground?.in(t.pidRef.ns) ?? 0);
      return 0;
    }
    case TIOCSPGRP: {
      const nr = mem.readI32(arg);
      if (!change()) return -RESTART_IF_ALLOWED;
      const p = t.process;
      if (p.terminal !== tty || tty.session !== p.session) fail(ENOTTY);
      if (nr < 0) fail(EINVAL);
      const group = t.pidRef.ns.numbers.get(nr);
      if (!group || group.group.size === 0) return fail(ESRCH);
      if (![...group.group].some((m) => m.session === p.session)) fail(EPERM);
      tty.foreground = group;
      return 0;
    }
    case TIOCGSID:
      if (file !== null && t.process.terminal !== tty) fail(ENOTTY);
      mem.writeU32(arg, tty.session?.in(t.pidRef.ns) ?? fail(ENOTTY));
      return 0;
    case TIOCOUTQ:
      mem.writeU32(arg, 0);
      return 0;
    case FIONREAD:
      mem.writeU32(arg, tty.readyBytes);
      return 0;
    case TIOCSTI:
      if (!t.capable(CAP_SYS_ADMIN)) fail(t.process.terminal === tty ? EIO : EPERM);
      tty.input(mem.read(arg, 1));
      return 0;
    case TIOCGWINSZ: {
      const s = tty.size;
      mem.write(arg, new StructWriter(8).u16(s.rows).u16(s.cols).u16(s.xpixel).u16(s.ypixel).bytes);
      return 0;
    }
    case TIOCSWINSZ: {
      const r = new StructReader(mem.read(arg, 8));
      tty.resize({ rows: r.u16(), cols: r.u16(), xpixel: r.u16(), ypixel: r.u16() });
      return 0;
    }
    case TIOCGETD:
      mem.writeU32(arg, tty.termios.line);
      return 0;
    case TIOCSETD:
      if (mem.readU32(arg) !== 0) fail(EINVAL);
      return 0;
    case TIOCVHANGUP:
      if (!t.capable(CAP_SYS_TTY_CONFIG)) fail(EPERM);
      tty.hangUp();
      return 0;
    case TIOCGDEV:
      mem.writeU32(arg, tty.dev);
      return 0;
    default:
      return fail(ENOTTY);
  }
}

