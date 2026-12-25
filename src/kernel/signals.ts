/** Signal numbers, sets and siginfo, see signal(7) and sigaction(2). */
import { StructReader, StructWriter } from '../lib/struct.ts';

export const SIGHUP = 1;
export const SIGINT = 2;
export const SIGQUIT = 3;
export const SIGILL = 4;
export const SIGTRAP = 5;
export const SIGABRT = 6;
export const SIGBUS = 7;
export const SIGFPE = 8;
export const SIGKILL = 9;
export const SIGUSR1 = 10;
export const SIGSEGV = 11;
export const SIGUSR2 = 12;
export const SIGPIPE = 13;
export const SIGALRM = 14;
export const SIGTERM = 15;
export const SIGSTKFLT = 16;
export const SIGCHLD = 17;
export const SIGCONT = 18;
export const SIGSTOP = 19;
export const SIGTSTP = 20;
export const SIGTTIN = 21;
export const SIGTTOU = 22;
export const SIGURG = 23;
export const SIGXCPU = 24;
export const SIGXFSZ = 25;
export const SIGVTALRM = 26;
export const SIGPROF = 27;
export const SIGWINCH = 28;
export const SIGIO = 29;
export const SIGPWR = 30;
export const SIGSYS = 31;
/** First and last real-time signal. */
export const SIGRTMIN = 32;
export const SIGMAX = 64;

/** Bit n-1 stands for signal n, as in the kernel's sigset_t. */
export type SigSet = bigint;
const bits: SigSet[] = [0n];
for (let n = 1; n <= SIGMAX; n++) bits[n] = 1n << BigInt(n - 1);
export const sigBit = (n: number): SigSet => bits[n]!;
export const sigSet = (...list: number[]): SigSet => list.reduce((s, n) => s | sigBit(n), 0n);
export const ALL_SIGNALS: SigSet = (1n << 64n) - 1n;
/** Can neither be blocked, caught nor ignored. */
export const UNBLOCKABLE = sigSet(SIGKILL, SIGSTOP);
export const STOP_SIGNALS = sigSet(SIGSTOP, SIGTSTP, SIGTTIN, SIGTTOU);
/** Caused by the instruction the thread just ran, so they go first. */
export const SYNCHRONOUS = sigSet(SIGSEGV, SIGBUS, SIGILL, SIGTRAP, SIGFPE, SIGSYS);

export type DefaultAction = 'terminate' | 'core' | 'stop' | 'ignore' | 'continue';
export function defaultAction(sig: number): DefaultAction {
  switch (sig) {
    case SIGQUIT:
    case SIGILL:
    case SIGTRAP:
    case SIGABRT:
    case SIGBUS:
    case SIGFPE:
    case SIGSEGV:
    case SIGXCPU:
    case SIGXFSZ:
    case SIGSYS:
      return 'core';
    case SIGSTOP:
    case SIGTSTP:
    case SIGTTIN:
    case SIGTTOU:
      return 'stop';
    case SIGCHLD:
    case SIGURG:
    case SIGWINCH:
      return 'ignore';
    case SIGCONT:
      return 'continue';
    default:
      return 'terminate';
  }
}

// sigaction flags
export const SA_NOCLDSTOP = 1;
export const SA_NOCLDWAIT = 2;
export const SA_SIGINFO = 4;
export const SA_UNSUPPORTED = 0x400;
export const SA_EXPOSE_TAGBITS = 0x800;
export const SA_ONSTACK = 0x08000000;
export const SA_RESTART = 0x10000000;
export const SA_NODEFER = 0x40000000;
export const SA_RESETHAND = 0x80000000;
export const SIG_DFL = 0;
export const SIG_IGN = 1;

export interface SigAction {
  /** SIG_DFL, SIG_IGN or an address. */
  handler: number;
  flags: number;
  mask: SigSet;
}

// si_code values
export const SI_USER = 0;
export const SI_KERNEL = 0x80;
export const SI_QUEUE = -1;
export const SI_TIMER = -2;
export const SI_MESGQ = -3;
export const SI_ASYNCIO = -4;
export const SI_SIGIO = -5;
export const SI_TKILL = -6;
export const CLD_EXITED = 1;
export const CLD_KILLED = 2;
export const CLD_DUMPED = 3;
export const CLD_TRAPPED = 4;
export const CLD_STOPPED = 5;
export const CLD_CONTINUED = 6;
export const TRAP_BRKPT = 1;
export const TRAP_TRACE = 2;
export const ILL_ILLOPC = 1;
export const BUS_ADRALN = 1;
export const SYS_SECCOMP = 1;
export const SYS_USER_DISPATCH = 2;

/** What a handler with SA_SIGINFO learns. Only the fields that belong to the code are used. */
export interface SigInfo {
  signo: number;
  code: number;
  errno?: number;
  /** Global pid of the sender, translated for the receiver on delivery. */
  pid?: number;
  /** Host uid of the sender. */
  uid?: number;
  status?: number;
  utime?: number;
  stime?: number;
  value?: bigint;
  addr?: number | bigint;
  band?: number;
  fd?: number;
  timerId?: number;
  overrun?: number;
  syscall?: number;
  arch?: number;
  /** Given by rt_sigqueueinfo, delivered as it is. */
  raw?: Uint8Array;
  /** Posix timer that sent it: counts overruns while the signal is pending. */
  onDequeue?: (info: SigInfo) => void;
}

export const SIGINFO_SIZE = 128;

export function encodeSigInfo(i: SigInfo): Uint8Array {
  if (i.raw) return i.raw;
  const w = new StructWriter(SIGINFO_SIZE).u32(i.signo).u32(i.errno ?? 0).u32(i.code).skip(4);
  if (i.code === SI_TIMER) return w.u32(i.timerId ?? 0).u32(i.overrun ?? 0).u64(i.value ?? 0n).bytes;
  if (i.code <= 0 || i.code === SI_KERNEL) {
    if (i.signo === SIGIO && i.code === SI_SIGIO) return w.u64(i.band ?? 0).u32(i.fd ?? 0).bytes;
    if (i.code !== SI_KERNEL || i.pid !== undefined) return w.u32(i.pid ?? 0).u32(i.uid ?? 0).u64(i.value ?? 0n).bytes;
  }
  switch (i.signo) {
    case SIGCHLD:
      return w.u32(i.pid ?? 0).u32(i.uid ?? 0).u32(i.status ?? 0).skip(4).u64(i.utime ?? 0).u64(i.stime ?? 0).bytes;
    case SIGSEGV:
    case SIGBUS:
    case SIGILL:
    case SIGFPE:
    case SIGTRAP:
      return w.u64(i.addr ?? 0).bytes;
    case SIGSYS:
      return w.u64(i.addr ?? 0).u32(i.syscall ?? 0).u32(i.arch ?? 0).bytes;
    default:
      if (i.band !== undefined) return w.u64(i.band).u32(i.fd ?? 0).bytes;
      return w.u32(i.pid ?? 0).u32(i.uid ?? 0).u64(i.value ?? 0n).bytes;
  }
}

/** siginfo as rt_sigqueueinfo(2) receives it. */
export function decodeSigInfo(raw: Uint8Array): SigInfo {
  const r = new StructReader(raw);
  const signo = r.i32();
  const errno = r.i32();
  const code = r.i32();
  r.skip(4);
  return { signo, errno, code, pid: r.i32(), uid: r.u32(), value: r.big(), raw };
}

/** Signals waiting for a thread or for any thread of a process. */
export class PendingSignals {
  set: SigSet = 0n;
  private queue: SigInfo[] = [];

  get count(): number {
    return this.queue.length;
  }
  /** Returns false when the signal was already pending and does not queue. */
  add(info: SigInfo): boolean {
    const bit = sigBit(info.signo);
    if (info.signo < SIGRTMIN && this.set & bit) return false;
    this.set |= bit;
    this.queue.push(info);
    return true;
  }
  /** Take the first pending instance of a signal. */
  take(signo: number): SigInfo {
    const i = this.queue.findIndex((q) => q.signo === signo);
    const info = i >= 0 ? this.queue.splice(i, 1)[0]! : { signo, code: SI_USER };
    if (!this.queue.some((q) => q.signo === signo)) this.set &= ~sigBit(signo);
    return info;
  }
  drop(signals: SigSet): void {
    if (!(this.set & signals)) return;
    this.queue = this.queue.filter((q) => !(sigBit(q.signo) & signals));
    this.set &= ~signals;
  }
  clear(): void {
    this.queue = [];
    this.set = 0n;
  }
  peek(index: number): SigInfo | undefined {
    return this.queue[index];
  }
}

/** Lowest signal in a set, or 0. */
export function lowestSignal(set: SigSet): number {
  if (set === 0n) return 0;
  const lo = Number(set & 0xffffffffn);
  if (lo !== 0) return 32 - Math.clz32(lo & -lo);
  const hi = Number(set >> 32n);
  return 64 - Math.clz32(hi & -hi);
}
