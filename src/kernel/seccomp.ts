/** System call filters, see seccomp(2) and the seccomp_filter documentation. */
import { AnonFile } from '../fs/anon.ts';
import { O_CLOEXEC } from '../fs/vfs.ts';
import { StructReader, StructWriter } from '../lib/struct.ts';
import type { TaskContext } from './context.ts';
import { EBUSY, EINPROGRESS, EINVAL, ENOENT, ENOSYS, ESPIPE, fail, RESTART_IF_ALLOWED } from './errno.ts';
import type { Kernel } from './kernel.ts';
import { NR } from './nr.ts';
import { SIGKILL, SIGSYS, SYS_SECCOMP } from './signals.ts';
import type { Task } from './task.ts';
import { POLLHUP, POLLIN, POLLOUT, POLLRDNORM, POLLWRNORM, WaitQueue } from './wait.ts';
import type { Blocking, Maybe } from './wait.ts';

export const AUDIT_ARCH_RISCV64 = 0xc00000f3;
const DATA_SIZE = 64;
const MAX_LENGTH = 4096;
/** Instructions of all filters of a thread together. */
const MAX_TOTAL = 32768;

const KILL_PROCESS = 0x80000000;
const KILL_THREAD = 0;
const TRAP = 0x00030000;
const ERRNO = 0x00050000;
const USER_NOTIF = 0x7fc00000;
const TRACE = 0x7ff00000;
const LOG = 0x7ffc0000;
const ALLOW = 0x7fff0000;
export const SECCOMP_ACTIONS = [KILL_PROCESS, KILL_THREAD, TRAP, ERRNO, USER_NOTIF, TRACE, LOG, ALLOW];
/** Strictest first. */
const strength = (action: number): number => {
  const i = SECCOMP_ACTIONS.indexOf(action);
  return i < 0 ? 0 : i;
};

const NAMES: Record<number, string> = {
  [KILL_PROCESS]: 'kill_process', [KILL_THREAD]: 'kill_thread', [TRAP]: 'trap', [ERRNO]: 'errno', [USER_NOTIF]: 'user_notif',
  [TRACE]: 'trace', [LOG]: 'log', [ALLOW]: 'allow',
};
export const actionNames = SECCOMP_ACTIONS.map((a) => NAMES[a]!).join(' ');

interface Op {
  code: number;
  jt: number;
  jf: number;
  k: number;
}

/** A program in the classic BPF language over struct seccomp_data. */
class Program {
  readonly ops: Op[] = [];
  readonly raw: Uint8Array;

  constructor(raw: Uint8Array) {
    this.raw = raw;
    const n = raw.length / 8;
    if (n < 1 || n > MAX_LENGTH) fail(EINVAL);
    const r = new StructReader(raw);
    for (let i = 0; i < n; i++) this.ops.push({ code: r.u16(), jt: r.u8(), jf: r.u8(), k: r.u32() });
    this.ops.forEach((op, i) => this.check(op, i, n));
    const last = this.ops[n - 1]!.code;
    if (last !== 0x06 && last !== 0x16) fail(EINVAL);
  }
  private check({ code, jt, jf, k }: Op, i: number, n: number): void {
    const bad = (): never => fail(EINVAL);
    switch (code & 7) {
      case 0:
        if (code === 0x20) {
          if (k % 4 !== 0 || k >= DATA_SIZE) bad();
        } else if (code === 0x60) {
          if (k >= 16) bad();
        } else if (code !== 0x00 && code !== 0x80) bad();
        return;
      case 1:
        if (code === 0x61) {
          if (k >= 16) bad();
        } else if (code !== 0x01 && code !== 0x81) bad();
        return;
      case 2:
      case 3:
        if (code > 3 || k >= 16) bad();
        return;
      case 4: {
        const op = code & 0xf0;
        if (op > 0xa0 || op === 0x90) bad();
        if (op === 0x30 && !(code & 8) && k === 0) bad();
        if ((op === 0x60 || op === 0x70) && !(code & 8) && k >= 32) bad();
        return;
      }
      case 5: {
        const op = code & 0xf0;
        if (op > 0x40) bad();
        if (op === 0 ? k >= n - i - 1 : jt >= n - i - 1 || jf >= n - i - 1) bad();
        return;
      }
      case 6:
        if (code !== 0x06 && code !== 0x16) bad();
        return;
      default:
        if (code !== 0x07 && code !== 0x87) bad();
    }
  }
  run(words: Uint32Array): number {
    let a = 0;
    let x = 0;
    const m = new Uint32Array(16);
    for (let pc = 0; pc < this.ops.length; pc++) {
      const { code, jt, jf, k } = this.ops[pc]!;
      const operand = code & 8 ? x : k;
      switch (code) {
        case 0x20: a = words[k >>> 2]!; break;
        case 0x00: a = k; break;
        case 0x80: a = DATA_SIZE; break;
        case 0x60: a = m[k]!; break;
        case 0x01: x = k; break;
        case 0x81: x = DATA_SIZE; break;
        case 0x61: x = m[k]!; break;
        case 0x02: m[k] = a; break;
        case 0x03: m[k] = x; break;
        case 0x06: return k;
        case 0x16: return a;
        case 0x07: x = a; break;
        case 0x87: a = x; break;
        default:
          if ((code & 7) === 5) {
            const op = code & 0xf0;
            if (op === 0) {
              pc += k;
              break;
            }
            const hit = op === 0x10 ? a === operand : op === 0x20 ? a > operand : op === 0x30 ? a >= operand : (a & operand) !== 0;
            pc += hit ? jt : jf;
            break;
          }
          switch (code & 0xf0) {
            case 0x00: a = (a + operand) >>> 0; break;
            case 0x10: a = (a - operand) >>> 0; break;
            case 0x20: a = Math.imul(a, operand) >>> 0; break;
            case 0x30:
              if (operand === 0) return 0;
              a = Math.floor(a / operand);
              break;
            case 0x40: a = (a | operand) >>> 0; break;
            case 0x50: a = (a & operand) >>> 0; break;
            case 0x60: a = operand < 32 ? (a << operand) >>> 0 : 0; break;
            case 0x70: a = operand < 32 ? a >>> operand : 0; break;
            case 0x80: a = -a >>> 0; break;
            case 0xa0: a = (a ^ operand) >>> 0; break;
          }
      }
    }
    return 0;
  }
}

interface Filter {
  program: Program;
  log: boolean;
  /** SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV */
  onlyKill: boolean;
  listener: NotifyFile | null;
}

export class SeccompState {
  readonly strict: boolean;
  /** Oldest first. */
  readonly filters: readonly Filter[];

  constructor(strict: boolean, filters: readonly Filter[] = []) {
    this.strict = strict;
    this.filters = filters;
  }
  /** SECCOMP_MODE_* */
  get mode(): number {
    return this.strict ? 1 : 2;
  }
  inherit(): SeccompState {
    return this;
  }
  /** A new state with one more filter. */
  static extend(old: SeccompState | null, raw: Uint8Array, log: boolean, onlyKill: boolean, listener: NotifyFile | null): SeccompState {
    const program = new Program(raw);
    const filters = old?.filters ?? [];
    let total = program.ops.length + 4;
    for (const f of filters) total += f.program.ops.length + 4;
    if (total > MAX_TOTAL) fail(12);
    if (listener && filters.some((f) => f.listener?.alive)) fail(EBUSY);
    return new SeccompState(false, [...filters, { program, log, onlyKill, listener }]);
  }
  isAncestorOf(other: SeccompState | null): boolean {
    return other !== null && this.filters.every((f, i) => other.filters[i] === f);
  }

  static data(t: Task, nr: number): StructWriter {
    const w = new StructWriter(DATA_SIZE).u32(nr >>> 0).u32(AUDIT_ARCH_RISCV64).u64(t.pcBig);
    for (let i = 0; i < 6; i++) w.u64(t.argBig(i));
    return w;
  }

  /** Decide about a call. null lets it run, a number is its result. */
  *check(t: Task, nr: number): Blocking<number | null> {
    if (this.strict) {
      if (nr === NR.read || nr === NR.write || nr === NR.exit || nr === NR.rt_sigreturn) return null;
      yield* SeccompState.kill(t, SIGKILL, false);
      return 0;
    }
    const data = SeccompState.data(t, nr);
    const words = new Uint32Array(data.bytes.buffer);
    let result = ALLOW;
    let by: Filter | null = null;
    // Every filter runs, the newest first. The strictest answer counts.
    for (let i = this.filters.length - 1; i >= 0; i--) {
      const r = this.filters[i]!.program.run(words);
      if (by === null || strength((r & 0xffff0000) >>> 0) < strength((result & 0xffff0000) >>> 0)) {
        result = r;
        by = this.filters[i]!;
      }
    }
    const action = (result & 0xffff0000) >>> 0;
    const extra = result & 0xffff;
    switch (action) {
      case ALLOW:
        return null;
      case LOG:
        t.kernel.log(6, `seccomp: ${t.comm}[${t.pid}] syscall ${nr} logged`);
        return null;
      case ERRNO:
        return -Math.min(extra, 4095);
      case TRAP:
        t.forceSignal({ signo: SIGSYS, code: SYS_SECCOMP, errno: extra, addr: t.pcBig, syscall: nr, arch: AUDIT_ARCH_RISCV64 });
        return t.x(10);
      case TRACE: {
        const { tracing } = t;
        if (!tracing?.wantsSeccomp) return -ENOSYS;
        yield* tracing.seccompStop(t, extra);
        if (t.dying) return 0;
        const next = t.x(17) | 0;
        t.syscallNr = next;
        if (next < 0) return t.x(10);
        return null;
      }
      case USER_NOTIF:
        if (!by?.listener?.alive) return -ENOSYS;
        return yield* by.listener.ask(t, data.bytes, by.onlyKill);
      default:
        yield* SeccompState.kill(t, SIGSYS, action !== KILL_THREAD);
        return 0;
    }
  }

  /** End the process, or only the thread. No handler can catch this. */
  static *kill(t: Task, signo: number, whole: boolean): Blocking<void> {
    if (whole || t.process.tasks.size === 1) {
      const dumped = signo === SIGSYS && (yield* t.kernel.processes.dumpCore(t, { signo, code: SYS_SECCOMP }));
      t.kernel.processes.exitGroup(t, signo | (dumped ? 0x80 : 0));
      t.attention = true;
    } else {
      t.killedByExec = true; // only this thread
      t.attention = true;
    }
  }
}

interface Question {
  id: bigint;
  task: Task;
  data: Uint8Array;
  seen: boolean;
  answer: { value: number; error: number; proceed: boolean } | null;
  readonly answered: WaitQueue;
}

const NOTIF_RECV = 0xc0502100;
const NOTIF_SEND = 0xc0182101;
const NOTIF_ID_VALID = 0x40082102;
const NOTIF_ID_VALID_OLD = 0x80082102;
const NOTIF_ADDFD = 0x40182103;
const NOTIF_SET_FLAGS = 0x40082104;

/** Another process decides about calls, see seccomp_unotify(2). */
export class NotifyFile extends AnonFile {
  alive = true;
  private readonly questions: Question[] = [];
  private lastId: bigint;
  private readonly queue = new WaitQueue();
  private users = 0;

  constructor(kernel: Kernel) {
    super(kernel.filesystems.anonInode, 'seccomp notify', 2);
    this.lastId = new DataView(kernel.random(8).buffer).getBigUint64(0) >> 1n;
  }

  *ask(t: Task, data: Uint8Array, onlyKill: boolean): Blocking<number | null> {
    const q: Question = { id: ++this.lastId, task: t, data, seen: false, answer: null, answered: new WaitQueue() };
    this.questions.push(q);
    this.users++;
    this.queue.wakeAll(POLLIN | POLLRDNORM);
    try {
      while (q.answer === null) {
        if (!this.alive) return -ENOSYS;
        const why = yield* t.sleep(q.answered);
        if (why === 'signal' && q.answer === null) {
          if (onlyKill && q.seen && !t.dying) {
            yield* t.sleep(q.answered, { uninterruptible: true, deadline: t.kernel.now() + 1e7 });
            continue;
          }
          return -RESTART_IF_ALLOWED;
        }
      }
    } finally {
      this.questions.splice(this.questions.indexOf(q), 1);
      this.users--;
    }
    const { value, error, proceed } = q.answer;
    return proceed ? null : error !== 0 ? error : value;
  }

  override seek(): number {
    return fail(ESPIPE);
  }
  private find(id: bigint): Question {
    return this.questions.find((q) => q.id === id && q.seen && q.answer === null) ?? fail(ENOENT);
  }
  override ioctl(task: TaskContext, request: number, arg: number): Maybe<number> {
    const t = task as Task;
    const { mem } = t;
    switch (request >>> 0) {
      case NOTIF_RECV:
        if (mem.read(arg, 80).some((b) => b !== 0)) fail(EINVAL);
        return this.receive(t, arg);
      case NOTIF_SEND: {
        const r = new StructReader(mem.read(arg, 24));
        const id = r.big();
        const value = r.i64();
        const error = r.i32();
        const flags = r.u32();
        if (flags & ~1) fail(EINVAL);
        if (flags & 1 && (value !== 0 || error !== 0)) fail(EINVAL);
        const known = this.questions.find((q) => q.id === id);
        if (known?.answer) fail(EINPROGRESS);
        const q = this.find(id);
        q.answer = { value, error, proceed: (flags & 1) !== 0 };
        q.answered.wakeAll();
        return 0;
      }
      case NOTIF_ID_VALID:
      case NOTIF_ID_VALID_OLD:
        this.find(mem.readBig(arg));
        return 0;
      case NOTIF_ADDFD: {
        const r = new StructReader(mem.read(arg, 24));
        const q = this.find(r.big());
        const flags = r.u32();
        const file = t.files.get(r.u32());
        const wanted = r.u32();
        const fdFlags = r.u32();
        if (flags & ~3 || fdFlags & ~O_CLOEXEC || (wanted !== 0 && !(flags & 1))) fail(EINVAL);
        const cloexec = (fdFlags & O_CLOEXEC) !== 0;
        const target = q.task;
        let fd = wanted;
        if (flags & 1) target.files.place(wanted, file.hold(), cloexec);
        else fd = target.files.install(file.hold(), cloexec);
        if (flags & 2) {
          q.answer = { value: fd, error: 0, proceed: false };
          q.answered.wakeAll();
        }
        return fd;
      }
      case NOTIF_SET_FLAGS:
        return arg & ~1 ? fail(EINVAL) : 0;
      default:
        return fail(EINVAL);
    }
  }
  private *receive(t: Task, arg: number): Blocking<number> {
    for (;;) {
      const q = this.questions.find((x) => !x.seen);
      if (q) {
        const w = new StructWriter(80).u64(q.id).u32(q.task.pidRef.in(t.pidRef.ns)).u32(0).raw(q.data);
        t.mem.write(arg, w.bytes);
        q.seen = true;
        this.queue.wakeAll(POLLOUT | POLLWRNORM);
        return 0;
      }
      if ((yield* t.sleep(this.queue)) === 'signal') return -RESTART_IF_ALLOWED;
    }
  }
  override poll(): number {
    let mask = 0;
    if (this.questions.some((q) => !q.seen)) mask |= POLLIN | POLLRDNORM;
    if (this.questions.some((q) => q.seen && !q.answer)) mask |= POLLOUT | POLLWRNORM;
    if (this.orphaned) mask |= POLLHUP;
    return mask;
  }
  /** No thread is left that could ask. */
  orphaned = false;
  override pollQueues(): readonly WaitQueue[] {
    return [this.queue];
  }
  protected override release(): void {
    this.alive = false;
    for (const q of this.questions) q.answered.wakeAll();
  }
}

