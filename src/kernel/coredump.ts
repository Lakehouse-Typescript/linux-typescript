/** The file that remains of a crashed program, see core(5) and elf(5). */
import { PAGE_SIZE } from '../cpu/layout.ts';
import { ownerOfFile } from '../fs/mount.ts';
import { makePipe } from '../fs/pipe.ts';
import { isReg, O_CREAT, O_EXCL, O_LARGEFILE, O_NOFOLLOW, O_NONBLOCK, O_RDWR, O_WRONLY } from '../fs/vfs.ts';
import { pathString } from '../fs/walk.ts';
import type { Place } from '../fs/walk.ts';
import { fromBytes, toBytes } from '../lib/bytes.ts';
import { StructWriter } from '../lib/struct.ts';
import type { Vma } from '../mm/vma.ts';
import { PROT_READ, PROT_WRITE } from '../mm/vma.ts';
import { EINTR, Errno, fail } from './errno.ts';
import { KernelBuf } from './iobuf.ts';
import { RLIMIT_CORE } from './limits.ts';
import { PidFile } from './pidfd.ts';
import { readFloatRegisters, readRegisters } from './ptrace.ts';
import { ALL_SIGNALS, encodeSigInfo } from './signals.ts';
import type { SigInfo } from './signals.ts';
import type { Task } from './task.ts';
import { settle } from './wait.ts';
import type { Blocking } from './wait.ts';

const ET_CORE = 4;
const EM_RISCV = 243;
const PT_LOAD = 1;
const PT_NOTE = 4;
const [NT_PRSTATUS, NT_FPREGSET, NT_PRPSINFO, NT_AUXV, NT_SIGINFO, NT_FILE] = [1, 2, 3, 6, 0x53494749, 0x46494c45];
/** More program headers than this do not fit into the ELF header. */
const MAX_HEADERS = 0xffff;

// Bits of /proc/PID/coredump_filter.
const ANON_PRIVATE = 1;
const ANON_SHARED = 2;
const FILE_PRIVATE = 4;
const FILE_SHARED = 8;
const ELF_HEADERS = 16;

/** Fill in a part of /proc/sys/kernel/core_pattern. */
function expand(template: string, t: Task, signo: number, pidfd = -1): string {
  const p = t.process;
  const { exe } = t.space!;
  const file = exe?.path as Place | null | undefined;
  const values: Record<string, () => string | number> = {
    '%': () => '%',
    c: () => (t.limit(RLIMIT_CORE) === Infinity ? '18446744073709551615' : t.limit(RLIMIT_CORE)),
    C: () => 0,
    d: () => t.space!.dumpable,
    e: () => t.comm.replace(/\//g, '!'),
    E: () => ((file ? pathString(file, t.fs.root) : null) ?? t.comm).replace(/\//g, '!'),
    f: () => (file ? file.dentry.name : t.comm).replace(/\//g, '!'),
    F: () => (pidfd < 0 ? '' : pidfd),
    g: () => t.cred.gid,
    h: () => t.ns.uts.hostname,
    i: () => t.pid,
    I: () => t.pidRef.global,
    p: () => p.pid.own,
    P: () => p.pid.global,
    s: () => signo,
    t: () => t.kernel.realtime() / 1000000000n + '',
    u: () => t.cred.uid,
  };
  return template.replace(/%(.?)/gs, (_, c: string) => String(values[c]?.() ?? ''));
}
function fileName(t: Task, signo: number): string {
  const { corePattern, coreUsesPid } = t.kernel.settings;
  const out = expand(corePattern, t, signo);
  return (coreUsesPid && !corePattern.includes('%p') ? `${out}.${t.process.pid.own}` : out).slice(0, 127);
}

function note(type: number, content: Uint8Array): Uint8Array {
  const size = Math.ceil(content.length / 4) * 4;
  return new StructWriter(12 + 8 + size).u32(5).u32(content.length).u32(type).raw(toBytes('CORE\0\0\0\0')).raw(content).bytes;
}

function status(t: Task, info: SigInfo, first: boolean): Uint8Array {
  const p = t.process;
  const time = (w: StructWriter, ns: number): StructWriter => w.u64(Math.floor(ns / 1e9)).u64(Math.floor((ns % 1e9) / 1000));
  const w = new StructWriter(376).u32(info.signo).u32(info.code).u32(0).u16(first ? info.signo : 0).at(16);
  w.u64(t.pending.set).u64(t.blocked).u32(t.pid).u32(p.parent?.pid.in(t.pidRef.ns) ?? 0).u32(p.group.in(t.pidRef.ns)).u32(p.session.in(t.pidRef.ns));
  time(time(time(time(w, t.usage.utime), t.usage.stime), p.childUsage.utime), p.childUsage.stime);
  return w.raw(readRegisters(t)).u32(1).bytes;
}
function processInfo(t: Task): Uint8Array {
  const p = t.process;
  const space = t.space!;
  const args = new Uint8Array(Math.min(79, Math.max(0, space.argEnd - space.argStart)));
  space.peek(space.argStart, args);
  const w = new StructWriter(136).u8(0).u8('R'.charCodeAt(0)).u8(0).u8(t.nice).at(8).u64(0).u32(t.cred.uid).u32(t.cred.gid);
  w.u32(p.pid.own).u32(p.parent?.pid.in(t.pidRef.ns) ?? 0).u32(p.group.in(t.pidRef.ns)).u32(p.session.in(t.pidRef.ns));
  return w.str(t.comm, 16).str(fromBytes(args).replace(/\0/g, ' ').trimEnd(), 80).bytes;
}
function files(t: Task): Uint8Array | null {
  const mapped = t.space!.vmas.filter((v) => v.file?.path);
  if (mapped.length === 0) return null;
  const names = toBytes(mapped.map((v) => `${pathString(v.file!.path as Place, t.fs.root) ?? '?'}\0`).join(''));
  const w = new StructWriter(16 + mapped.length * 24 + names.length).u64(mapped.length).u64(PAGE_SIZE);
  for (const v of mapped) w.u64(v.start).u64(v.end).u64(v.pageOffset);
  return w.raw(names).bytes;
}

/** How much of a mapping goes into the file. */
function wanted(v: Vma, filter: number): number {
  const size = v.end - v.start;
  if (v.dontDump) return 0;
  if (v.ofKernel) return size;
  const isFile = v.file?.path != null;
  if (!isFile) return filter & (v.shared ? ANON_SHARED : ANON_PRIVATE) ? size : 0;
  if (filter & (v.shared ? FILE_SHARED : FILE_PRIVATE)) return size;
  // Pages of a private mapping that the program changed belong to it.
  if (!v.shared && v.prot & PROT_WRITE && filter & ANON_PRIVATE) return size;
  return filter & ELF_HEADERS && v.pageOffset === 0 && v.prot & PROT_READ ? PAGE_SIZE : 0;
}

/** Where a core dump goes. */
interface Target {
  put(data: Uint8Array): Blocking<void>;
  /** Pages that were never touched. */
  skip(bytes: number): Blocking<void>;
  /** There is no room for more. */
  readonly full: boolean;
}

function headers(count: number, notes: Uint8Array[]): StructWriter {
  const w = new StructWriter(64 + 56 * (count + 1)).raw(Uint8Array.of(0x7f, 0x45, 0x4c, 0x46, 2, 1, 1)).at(16);
  w.u16(ET_CORE).u16(EM_RISCV).u32(1).u64(0).u64(64).u64(0).u32(5).u16(64).u16(56).u16(count + 1).u16(0).u16(0).u16(0);
  return w.u32(PT_NOTE).u32(0).u64(w.bytes.length).u64(0).u64(0).u64(notes.reduce((n, b) => n + b.length, 0)).u64(0).u64(4);
}

/** Registers and other small things about the process, and what gets a place in the dump. */
function describe(t: Task, info: SigInfo): { list: { v: Vma; size: number }[]; notes: Uint8Array[] } {
  const space = t.space!;
  const filter = parseInt(t.process.notes.get('coredump_filter') ?? '33', 16);
  const list = space.vmas.slice(0, MAX_HEADERS - 2).map((v) => ({ v, size: wanted(v, filter) }));
  const notes = [note(NT_PRSTATUS, status(t, info, true)), note(NT_PRPSINFO, processInfo(t)), note(NT_SIGINFO, encodeSigInfo(info)), note(NT_AUXV, space.auxv)];
  const mapped = files(t);
  if (mapped) notes.push(note(NT_FILE, mapped));
  notes.push(note(NT_FPREGSET, readFloatRegisters(t)));
  for (const o of t.process.tasks) if (o !== t && !o.exited) notes.push(note(NT_PRSTATUS, status(o, info, false)), note(NT_FPREGSET, readFloatRegisters(o)));
  return { list, notes };
}

function* write(t: Task, { list, notes }: ReturnType<typeof describe>, to: Target): Blocking<void> {
  const space = t.space!;
  const w = headers(list.length, notes);
  const size = notes.reduce((n, b) => n + b.length, w.bytes.length);
  let at = Math.ceil(size / PAGE_SIZE) * PAGE_SIZE;
  const gap = at - size;
  for (const { v, size } of list) {
    // Program headers have the bits for reading and executing the other way round.
    w.u32(PT_LOAD).u32(((v.prot & 1) << 2) | (v.prot & 2) | ((v.prot & 4) >> 2)).u64(at).u64(v.start).u64(0).u64(size).u64(v.end - v.start).u64(PAGE_SIZE);
    at += size;
  }
  yield* to.put(w.bytes);
  for (const n of notes) yield* to.put(n);
  yield* to.skip(gap);
  const page = new Uint8Array(PAGE_SIZE);
  for (const { v, size } of list) {
    for (let va = v.start; va < v.start + size && !to.full; va += PAGE_SIZE) {
      if (space.filled(va) && space.peek(va, page) === PAGE_SIZE) yield* to.put(page);
      else yield* to.skip(PAGE_SIZE);
    }
  }
}

function* toFile(t: Task, info: SigInfo, content: ReturnType<typeof describe>): Blocking<boolean> {
  const { kernel } = t;
  const limit = t.limit(RLIMIT_CORE);
  const path = fileName(t, info.signo);
  if (limit < PAGE_SIZE || path === '') return false;
  // Then it holds secrets of somebody else: only root may read it, and nobody chooses the place.
  const guarded = t.space!.dumpable === 2;
  if (guarded && !path.startsWith('/')) {
    kernel.log(4, `core dump of ${t.comm}[${t.pid}] skipped: it needs a core_pattern with an absolute path or a program`);
    return false;
  }
  if (guarded) t.cred = t.cred.with({ fsuid: 0, fsgid: 0 });
  const flags = O_CREAT | O_WRONLY | O_NOFOLLOW | O_NONBLOCK | O_LARGEFILE | (guarded ? O_EXCL : 0);
  const file = yield* kernel.patiently(t, () => kernel.files.open(t, path, flags, 0o600));
  try {
    const { inode } = file;
    if (!isReg(inode.mode) || inode.nlink !== 1 || ownerOfFile(file).uid !== t.cred.fsuid || (inode.mode & 0o777) !== 0o600) return false;
    const resize = (size: number): Blocking<void> => kernel.patiently(t, () => kernel.files.setSize(t, inode, size, ownerOfFile(file)));
    if (inode.size > 0) yield* resize(0);
    let at = 0;
    yield* write(t, content, {
      *put(data) {
        const room = Math.min(data.length, limit - at);
        if (room > 0) yield* settle(file.write(t, new KernelBuf(data.subarray(0, room)), at, true));
        at += data.length;
      },
      *skip(bytes) {
        at += bytes;
      },
      get full() {
        return at >= limit;
      },
    });
    const end = Math.min(at, limit);
    if (inode.size < end) yield* resize(end);
    kernel.log(6, `core file ${path} written for ${t.comm}[${t.pid}]`);
    return true;
  } finally {
    file.drop();
  }
}

/** The dump goes to a program that core_pattern names. It runs outside of all containers, as root. */
function* toProgram(t: Task, info: SigInfo, content: ReturnType<typeof describe>): Blocking<boolean> {
  const { kernel } = t;
  const { settings, outside, processes } = kernel;
  const skipped = (why: string): false => {
    kernel.log(4, `core dump of ${t.comm}[${t.pid}] skipped: ${why}`);
    return false;
  };
  // The program that takes care of crashes crashed itself.
  if (outside.isHelper(t.process)) return skipped('it helps with another one');
  const limit = settings.corePipeLimit;
  if (limit > 0 && processes.pipedDumps >= limit) return skipped('kernel.core_pipe_limit is reached');
  const words = settings.corePattern.slice(1).split(/[ \t]+/).filter((w, i) => i === 0 || w !== '');
  if (words[0] === '') return skipped('core_pattern names no program');
  processes.pipedDumps++;
  try {
    const [from, to] = makePipe(t, kernel.filesystems.pipeFs, kernel.filesystems.pipes, 0);
    const pidfd = words.some((w) => w.replaceAll('%%', '').includes('%F')) ? new PidFile(t, t.process.pid, O_RDWR, false) : null;
    const helper = outside.help(words.map((w) => expand(w, t, info.signo, 3)), pidfd ? [[0, from], [3, pidfd]] : [[0, from]]);
    try {
      const piece = function* (data: Uint8Array): Blocking<void> {
        const buf = new KernelBuf(data);
        while (buf.left > 0) if ((yield* settle(to.write(t, buf, 0, false))) < 0) fail(EINTR);
      };
      const zeros = new Uint8Array(PAGE_SIZE);
      yield* write(t, content, {
        put: piece,
        *skip(bytes) {
          for (let left = bytes; left > 0; left -= PAGE_SIZE) yield* piece(left < PAGE_SIZE ? zeros.subarray(0, left) : zeros);
        },
        full: false,
      });
    } catch (e) {
      if (!(e instanceof Errno)) throw e;
      return helper.errno === 0 ? false : skipped(`${words[0]} cannot be started (error ${helper.errno})`);
    } finally {
      to.drop();
      // It may want to look at /proc/PID of what crashed.
      while (limit > 0 && !helper.over && !t.dying) yield* t.sleep(helper.queue, { killable: true });
    }
    return true;
  } finally {
    processes.pipedDumps--;
  }
}

/** Write a core dump of the process, whose thread `t` crashed. Returns whether there is one now. */
export function* writeCore(t: Task, info: SigInfo): Blocking<boolean> {
  const { corePattern } = t.kernel.settings;
  const { dumpable } = t.space!;
  const piped = corePattern.startsWith('|');
  if (dumpable === 0 || (!piped && t.limit(RLIMIT_CORE) < PAGE_SIZE)) return false;
  yield* t.kernel.signals.quiet(t);
  if (t.dying) return false;
  const content = describe(t, info);
  // Only SIGKILL can end this early.
  const { blocked, cred } = t;
  t.setBlocked(ALL_SIGNALS);
  try {
    return yield* (piped ? toProgram : toFile)(t, info, content);
  } catch (e) {
    if (e instanceof Errno) return false;
    throw e;
  } finally {
    t.cred = cred;
    t.blocked = blocked;
  }
}
