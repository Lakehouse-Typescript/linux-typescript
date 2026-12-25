/** The file that remains of a crashed program, see core(5) and elf(5). */
import { PAGE_SIZE } from '../cpu/layout.ts';
import { ownerOfFile } from '../fs/mount.ts';
import { isReg, O_CREAT, O_LARGEFILE, O_NOFOLLOW, O_NONBLOCK, O_WRONLY } from '../fs/vfs.ts';
import { pathString } from '../fs/walk.ts';
import type { Place } from '../fs/walk.ts';
import { fromBytes, toBytes } from '../lib/bytes.ts';
import { StructWriter } from '../lib/struct.ts';
import type { Vma } from '../mm/vma.ts';
import { PROT_READ, PROT_WRITE } from '../mm/vma.ts';
import { Errno } from './errno.ts';
import { KernelBuf } from './iobuf.ts';
import { RLIMIT_CORE } from './limits.ts';
import { readFloatRegisters, readRegisters } from './ptrace.ts';
import { encodeSigInfo } from './signals.ts';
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

function name(t: Task, signo: number): string {
  const { settings } = t.kernel;
  const p = t.process;
  const { exe } = t.space!;
  const values: Record<string, () => string | number> = {
    '%': () => '%',
    c: () => (t.limit(RLIMIT_CORE) === Infinity ? '18446744073709551615' : t.limit(RLIMIT_CORE)),
    d: () => t.space!.dumpable,
    e: () => t.comm.replace(/\//g, '!'),
    E: () => ((exe?.path ? pathString(exe.path as Place, t.fs.root) : null) ?? t.comm).replace(/\//g, '!'),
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
  let out = settings.corePattern.replace(/%(.?)/gs, (_, c: string) => String(values[c]?.() ?? ''));
  if (settings.coreUsesPid && !settings.corePattern.includes('%p')) out += `.${p.pid.own}`;
  return out.slice(0, 127);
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
  if (v.label === '[vdso]') return size;
  const isFile = v.file?.path != null;
  if (!isFile) return filter & (v.shared ? ANON_SHARED : ANON_PRIVATE) ? size : 0;
  if (filter & (v.shared ? FILE_SHARED : FILE_PRIVATE)) return size;
  // Pages of a private mapping that the program changed belong to it.
  if (!v.shared && v.prot & PROT_WRITE && filter & ANON_PRIVATE) return size;
  return filter & ELF_HEADERS && v.pageOffset === 0 && v.prot & PROT_READ ? PAGE_SIZE : 0;
}

/** Write the core file of the thread that crashed. Returns whether there is one now. */
export function* writeCore(t: Task, info: SigInfo): Blocking<boolean> {
  const { kernel } = t;
  const space = t.space!;
  const limit = t.limit(RLIMIT_CORE);
  if (kernel.settings.corePattern.startsWith('|')) {
    kernel.log(4, `core dump of ${t.comm}[${t.pid}] skipped: helper programs are not supported`);
    return false;
  }
  if (limit < PAGE_SIZE || space.dumpable !== 1) return false;
  const path = name(t, info.signo);
  if (path === '') return false;
  try {
    const file = yield* kernel.patiently(t, () => kernel.files.open(t, path, O_CREAT | O_WRONLY | O_NOFOLLOW | O_NONBLOCK | O_LARGEFILE, 0o600));
    try {
      const { inode } = file;
      if (!isReg(inode.mode) || inode.nlink !== 1 || ownerOfFile(file).uid !== t.cred.fsuid || (inode.mode & 0o777) !== 0o600) return false;
      const resize = (size: number): Blocking<void> => kernel.patiently(t, () => kernel.files.setSize(t, inode, size, ownerOfFile(file)));
      if (inode.size > 0) yield* resize(0);
      let at = 0;
      const put = function* (data: Uint8Array): Blocking<void> {
        const room = Math.min(data.length, limit - at);
        if (room > 0) yield* settle(file.write(t, new KernelBuf(data.subarray(0, room)), at, true));
        at += data.length;
      };
      const filter = parseInt(t.process.notes.get('coredump_filter') ?? '33', 16);
      const list = space.vmas.slice(0, MAX_HEADERS - 2).map((v) => ({ v, size: wanted(v, filter) }));
      const threads = [t, ...[...t.process.tasks].filter((o) => o !== t && !o.exited)];
      const notes = [note(NT_PRSTATUS, status(t, info, true)), note(NT_PRPSINFO, processInfo(t)), note(NT_SIGINFO, encodeSigInfo(info)), note(NT_AUXV, space.auxv)];
      const mapped = files(t);
      if (mapped) notes.push(note(NT_FILE, mapped));
      notes.push(note(NT_FPREGSET, readFloatRegisters(t)));
      for (const o of threads.slice(1)) notes.push(note(NT_PRSTATUS, status(o, info, false)), note(NT_FPREGSET, readFloatRegisters(o)));

      const notesSize = notes.reduce((n, b) => n + b.length, 0);
      const notesAt = 64 + 56 * (list.length + 1);
      const w = new StructWriter(notesAt).raw(Uint8Array.of(0x7f, 0x45, 0x4c, 0x46, 2, 1, 1)).at(16);
      w.u16(ET_CORE).u16(EM_RISCV).u32(1).u64(0).u64(64).u64(0).u32(5).u16(64).u16(56).u16(list.length + 1).u16(0).u16(0).u16(0);
      const header = (type: number, flags: number, offset: number, va: number, fileSize: number, memSize: number, align: number): void => {
        w.u32(type).u32(flags).u64(offset).u64(va).u64(0).u64(fileSize).u64(memSize).u64(align);
      };
      header(PT_NOTE, 0, notesAt, 0, notesSize, 0, 4);
      let next = Math.ceil((notesAt + notesSize) / PAGE_SIZE) * PAGE_SIZE;
      const start = next;
      for (const { v, size } of list) {
        // Program headers have the bits for reading and executing the other way round.
        header(PT_LOAD, ((v.prot & 1) << 2) | (v.prot & 2) | ((v.prot & 4) >> 2), next, v.start, size, v.end - v.start, PAGE_SIZE);
        next += size;
      }
      yield* put(w.bytes);
      for (const n of notes) yield* put(n);
      at = start;
      const page = new Uint8Array(PAGE_SIZE);
      for (const { v, size } of list) {
        for (let va = v.start; va < v.start + size && at < limit; va += PAGE_SIZE) {
          // Pages that were never touched stay a hole.
          if (space.filled(va) && space.peek(va, page) === PAGE_SIZE) yield* put(page);
          else at += PAGE_SIZE;
        }
      }
      const end = Math.min(next, limit);
      if (inode.size < end) yield* resize(end);
      kernel.log(6, `core file ${path} written for ${t.comm}[${t.pid}]`);
      return true;
    } finally {
      file.drop();
    }
  } catch (e) {
    if (e instanceof Errno) return false;
    throw e;
  }
}
