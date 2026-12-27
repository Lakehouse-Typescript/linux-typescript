/** execve(2): replace the program of a process. */
import { PAGE_SIZE, TASK_SIZE } from '../cpu/layout.ts';
import { MS_NOSUID } from '../fs/mount.ts';
import type { PathRef } from '../fs/mount.ts';
import { demand, MAY_EXEC, MAY_READ, pathString, permittedAt, walk } from '../fs/walk.ts';
import type { Place } from '../fs/walk.ts';
import { isDir, isReg, O_CLOEXEC, S_ISGID, S_ISUID } from '../fs/vfs.ts';
import type { Inode, OpenFile } from '../fs/vfs.ts';
import { cString, fromBytes } from '../lib/bytes.ts';
import { StructReader, StructWriter } from '../lib/struct.ts';
import { AddressSpace, FAULT_OOM, pageDown, pageUp } from '../mm/address-space.ts';
import { PROT_EXEC, PROT_READ, PROT_WRITE } from '../mm/vma.ts';
import { CAPS_ALL, CAPS_NONE } from './cred.ts';
import type { CapSet, Cred } from './cred.ts';
import { E2BIG, EACCES, EFAULT, ELIBBAD, ELOOP, ENOENT, ENOEXEC, ENOMEM, Errno, fail } from './errno.ts';
import { ET_DYN, ET_EXEC, parseElf, PF_R, PF_W, PF_X, PT_GNU_STACK, PT_INTERP, PT_LOAD, PT_PHDR } from './elf.ts';
import type { ElfHeader } from './elf.ts';
import { RLIMIT_NOFILE, RLIMIT_STACK } from './limits.ts';
import { SI_KERNEL, SIG_DFL, SIG_IGN, SIGKILL } from './signals.ts';
import { MAX_NAME, SignalHandlers } from './task.ts';
import type { Task } from './task.ts';
import { KernelBuf } from './iobuf.ts';
import { settle } from './wait.ts';
import type { Blocking, Maybe } from './wait.ts';
import { readFileCaps } from '../fs/filecaps.ts';
import { tellIds } from './sys/ids.ts';

/** Longest single argument, and all of them together, see execve(2). */
const MAX_ARG = 131072;
const MAX_ARGS_TOTAL = 6 << 20;
/** Lines after #! may name another script, but not forever. */
const MAX_SCRIPTS = 5;
const SHEBANG_MAX = 256;

/** personality(2) */
export const ADDR_NO_RANDOMIZE = 0x0040000;
export const READ_IMPLIES_EXEC = 0x0400000;
const PER_CLEAR_ON_SETID = 0x0040000 | 0x0100000 | 0x0200000 | 0x0800000 | 0x0400000;

// Auxiliary vector, see getauxval(3).
const AT = {
  PHDR: 3, PHENT: 4, PHNUM: 5, PAGESZ: 6, BASE: 7, FLAGS: 8, ENTRY: 9, UID: 11, EUID: 12, GID: 13, EGID: 14,
  HWCAP: 16, CLKTCK: 17, SECURE: 23, RANDOM: 25, HWCAP2: 26, EXECFN: 31, SYSINFO_EHDR: 33, MINSIGSTKSZ: 51,
} as const;
/** One bit per extension letter: i, m, a, f, d, c. */
export const HWCAP = [...'imafdc'].reduce((bits, letter) => bits | (1 << (letter.charCodeAt(0) - 97)), 0);

/** Position independent programs start at two thirds of the address space. */
const PIE_BASE = pageDown((TASK_SIZE / 3) * 2);
const STACK_TOP = TASK_SIZE - PAGE_SIZE;
/** Room below the stack that mappings leave free, at least and at most. */
const MIN_GAP = 128 << 20;
const MAX_GAP = Math.floor((TASK_SIZE / 6) * 5);

type Reader = (offset: number, length: number) => Uint8Array;

/** Reads a program file through the page cache. */
export function reader(inode: Inode): Reader {
  const cache = inode.pages ?? fail(EACCES);
  return (offset, length) => {
    const n = Math.max(0, Math.min(length, inode.size - offset));
    const out = new Uint8Array(n);
    for (let done = 0; done < n; ) {
      const at = offset + done;
      const page = Math.floor(at / PAGE_SIZE);
      const within = at % PAGE_SIZE;
      const part = Math.min(PAGE_SIZE - within, n - done);
      out.set(cache.phys.page(cache.load(page)).subarray(within, within + part), done);
      done += part;
    }
    return out;
  };
}

interface Program {
  place: Place;
  inode: Inode;
  file: OpenFile;
}

export interface ExecRequest {
  path: string;
  /** Where a relative path starts, for execveat(2). */
  base?: Place;
  /** Already open file (fexecve). */
  file?: OpenFile;
  follow?: boolean;
  argv: string[];
  envp: string[];
  /** Only say whether the file may be run, see AT_EXECVE_CHECK in execveat(2). */
  checkOnly?: boolean;
}

export class Exec {
  /** Open and check a file that is to be run. */
  private open(t: Task, find: () => Place): Blocking<Program> {
    return t.kernel.patiently(t, () => this.opening(t, find()));
  }
  private *opening(t: Task, place: Place): Blocking<Program> {
    const { inode } = place.dentry;
    if (isDir(inode.mode) || !isReg(inode.mode)) fail(EACCES);
    if (place.mount.noExec) fail(EACCES);
    demand(t, place, MAY_EXEC);
    const file = yield* t.kernel.files.openForExec(t, place);
    return { place, inode, file };
  }
  /** The kernel reads the headers for the program, and those who watch the file see that. */
  private *readable(t: Task, program: Program, at: number, length: number): Blocking<Reader> {
    const { files, filesystems } = t.kernel;
    if (at === 0) t.touchAtime(program.place);
    if (files.notifier.total > 0) {
      const asked = files.guard(t, program.file, true, at, length);
      if (asked) yield* asked;
      filesystems.touched(program.file, false);
    }
    if (program.inode.sb.remote) {
      // Read like a program would, so that whoever serves it is not asked page by page.
      yield* settle(program.file.read(t, new KernelBuf(new Uint8Array(length)), at, false));
    }
    return reader(program.inode);
  }
  /** Ask before the segments of a program are mapped. */
  private *mappable(t: Task, program: Program, elf: ElfHeader): Blocking<void> {
    if (t.kernel.files.notifier.marks.asking === 0) return;
    const parts = elf.segments.filter((s) => s.type === PT_LOAD && s.fileSize > 0);
    if (parts.length === 0) return;
    // A program that can go anywhere first gets its whole range, to find a place.
    const end = Math.max(...parts.map((s) => s.vaddr + s.memSize));
    for (const [i, s] of parts.entries()) {
      const length = i === 0 && elf.type !== ET_EXEC ? end - pageDown(s.vaddr) : s.fileSize;
      const asked = t.kernel.files.guard(t, program.file, false, s.offset, length);
      if (asked) yield* asked;
    }
  }

  *run(t: Task, request: ExecRequest): Blocking<number> {
    const kernel = t.kernel;
    let { argv } = request;
    const { envp } = request;
    const { file } = request;
    // Files may belong to a filesystem that a program serves, so each step can take a while.
    const step = <T>(work: () => Maybe<T>): Blocking<T> => kernel.patiently(t, work);
    let execName = request.path;
    if (file) execName = `/dev/fd/${[...t.files].find(([, f]) => f === file)?.[0] ?? 0}`;

    let program = yield* this.open(t, () => {
      if (file) return kernel.filesystems.placeOfFile(file) as Place;
      const place = walk(t, request.path, { base: request.base, follow: request.follow ?? true });
      if (request.follow === false && (place.dentry.inode.mode & 0o170000) === 0o120000) fail(ELOOP);
      return place;
    });
    const ownName = program.place.dentry.name;
    if (request.checkOnly) {
      program.file.drop();
      return 0;
    }
    let script: Program | null = null;
    let interpreterName = execName;
    if (argv.length === 0) argv = [''];
    try {
      // Follow #! lines until there is a real program.
      for (let depth = 0; ; depth++) {
        const read = yield* this.readable(t, program, 0, SHEBANG_MAX);
        const head = yield* step(() => read(0, SHEBANG_MAX));
        const misc = kernel.filesystems.miscFormat(head, interpreterName);
        if (!misc && !(head[0] === 0x23 && head[1] === 0x21)) break;
        if (depth >= MAX_SCRIPTS) fail(ELOOP);
        if (file && file.flags & O_CLOEXEC && !request.path) fail(ENOENT);
        let interpreter: string;
        let extra: string[] = [];
        if (misc) {
          interpreter = misc.interpreter;
        } else {
          const line = this.shebang(head);
          interpreter = line.interpreter;
          if (line.argument !== null) extra = [line.argument];
        }
        argv = [interpreter, ...extra, interpreterName, ...argv.slice(1)];
        interpreterName = interpreter;
        const next = yield* this.open(t, () => walk(t, interpreter));
        script?.file.drop();
        script = program;
        program = next;
      }

      const read = yield* this.readable(t, program, 64, 56);
      script?.file.drop();
      script = null;
      const elf = yield* step(() => parseElf(read));
      const interp = elf.segments.find((s) => s.type === PT_INTERP);
      let loader: Program | null = null;
      let loaderElf: ElfHeader | null = null;
      if (interp) {
        if (interp.fileSize < 2 || interp.fileSize > 4096) fail(ENOEXEC);
        yield* this.readable(t, program, interp.offset, interp.fileSize);
        const name = cString(yield* step(() => read(interp.offset, interp.fileSize)));
        loader = yield* this.open(t, () => walk(t, name));
        try {
          const readLoader = yield* this.readable(t, loader, 0, 64);
          loaderElf = yield* step(() => parseElf(readLoader));
        } catch (e) {
          loader.file.drop();
          throw e instanceof Errno && e.errno === ENOEXEC ? new Errno(ELIBBAD) : e;
        }
      }
      try {
        const cred = yield* step(() => this.credentials(t, program));
        const stringBytes = this.checkSize(t, argv, envp, execName);
        yield* this.mappable(t, program, elf);
        if (loader) yield* this.mappable(t, loader, loaderElf!);
        const personality = cred.secure ? t.personality & ~PER_CLEAR_ON_SETID : t.personality;
        const { space, start } = yield* step(() => {
          const made = new AddressSpace(kernel);
          try {
            return { space: made, start: this.load(t, made, program, elf, loader, loaderElf, argv, envp, execName, stringBytes, cred, personality) };
          } catch (e) {
            made.drop();
            // Copying into the new image reports a short write as EFAULT.
            if (e instanceof Errno && e.errno === EFAULT && made.faultSignal === FAULT_OOM) fail(ENOMEM);
            throw e;
          }
        });
        const readable = yield* step(() => permittedAt(t, program.place, MAY_READ));
        // From here on there is no way back.
        if (t.tracing) t.tracing.beforeExec(t);
        yield* this.becomeOnlyThread(t);
        if (t.dying && t.process.exiting) {
          space.drop();
          return 0;
        }
        this.commit(t, space, cred, personality, program, start, request.path.split('/').pop() || ownName, readable);
        if (kernel.servedByPrograms > 0) yield* t.files.closeSlowly(t, t.files.closing);
        else t.files.execClose();
      } finally {
        loader?.file.drop();
      }
      if (t.tracing) yield* t.tracing.execStop(t);
      return 0;
    } finally {
      script?.file.drop();
      program.file.drop();
    }
  }

  private shebang(head: Uint8Array): { interpreter: string; argument: string | null } {
    const text = fromBytes(head);
    let line = text.slice(2);
    const end = line.search(/[\n\0]/);
    if (end >= 0) line = line.slice(0, end);
    else if (head.length >= SHEBANG_MAX && !/^[ \t]*[^ \t]+[ \t]/.test(line)) fail(ENOEXEC);
    line = line.replace(/^[ \t]+|[ \t]+$/g, '');
    if (line === '') fail(ENOEXEC);
    const m = /^([^ \t]+)(?:[ \t]+(.*))?$/s.exec(line)!;
    return { interpreter: m[1]!, argument: m[2] ?? null };
  }

  private checkSize(t: Task, argv: string[], envp: string[], name: string): number {
    let bytes = name.length + 1;
    for (const list of [argv, envp]) {
      for (const s of list) {
        if (s.length + 1 > MAX_ARG) fail(E2BIG);
        bytes += s.length + 1;
      }
    }
    const limit = Math.max(MAX_ARG, Math.min(MAX_ARGS_TOTAL, Math.floor(t.limit(RLIMIT_STACK) / 4)));
    if (bytes + (argv.length + envp.length) * 8 > limit) fail(E2BIG);
    return bytes;
  }

  /** New credentials after exec, see capabilities(7) and execve(2). */
  private credentials(t: Task, program: Program): Cred & { secure: boolean } {
    const old = t.cred;
    const { inode, place } = program;
    let { euid, egid } = old;
    const mayGain = !(place.mount.flags & MS_NOSUID) && !t.noNewPrivs && place.mount.namespace?.userns !== undefined && old.userns.isDescendantOf(place.mount.sb.userns ?? t.kernel.initUserns);
    const owner = place.mount.ownerOf(inode);
    const mapped = old.userns.uidFromHost(owner.uid) >= 0 && old.userns.gidFromHost(owner.gid) >= 0;
    const traced = t.tracing !== null && !t.tracing.mayGainPrivileges(t);
    if (mayGain && mapped && !traced) {
      if (inode.mode & S_ISUID) euid = owner.uid;
      if ((inode.mode & (S_ISGID | 0o010)) === (S_ISGID | 0o010)) egid = owner.gid;
    }
    const changedId = euid !== old.euid || egid !== old.egid || euid !== old.uid || egid !== old.gid;
    const root = old.userns.uidToHost(0);
    const noRoot = (old.securebits & 1) !== 0;
    let fileCaps = mayGain && !traced ? readFileCaps(inode, place.mount, old) : null;
    let filePermitted: CapSet = fileCaps?.permitted ?? CAPS_NONE;
    let fileInheritable: CapSet = fileCaps?.inheritable ?? CAPS_NONE;
    let fileEffective = fileCaps?.effective ?? false;
    if (!noRoot && (euid === root || old.uid === root)) {
      // Root's programs act as if all bits were set, unless the file says otherwise for a set-user-ID program.
      if (!(fileCaps && old.uid !== root && euid === root)) {
        filePermitted = CAPS_ALL;
        fileInheritable = CAPS_ALL;
      }
      if (euid === root) fileEffective = true;
      fileCaps ??= null;
    }
    const privileged = fileCaps !== null || (euid !== old.euid) || (egid !== old.egid);
    const ambient = privileged ? CAPS_NONE : old.ambient;
    const permittedSet = (old.inheritable & fileInheritable) | (filePermitted & old.bounding) | ambient;
    if (fileCaps?.effective && (filePermitted & ~permittedSet) !== 0n && euid !== root) fail(1);
    const effective = fileEffective ? permittedSet : ambient;
    const secure = changedId || (euid !== root && old.uid !== root && (effective & ~ambient) !== 0n);
    const cred = old.with({
      euid,
      egid,
      suid: euid,
      sgid: egid,
      fsuid: euid,
      fsgid: egid,
      permitted: permittedSet,
      effective,
      ambient,
      securebits: old.securebits & ~0x10,
    });
    return Object.assign(cred, { secure });
  }

  private load(
    t: Task,
    space: AddressSpace,
    program: Program,
    elf: ElfHeader,
    loader: Program | null,
    loaderElf: ElfHeader | null,
    argv: string[],
    envp: string[],
    execName: string,
    stringBytes: number,
    cred: Cred & { secure: boolean },
    personality: number,
  ): { entry: number; sp: number } {
    const kernel = t.kernel;
    const randomize = kernel.settings.randomizeVaSpace > 0 && !(personality & ADDR_NO_RANDOMIZE);
    // One host call for AT_RANDOM, up to four address offsets and the stack padding.
    const random = new StructReader(kernel.random(randomize ? 16 + 4 * 4 + 1 : 16));
    const seed = random.raw(16);
    const jitter = (bits: number): number => {
      if (!randomize) return 0;
      return (random.u32() >>> (32 - bits)) * PAGE_SIZE;
    };
    space.stackLimit = () => t.process.limits[RLIMIT_STACK]!.soft;

    // Stack first: everything else is placed relative to it.
    const stackSegment = elf.segments.find((s) => s.type === PT_GNU_STACK);
    const execStack = stackSegment ? (stackSegment.flags & PF_X) !== 0 : false;
    const stackProt = PROT_READ | PROT_WRITE | (execStack ? PROT_EXEC : 0);
    const stackTop = STACK_TOP - jitter(11);
    const limit = t.limit(RLIMIT_STACK);
    const gap = Math.min(Math.max((limit === Infinity ? MAX_GAP : limit) + 0x1000000, MIN_GAP), MAX_GAP);
    space.mmapBase = pageDown(TASK_SIZE - gap - jitter(18));

    const main = this.mapImage(space, program, elf, elf.type === ET_DYN ? (loader ? PIE_BASE + jitter(18) : space.findFree(PAGE_SIZE) - (512 << 20)) : 0);
    let entry = main.entry;
    let base = 0;
    if (loader && loaderElf) {
      const span = imageSpan(loaderElf);
      const l = this.mapImage(space, loader, loaderElf, loaderElf.type === ET_DYN ? space.findFree(span) : 0);
      base = l.bias;
      entry = l.entry;
    }
    space.codeStart = main.codeStart;
    space.codeEnd = main.codeEnd;
    space.dataStart = main.dataStart;
    space.dataEnd = main.dataEnd;
    const heap = pageUp(main.end) + (kernel.settings.randomizeVaSpace > 1 && randomize ? jitter(13) : 0);
    space.brkStart = space.brk = heap;

    const vdsoAt = space.findFree(kernel.vdso.size);
    kernel.filesystems.mapVdso(space, vdsoAt);
    space.vdso = vdsoAt;

    // Strings at the top, then AT_RANDOM, padding and the vectors below them.
    const top = stackTop - 8;
    const nameAt = top - execName.length - 1;
    const first = top - stringBytes;
    const randomAt = Math.floor(first / 16) * 16 - 16;
    const padding = randomize ? (random.u8() & 31) * 16 : 0;
    const vectors = (argv.length + envp.length + 3) * 8 + 24 * 16;
    const need = 8 + stringBytes + vectors + 512;
    const size = pageUp(need) + 32 * PAGE_SIZE;
    if (size > Math.max(limit, 131072 * 2)) fail(E2BIG);
    space.map({ start: stackTop - size, length: size, prot: stackProt, growsDown: true, label: '[stack]' });

    const ns = cred.userns;
    const phdr = elf.segments.find((s) => s.type === PT_PHDR);
    const holder = elf.segments.find((s) => s.type === PT_LOAD && elf.phoff >= s.offset && elf.phoff < s.offset + s.fileSize);
    const phdrAt = phdr ? phdr.vaddr + main.bias : holder ? holder.vaddr + (elf.phoff - holder.offset) + main.bias : 0;
    const aux: [number, number | bigint][] = [
      [AT.SYSINFO_EHDR, vdsoAt],
      [AT.HWCAP, HWCAP],
      [AT.PAGESZ, PAGE_SIZE],
      [AT.CLKTCK, 100],
      [AT.PHDR, phdrAt],
      [AT.PHENT, 56],
      [AT.PHNUM, elf.phnum],
      [AT.BASE, base],
      [AT.FLAGS, 0],
      [AT.ENTRY, main.entry],
      [AT.UID, ns.showUid(cred.uid)],
      [AT.EUID, ns.showUid(cred.euid)],
      [AT.GID, ns.showGid(cred.gid)],
      [AT.EGID, ns.showGid(cred.egid)],
      [AT.SECURE, cred.secure ? 1 : 0],
      [AT.RANDOM, randomAt],
      [AT.HWCAP2, 0],
      [AT.EXECFN, nameAt],
      [AT.MINSIGSTKSZ, 1088],
      [0, 0],
    ];
    const words = 1 + argv.length + 1 + envp.length + 1 + aux.length * 2;
    const p = Math.floor((randomAt - padding - words * 8) / 16) * 16;
    // One stack image keeps the number of guest memory lookups proportional to pages.
    const w = new StructWriter(top - p);
    let at = first;
    const pointers = (list: string[]): void => {
      for (const s of list) {
        w.u64(at);
        at += s.length + 1;
      }
      w.u64(0);
    };
    w.u64(argv.length);
    space.argStart = at;
    pointers(argv);
    space.argEnd = space.envStart = at;
    pointers(envp);
    space.envEnd = at;
    const auxAt = w.pos;
    for (const [k, v] of aux) w.u64(k).u64(v);
    space.auxv = w.bytes.slice(auxAt, w.pos);
    w.at(randomAt - p).raw(seed);
    w.at(first - p);
    for (const s of argv) w.str(s, s.length + 1);
    for (const s of envp) w.str(s, s.length + 1);
    w.str(execName, execName.length + 1);
    space.write(p, w.bytes);
    space.stackStart = p;
    return { entry, sp: p };
  }

  /** Map the segments of a program or of its loader. */
  private mapImage(space: AddressSpace, program: Program, elf: ElfHeader, wanted: number) {
    const loads = elf.segments.filter((s) => s.type === PT_LOAD);
    if (loads.length === 0) fail(ENOEXEC);
    let bias = 0;
    if (elf.type === ET_DYN) {
      const align = Math.max(PAGE_SIZE, ...loads.map((s) => s.align).filter((a) => a > 0 && Math.log2(a) % 1 === 0));
      bias = Math.floor(wanted / align) * align - pageDown(loads[0]!.vaddr);
    }
    const result = { bias, entry: elf.entry + bias, end: 0, codeStart: Infinity, codeEnd: 0, dataStart: 0, dataEnd: 0 };
    for (const s of loads) {
      const at = s.vaddr + bias;
      if (s.memSize < s.fileSize || at < 0 || at + s.memSize > TASK_SIZE) fail(ENOMEM);
      if (s.vaddr % PAGE_SIZE !== s.offset % PAGE_SIZE) fail(ENOEXEC);
      const prot = (s.flags & PF_R ? PROT_READ : 0) | (s.flags & PF_W ? PROT_WRITE : 0) | (s.flags & PF_X ? PROT_EXEC : 0);
      const start = pageDown(at);
      const fileEnd = at + s.fileSize;
      const memEnd = at + s.memSize;
      const mapped = pageUp(fileEnd);
      if (elf.type === ET_EXEC && start < 0x1000) fail(1);
      if (s.fileSize > 0) {
        space.map({
          start,
          length: mapped - start,
          prot,
          pages: program.inode.pages,
          file: program.file,
          pageOffset: Math.floor(s.offset / PAGE_SIZE),
        });
        // The rest of the last page belongs to the zero-filled part.
        if (memEnd > fileEnd && prot & PROT_WRITE && fileEnd % PAGE_SIZE !== 0) space.zero(fileEnd, Math.min(mapped, pageUp(memEnd)) - fileEnd);
      }
      const zeroStart = s.fileSize > 0 ? mapped : start;
      if (pageUp(memEnd) > zeroStart) space.map({ start: zeroStart, length: pageUp(memEnd) - zeroStart, prot });
      result.end = Math.max(result.end, memEnd);
      result.codeStart = Math.min(result.codeStart, at);
      if (at > result.dataStart) result.dataStart = at;
      if (prot & PROT_EXEC) result.codeEnd = Math.max(result.codeEnd, fileEnd);
      result.dataEnd = Math.max(result.dataEnd, fileEnd);
    }
    return result;
  }

  /** The other threads of the process end, and this one becomes its first thread. */
  private *becomeOnlyThread(t: Task): Blocking<void> {
    const p = t.process;
    const others = (): Task[] => [...p.tasks].filter((o) => o !== t);
    for (const o of others()) {
      o.pending.add({ signo: SIGKILL, code: SI_KERNEL });
      o.attention = true;
      o.killedByExec = true;
      o.wake('signal');
      o.tracing?.release();
    }
    p.continueQueue.wakeAll();
    while (others().length > 0) yield* t.sleep(p.continueQueue, { uninterruptible: true });
    if (p.leader !== t) {
      // Take over the number of the process.
      const mine = t.pidRef;
      mine.task = null;
      (t as { pidRef: typeof mine }).pidRef = p.pid;
      p.pid.task = t;
      p.leader = t;
      mine.releaseIfUnused();
    }
  }

  private commit(t: Task, space: AddressSpace, cred: Cred & { secure: boolean }, personality: number, program: Program, start: { entry: number; sp: number }, comm: string, readable: boolean): void {
    const kernel = t.kernel;
    const p = t.process;
    const old = t.space!;
    p.pastUsage.minorFaults += old.minorFaults;
    p.pastUsage.majorFaults += old.majorFaults;
    kernel.futexes.release(t);
    for (const fn of kernel.processes.onExec) fn(t);
    t.space = space;
    kernel.activeSpace = space;
    kernel.cpu.setPageTable(space.root);
    old.drop();
    kernel.processes.finishVfork(p);

    if (t.files.users > 1) {
      const own = t.files.copy();
      t.files.drop();
      t.files = own;
    }
    t.files.limit = () => Math.min(p.limits[RLIMIT_NOFILE]!.soft, kernel.settings.nrOpen);
    // Handlers are code of the old program. Ignored signals stay ignored.
    const handlers = new SignalHandlers();
    t.handlers.actions.forEach((a, i) => {
      if (a.handler === SIG_IGN) handlers.actions[i]!.handler = SIG_IGN;
      else handlers.actions[i]!.handler = SIG_DFL;
    });
    t.handlers = handlers;
    t.altStack = { sp: 0, size: 0, flags: 2 };
    if (cred.secure || cred.euid !== t.cred.euid || cred.egid !== t.cred.egid) t.parentDeathSignal = 0;
    const { secure, ...plain } = cred;
    space.dumpable = secure || !readable ? kernel.settings.suidDumpable : 1;
    const before = t.cred;
    t.cred = before.with(plain);
    tellIds(t, before);
    t.keepCaps = false;
    t.personality = personality;
    t.clearChildTid = 0;
    t.robustList = 0;
    t.resumeCall = null;
    t.rseq = { addr: 0, length: 0, signature: 0 };
    t.extra.clear();
    t.userDispatch = null;
    space.exe = program.file.hold();
    t.comm = comm.slice(0, MAX_NAME);
    kernel.processes.onEvent?.('exec', t, []);
    p.execed = true;

    t.resetRegisters();
    t.pc = start.entry;
    t.setX(2, start.sp);
    t.syscallNr = -1;
  }

  /** What /proc/PID/exe points to. */
  static exePath(t: Task, viewerRoot: Place): string | null {
    const path = t.space?.exe?.path as PathRef | null | undefined;
    return path ? pathString(path as Place, viewerRoot) : null;
  }
}

function imageSpan(elf: ElfHeader): number {
  const loads = elf.segments.filter((s) => s.type === PT_LOAD);
  if (loads.length === 0) fail(ELIBBAD);
  const last = loads[loads.length - 1]!;
  return pageUp(last.vaddr + last.memSize) - pageDown(loads[0]!.vaddr);
}
