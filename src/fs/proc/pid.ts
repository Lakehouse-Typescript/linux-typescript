/** /proc/PID, see proc(5). */
import { PAGE_SIZE } from '../../cpu/layout.ts';
import { CAP_PERFMON, CAP_SYS_ADMIN, CAP_SYS_NICE, CAP_SYS_RESOURCE } from '../../kernel/cred.ts';
import { E2BIG, EACCES, EINVAL, EIO, ENAMETOOLONG, ENOENT, ENOTTY, EPERM, ESRCH, fail } from '../../kernel/errno.ts';
import type { FdTable } from '../../kernel/files.ts';
import { showMap, writeMap, writeSetgroups } from '../../kernel/idmap.ts';
import { KernelBuf } from '../../kernel/iobuf.ts';
import type { IoBuf } from '../../kernel/iobuf.ts';
import { RLIMIT_RSS, RLIMIT_SIGPENDING } from '../../kernel/limits.ts';
import type { Pid } from '../../kernel/pid.ts';
import { mayInspect } from '../../kernel/ptrace.ts';
import { Scheduler } from '../../kernel/scheduler.ts';
import { SIG_DFL, SIG_IGN, sigBit } from '../../kernel/signals.ts';
import type { SigSet } from '../../kernel/signals.ts';
import { policyOf } from '../../kernel/mempolicy.ts';
import type { IoCounts, Process, Task } from '../../kernel/task.ts';
import { timesRun } from '../../kernel/taskstats.ts';
import { ProcessTimers } from '../../kernel/timers.ts';
import type { Maybe } from '../../kernel/wait.ts';
import { toBytes } from '../../lib/bytes.ts';
import type { ByteString } from '../../lib/bytes.ts';
import { StructReader, StructWriter } from '../../lib/struct.ts';
import type { AddressSpace } from '../../mm/address-space.ts';
import { areaOf, slotOf } from '../../mm/swap.ts';
import { PROT_EXEC, PROT_READ, PROT_WRITE } from '../../mm/vma.ts';
import { WATCH_MINOR, WATCH_MISSING, WATCH_WRITES } from '../../mm/watch.ts';
import type { MemoryPolicy, Vma } from '../../mm/vma.ts';
import type { MountNode } from '../mount.ts';
import { NS_NAMES, namespaceOf, nsTitle } from '../nsfs.ts';
import { readPages, RegularFile } from '../regular.ts';
import { MemFs } from '../tmpfs.ts';
import { devMajor, devMinor, dirType, FS_IMMUTABLE_FL, O_CLOEXEC, OpenFile, SEEK_CUR, SEEK_SET } from '../vfs.ts';
import type { DirEmit, Inode, Path } from '../vfs.ts';
import { beforeZero, FIXED_MODE, POSITIONS, LinkInode, parseNumber, readyToRead, TextInode, VirtualDir, VirtualInode } from '../virtual.ts';
import type { TextSpec } from '../virtual.ts';
import { pathString } from '../walk.ts';
import type { Place } from '../walk.ts';
import { hex, kB, mountInfo, mounts, mountStats, ticks } from './format.ts';
import type { ProcFs } from './index.ts';

/** The thread that the files of a directory are about. */
export class Subject {
  readonly fs: ProcFs;
  readonly pid: Pid;
  /** Of one thread (/proc/PID/task/TID), or of the whole process. */
  readonly single: boolean;
  constructor(fs: ProcFs, pid: Pid, single: boolean) {
    this.fs = fs;
    this.pid = pid;
    this.single = single;
  }
  /** Null once it is gone. The process outlives its first thread. */
  find(): Task | null {
    return this.pid.task ?? this.pid.process?.leader ?? null;
  }
  get task(): Task {
    return this.find() ?? fail(ESRCH);
  }
  get process(): Process {
    return this.task.process;
  }
  get gone(): boolean {
    return !this.pid.task && (!this.pid.process || this.pid.process.reaped);
  }
  get space(): AddressSpace | null {
    return this.task.space;
  }
  get files(): FdTable | null {
    const t = this.task;
    return t.space ? t.files : null;
  }
  own(inode: VirtualInode): boolean {
    const t = this.find();
    if (!t || this.gone) return false;
    inode.fixed = FIXED_MODE;
    // Programs that gave up or gained rights belong to root here.
    const open = t.space === null || t.space.dumpable === 1;
    inode.uid = open ? t.cred.euid : Math.max(0, t.cred.userns.uidToHost(0));
    inode.gid = open ? t.cred.egid : Math.max(0, t.cred.userns.gidToHost(0));
    return true;
  }
  inspect(t: Task, error = EACCES): void {
    const target = this.task;
    if (!mayInspect(t, target)) fail(error);
  }
  /** The files that describe its memory are also there for those who measure the system. */
  survey(t: Task): void {
    const { initUserns } = this.fs.kernel;
    if (!mayInspect(t, this.task) && !t.capable(CAP_PERFMON, initUserns) && !t.capable(CAP_SYS_ADMIN, initUserns)) fail(EACCES);
  }
}

// ---------------------------------------------------------------------------
// Kinds of files
// ---------------------------------------------------------------------------

class PidText extends TextInode {
  private readonly who: Subject;
  constructor(who: Subject, mode: number, spec: TextSpec) {
    super(who.fs, mode, { spliceable: false, pollable: false, ...spec });
    this.who = who;
    who.own(this);
  }
  override alive(): boolean {
    return this.who.own(this);
  }
}
class PidLink extends LinkInode {
  private readonly who: Subject;
  constructor(who: Subject, text: () => ByteString, target: ((t: Task) => Path) | null, mode = 0o777) {
    super(who.fs, text, target, undefined, mode);
    this.who = who;
    who.own(this);
  }
  override alive(): boolean {
    return this.who.own(this);
  }
}

/** A directory whose entries are made when somebody asks for them. */
abstract class PidDir extends VirtualDir {
  protected readonly who: Subject;
  constructor(who: Subject, mode: number) {
    super(who.fs, mode);
    this.who = who;
    who.own(this);
  }
  override alive(): boolean {
    return this.who.own(this);
  }
}

/** Entries named by numbers: descriptors, threads. */
abstract class NumberDir extends PidDir {
  protected abstract numbers(): number[];
  protected abstract make(n: number): Inode | null;
  protected abstract type: number;
  override lookup(name: ByteString): Inode | null {
    return /^(0|[1-9]\d*)$/.test(name) ? this.make(Number(name)) : null;
  }
  override iterate(cookie: number, emit: DirEmit): void {
    for (const n of this.numbers()) if (n + 2 >= cookie && !emit(String(n), this.ino * 65536 + n, this.type, n + 3)) return;
  }
}

/** The text for an open file, as readlink shows it. */
export function describeFile(file: OpenFile, root: Place): ByteString {
  if (!file.path) {
    if (file instanceof RegularFile && file.title) return `${file.title.startsWith('/') ? '' : '/'}${file.title.replace(/ \(deleted\)$/, '')} (deleted)`;
    return file.label || file.inode.readlink();
  }
  return describePlace(file.path as Place, root);
}
function describePlace(place: Place, root: Place): ByteString {
  const text = pathString(place, root);
  const path = text ?? (place.dentry.parent || place.mount.parent ? detachedPath(place) : place.dentry.name);
  // Without a parent it never had a name that could be deleted.
  return place.dentry.gone && place.dentry.parent ? `${path} (deleted)` : path;
}
/** For what cannot be reached from the root of the reader. */
function detachedPath(place: Place): ByteString {
  let path = '';
  let { mount, dentry } = place;
  for (;;) {
    while (dentry.parent && dentry !== mount.root) {
      path = `/${dentry.name}${path}`;
      dentry = dentry.parent;
    }
    if (!mount.parent) break;
    dentry = mount.mountpoint!;
    mount = mount.parent;
  }
  return path || '/';
}

class FdLink extends LinkInode {
  private readonly who: Subject;
  private readonly fd: number;
  private readonly file: OpenFile;
  constructor(who: Subject, fd: number, file: OpenFile) {
    const { fs } = who;
    super(fs, () => describeFile(file, fs.caller.fs.root), () => fs.kernel.filesystems.placeOfFile(file));
    this.who = who;
    this.fd = fd;
    this.file = file;
    this.mode = 0o120100 | (file.readable ? 0o400 : 0) | (file.writable ? 0o200 : 0);
    this.size = 64;
    who.own(this);
  }
  override alive(): boolean {
    return this.who.own(this) && this.who.files?.peek(this.fd) === this.file;
  }
}

class FdDir extends NumberDir {
  protected type = 10;
  constructor(who: Subject) {
    super(who, 0o500);
  }
  protected numbers(): number[] {
    this.who.inspect(this.sb.caller);
    return [...(this.who.files ?? [])].map(([fd]) => fd);
  }
  protected make(fd: number): Inode | null {
    this.who.inspect(this.sb.caller);
    const file = this.who.files?.peek(fd);
    return file ? new FdLink(this.who, fd, file) : null;
  }
  override permission(task: unknown): boolean | null {
    return (task as Task).process === this.who.find()?.process ? true : null;
  }
  override alive(): boolean {
    this.size = this.who.gone || !this.who.files ? 0 : [...this.who.files].length;
    return super.alive();
  }
}

class FdInfoDir extends NumberDir {
  protected type = 8;
  constructor(who: Subject) {
    super(who, 0o555);
  }
  protected numbers(): number[] {
    this.who.inspect(this.sb.caller);
    return [...(this.who.files ?? [])].map(([fd]) => fd);
  }
  protected make(fd: number): Inode | null {
    const { who } = this;
    who.inspect(this.sb.caller);
    if (!who.files?.peek(fd)) return null;
    return new PidText(who, 0o444, {
      read: (t) => {
        const { files } = who;
        const f = files?.peek(fd) ?? fail(ENOENT);
        const flags = f.flags | (files!.getCloseOnExec(fd) ? O_CLOEXEC : 0) | (f instanceof RegularFile ? 0o100000 : 0);
        const mount = f.path?.mount as MountNode | undefined;
        let out = `pos:\t${f.pos}\nflags:\t0${flags.toString(8)}\nmnt_id:\t${mount?.id ?? who.fs.kernel.filesystems.hiddenMountId(f)}\nino:\t${f.inode.ino}\n`;
        out += who.fs.kernel.filesystems.locks.describe(f.inode, (l) => l.file === f && (!l.owner || l.owner === files || l.owner === f), who.fs.ns, 'lock:\t');
        return out + f.fdInfo(t);
      },
    });
  }
}

class TaskDir extends NumberDir {
  protected type = 4;
  constructor(who: Subject) {
    super(who, 0o555);
  }
  protected numbers(): number[] {
    const { ns } = this.who.fs;
    const { process } = this.who;
    return process.threads.map((t) => t.pidRef.in(ns)).sort((a, b) => a - b);
  }
  protected make(n: number): Inode | null {
    const { fs, process } = this.who;
    const pid = fs.ns.numbers.get(n);
    if (!pid) return null;
    if (pid.task ? pid.task.process !== process : pid.process !== process) return null;
    return new ProcessDir(new Subject(fs, pid, true));
  }
  override alive(): boolean {
    if (!super.alive()) return false;
    this.nlink = 2 + this.who.process.threads.length;
    return true;
  }
}

class NsDir extends PidDir {
  override lookup(name: ByteString): Inode | null {
    const { who } = this;
    if (!NS_NAMES.includes(name)) return null;
    const target = () => {
      const t = who.task;
      // A process that ended gave up all others.
      if (!t.space && name !== 'pid' && name !== 'user') fail(ENOENT);
      return namespaceOf(t, name) ?? fail(ENOENT);
    };
    return new PidLink(
      who,
      () => {
        who.inspect(who.fs.caller);
        return nsTitle(target());
      },
      (t) => {
        who.inspect(t);
        const { kernel } = who.fs;
        const ref = kernel.filesystems.nsFs.place(target());
        // Whoever opens or mounts it takes a hold of its own before that.
        kernel.defer(() => ref.release());
        return ref;
      },
    );
  }
  override iterate(cookie: number, emit: DirEmit): void {
    for (let i = Math.max(0, cookie - 2); i < NS_NAMES.length; i++) if (!emit(NS_NAMES[i]!, this.ino * 100 + i, 10, i + 3)) return;
  }
}

class MapFilesDir extends PidDir {
  private *ranges(): Generator<[string, Vma]> {
    this.who.inspect(this.sb.caller);
    for (const v of this.who.space?.vmas ?? []) if (v.file) yield [`${v.start.toString(16)}-${v.end.toString(16)}`, v];
  }
  override lookup(name: ByteString): Inode | null {
    for (const [title, v] of this.ranges()) {
      if (title !== name) continue;
      const file = v.file!;
      const { fs } = this.who;
      return new PidLink(
        this.who, () => describeFile(file, fs.caller.fs.root),
        (t) => (t.capable(CAP_SYS_ADMIN, fs.kernel.initUserns) || t.capable(40, fs.kernel.initUserns) ? fs.kernel.filesystems.placeOfFile(file) : fail(EPERM)),
        v.prot & PROT_WRITE && v.shared ? 0o700 : 0o500,
      );
    }
    return null;
  }
  override iterate(cookie: number, emit: DirEmit): void {
    let at = 2;
    for (const [title] of this.ranges()) {
      if (at >= cookie && !emit(title, this.ino * 65536 + at, 10, at + 1)) return;
      at++;
    }
  }
}

// ---------------------------------------------------------------------------
// Memory
// ---------------------------------------------------------------------------

/** What /proc/PID/maps writes at the end of the line. */
function vmaTitle(space: AddressSpace, v: Vma, root: Place): string {
  if (v.file) return describeFile(v.file, root).replace(/\n/g, '\\012');
  if (v.label !== '') return v.label;
  if (v.start < space.brk && v.end > space.brkStart && !v.pages) return '[heap]';
  if (v.start <= space.stackStart && v.end > space.stackStart) return '[stack]';
  return '';
}
function mapLine(space: AddressSpace, v: Vma, root: Place): string {
  const { inode } = v.file ?? { inode: null };
  const flag = (bit: number, letter: string): string => (v.prot & bit ? letter : '-');
  const line =
    `${hex(v.start)}-${hex(v.end)} ${flag(PROT_READ, 'r')}${flag(PROT_WRITE, 'w')}${flag(PROT_EXEC, 'x')}${v.shared ? 's' : 'p'} ` +
    `${hex(inode ? v.pageOffset * PAGE_SIZE : 0)} ${hex(inode ? devMajor(inode.sb.dev) : 0, 2)}:${hex(inode ? devMinor(inode.sb.dev) : 0, 2)} ${inode?.ino ?? 0}`;
  const title = vmaTitle(space, v, root);
  return title === '' ? `${line} \n` : `${`${line} `.padEnd(73)}${title}\n`;
}
const maps = (space: AddressSpace, root: Place): string => space.vmas.map((v) => mapLine(space, v, root)).join('');

/** The PROCMAP_QUERY ioctl: one mapping as a structure, without reading the whole list. */
function queryMap(t: Task, space: AddressSpace, root: Place, arg: number): number {
  const said = t.mem.readU64(arg);
  if (said < 24) fail(EINVAL);
  if (said > PAGE_SIZE) fail(E2BIG);
  const raw = new Uint8Array(MAP_QUERY_SIZE);
  raw.set(t.mem.read(arg, Math.min(said, MAP_QUERY_SIZE)));
  if (said > MAP_QUERY_SIZE && t.mem.read(arg + MAP_QUERY_SIZE, said - MAP_QUERY_SIZE).some((b) => b !== 0)) fail(E2BIG);
  const r = new StructReader(raw).at(8);
  const flags = r.u64();
  const addr = r.u64();
  const nameSize = r.at(80).u32();
  const idSize = r.u32();
  const nameAt = r.u64();
  const idAt = r.u64();
  if (flags > 0x3f || (nameSize === 0) !== (nameAt === 0) || (idSize === 0) !== (idAt === 0)) fail(EINVAL);
  const orNext = (flags & 0x10) !== 0;
  const fits = (v: Vma): boolean => {
    const have = (v.prot & 7) | (v.shared ? 8 : 0);
    return (flags & 0xf & ~have) === 0 && (!(flags & 0x20) || v.file !== null);
  };
  let v = space.vmas.find((x) => x.end > addr);
  if (v && !orNext && (v.start > addr || !fits(v))) v = undefined;
  if (orNext) v = space.vmas.find((x) => x.end > addr && fits(x));
  if (!v) return fail(ENOENT);
  const id = idSize > 0 && v.file ? buildId(v.file.inode) : new Uint8Array(0);
  if (id.length > idSize) fail(ENAMETOOLONG);
  const title = nameSize > 0 ? vmaTitle(space, v, root) : '';
  if (title !== '' && title.length + 1 > nameSize) fail(ENAMETOOLONG);
  if (id.length > 0) t.mem.write(idAt, id);
  if (title !== '') t.mem.write(nameAt, toBytes(`${title}\0`));
  const inode = v.file?.inode;
  const w = new StructWriter(MAP_QUERY_SIZE).u64(said).u64(flags).u64(addr).u64(v.start).u64(v.end);
  w.u64((v.prot & 7) | (v.shared ? 8 : 0)).u64(PAGE_SIZE).u64(inode ? v.pageOffset * PAGE_SIZE : 0).u64(inode?.ino ?? 0);
  w.u32(inode ? devMajor(inode.sb.dev) : 0).u32(inode ? devMinor(inode.sb.dev) : 0);
  w.u32(title === '' ? 0 : title.length + 1).u32(id.length).u64(nameAt).u64(idAt);
  t.mem.write(arg, w.bytes.subarray(0, Math.min(said, MAP_QUERY_SIZE)));
  return 0;
}
const MAP_QUERY_SIZE = 104;

/** The number that the linker gave a program, from its notes: see elf(5), NT_GNU_BUILD_ID. */
function buildId(inode: Inode): Uint8Array {
  const none = new Uint8Array(0);
  if (!inode.pages) return none;
  const buf = new KernelBuf(new Uint8Array(PAGE_SIZE));
  const page = buf.bytes.subarray(0, readPages(inode, buf, 0));
  if (page.length < 64 || page[0] !== 0x7f || page[1] !== 0x45 || page[2] !== 0x4c || page[3] !== 0x46 || page[4] !== 2) return none;
  const r = new StructReader(page);
  const at = r.at(32).u64();
  const count = r.at(56).u16();
  for (let i = 0; i < count && at + i * 56 + 56 <= page.length; i++) {
    if (r.at(at + i * 56).u32() !== 4) continue;
    let n = r.at(at + i * 56 + 8).u64();
    const end = Math.min(page.length, n + r.at(at + i * 56 + 32).u64());
    while (n + 12 <= end) {
      const [nameLength, length, type] = [r.at(n).u32(), r.u32(), r.u32()];
      const desc = n + 12 + Math.ceil(nameLength / 4) * 4;
      if (type === 3 && nameLength === 4 && length <= 20 && desc + length <= end) return page.slice(desc, desc + length);
      n = desc + Math.ceil(length / 4) * 4;
    }
  }
  return none;
}

const COUNTERS = [
  'Rss', 'Pss', 'Pss_Dirty', 'Shared_Clean', 'Shared_Dirty', 'Private_Clean', 'Private_Dirty', 'Referenced', 'Anonymous', 'KSM', 'LazyFree', 'AnonHugePages',
  'ShmemPmdMapped', 'FilePmdMapped', 'Shared_Hugetlb', 'Private_Hugetlb', 'Swap', 'SwapPss', 'Locked',
] as const;
type Counters = Record<(typeof COUNTERS)[number], number>;

function countPages(space: AddressSpace, v: Vma): Counters {
  const c = Object.fromEntries(COUNTERS.map((n) => [n, 0])) as Counters;
  const { swap } = space.phys;
  space.inspectAll(v.start, v.end, (page, swapped) => {
    if (swapped) {
      c.Swap += 4;
      c.SwapPss += 4 / swap.usersOf(swapped);
    }
    if (!page) return;
    c.Rss += 4;
    c.Pss += 4 / Math.max(1, page.uses);
    if (page.dirty) c.Pss_Dirty += 4 / Math.max(1, page.uses);
    if (page.uses > 1) c[page.dirty ? 'Shared_Dirty' : 'Shared_Clean'] += 4;
    else c[page.dirty ? 'Private_Dirty' : 'Private_Clean'] += 4;
    if (page.accessed) c.Referenced += 4;
    if (page.anon) c.Anonymous += 4;
    if (page.lent) c.LazyFree += 4;
  });
  if (v.pages?.swappedCount) c.Swap += 4 * v.pages.swappedIn(v.objectPage(v.start), v.objectPage(v.end));
  if (v.locked) c.Locked = c.Pss;
  return c;
}
const counterLines = (c: Counters): string => COUNTERS.map((n) => `${`${n}:`.padEnd(16)}${String(Math.floor(c[n])).padStart(8)} kB\n`).join('');

const POLICIES = ['default', 'prefer', 'bind', 'interleave', 'local', 'prefer (many)', 'weighted interleave'];
const POLICY_FLAGS = [[0x8000, '=static'], [0x4000, '=relative'], [0x2000, '=balancing']] as const;
/** A line of /proc/PID/numa_maps, see numa(7). */
function nodeLine(space: AddressSpace, v: Vma, reader: Task, usual: MemoryPolicy): string {
  const { mode, nodes } = v.policy ?? usual;
  const flags = POLICY_FLAGS.filter(([bit]) => mode & bit).map(([, name]) => name).join('');
  const words = [hex(v.start), `${POLICIES[mode & 7]}${flags}${nodes ? ':0' : ''}`];
  const name = vmaTitle(space, v, reader.fs.root);
  if (v.file) words.push(`file=${name.replace(/[ \t\\]/g, (c) => `\\${c.charCodeAt(0).toString(8).padStart(3, '0')}`)}`);
  else if (name === '[heap]' || name === '[stack]') words.push(name.slice(1, -1));
  let [pages, anon, dirty, most] = [0, 0, 0, 0];
  space.inspectAll(v.start, v.end, (page) => {
    if (!page) return;
    pages++;
    if (page.anon) anon++;
    if (page.dirty) dirty++;
    most = Math.max(most, page.uses);
  });
  if (anon) words.push(`anon=${anon}`);
  if (dirty) words.push(`dirty=${dirty}`);
  if (pages !== anon && pages !== dirty) words.push(`mapped=${pages}`);
  if (most > 1) words.push(`mapmax=${most}`);
  if (pages) words.push(`N0=${pages}`, 'kernelpagesize_kB=4');
  return `${words.join(' ')}\n`;
}

function vmFlags(space: AddressSpace, v: Vma): string {
  const out: string[] = [];
  if (v.prot & PROT_READ) out.push('rd');
  if (v.prot & PROT_WRITE) out.push('wr');
  if (v.prot & PROT_EXEC) out.push('ex');
  if (v.shared) out.push('sh');
  if (v.maxProt & PROT_READ) out.push('mr');
  if (v.maxProt & PROT_WRITE) out.push('mw');
  if (v.maxProt & PROT_EXEC) out.push('me');
  if (v.shared && v.maxProt & PROT_WRITE) out.push('ms');
  if (v.growsDown) out.push('gd');
  if (v.locked) out.push('lo');
  if (v.lockOnFault) out.push('lf');
  if (v.order > 0) out.push(v.order === 1 ? 'rr' : 'sr');
  if (v.dontFork) out.push('dc');
  if (v.watched & WATCH_MISSING) out.push('um');
  if (v.watched & WATCH_WRITES) out.push('uw');
  if (v.watched & WATCH_MINOR) out.push('ui');
  if (v.accounted) out.push('ac');
  if (v.noReserve) out.push('nr');
  if (v.wipeOnFork) out.push('wf');
  if (v.dontDump) out.push('dd');
  if (v.huge > 0) out.push('hg');
  if (v.huge < 0) out.push('nh');
  if (space.guards?.some(v.start, v.end)) out.push('gu');
  if (v.sealed) out.push('sl');
  if (v.droppable) out.push('dp');
  return `VmFlags: ${out.join(' ')} \n`;
}
function smaps(space: AddressSpace, root: Place): string {
  let out = '';
  for (const v of space.vmas) {
    out += mapLine(space, v, root);
    out += `Size:           ${String(kB(v.pageCount)).padStart(8)} kB\nKernelPageSize: ${'4'.padStart(8)} kB\nMMUPageSize:    ${'4'.padStart(8)} kB\n`;
    out += `${counterLines(countPages(space, v))}THPeligible:           0\n${vmFlags(space, v)}`;
  }
  return out;
}
function smapsRollup(space: AddressSpace): string {
  const { vmas } = space;
  if (vmas.length === 0) return '';
  const sum = Object.fromEntries(COUNTERS.map((n) => [n, 0])) as Counters;
  const kinds = { Pss_Anon: 0, Pss_File: 0, Pss_Shmem: 0 };
  for (const v of vmas) {
    const c = countPages(space, v);
    for (const n of COUNTERS) sum[n] += c[n];
    const anon = Math.min(c.Pss, c.Anonymous);
    kinds.Pss_Anon += anon;
    kinds[v.pages && v.pages.inode.sb instanceof MemFs ? 'Pss_Shmem' : 'Pss_File'] += c.Pss - anon;
  }
  const lines = counterLines(sum).split('\n');
  lines.splice(3, 0, ...Object.entries(kinds).map(([n, k]) => `${`${n}:`.padEnd(16)}${String(Math.floor(k)).padStart(8)} kB`));
  return `${`${hex(vmas[0]!.start)}-${hex(vmas[vmas.length - 1]!.end)} ---p 00000000 00:00 0 `.padEnd(73)}[rollup]\n${lines.join('\n')}`;
}

/** /proc/PID/mem: the position is the address. */
class MemoryFile extends OpenFile {
  private readonly space: AddressSpace | null;
  constructor(inode: Inode, path: Path, flags: number, space: AddressSpace | null) {
    super(inode, path, flags);
    this.space = space?.hold() ?? null;
  }
  override get spliceable(): boolean {
    return false;
  }
  override get pollable(): boolean {
    return false;
  }
  override get seekable(): boolean {
    return true;
  }
  override seek(_t: unknown, offset: number, whence: number): number {
    if (whence === SEEK_CUR) offset += this.pos;
    else if (whence !== SEEK_SET) fail(EINVAL);
    return (this.pos = offset);
  }
  private get alive(): AddressSpace | null {
    // Only this file is left: the program is gone.
    return this.space && this.space.users > 1 ? this.space : null;
  }
  override read(_t: unknown, buf: IoBuf, at: number): number {
    const space = this.alive;
    if (!space) return 0;
    let done = 0;
    while (buf.left > 0) {
      const part = new Uint8Array(Math.min(buf.left, 65536));
      const n = space.peek(at + done, part);
      if (n === 0) break;
      done += buf.put(part.subarray(0, n));
      if (n < part.length) break;
    }
    return done === 0 && buf.left > 0 ? fail(EIO) : done;
  }
  override write(_t: unknown, buf: IoBuf, at: number): number {
    const space = this.alive;
    if (!space) return 0;
    const data = buf.takeAll(Math.min(buf.left, 1 << 20));
    const n = space.poke(at, data);
    return n === 0 && data.length > 0 ? fail(EIO) : n;
  }
  protected override release(): void {
    this.space?.drop();
  }
}
class MemoryInode extends VirtualInode {
  private readonly who: Subject;
  constructor(who: Subject) {
    super(who.fs, 0o100600);
    this.who = who;
    who.own(this);
  }
  override alive(): boolean {
    return this.who.own(this);
  }
  override open(t: unknown, path: Path, flags: number): OpenFile {
    this.who.inspect(t as Task);
    return new MemoryFile(this, path, flags, this.who.space);
  }
}

/** /proc/PID/pagemap: 64 bits per page. */
class PageMapFile extends MemoryFile {
  private readonly target: AddressSpace | null;
  private readonly showFrames: boolean;
  constructor(inode: Inode, path: Path, flags: number, space: AddressSpace | null, showFrames: boolean) {
    super(inode, path, flags, space);
    this.target = space;
    this.showFrames = showFrames;
  }
  override read(_t: unknown, buf: IoBuf, at: number): number {
    if (at % 8 !== 0 || buf.left % 8 !== 0) fail(EINVAL);
    if (!this.target) return 0;
    const count = Math.min(buf.left / 8, 4096, 2 ** 26 - at / 8);
    if (count <= 0) return 0;
    const w = new StructWriter(count * 8);
    for (let i = 0; i < count; i++) {
      const va = (at / 8 + i) * PAGE_SIZE;
      const page = this.target.inspect(va);
      const swapped = page ? 0 : this.target.inspectSwapped(va);
      const { zero, guarded, poisoned, writeProtected } = this.target.marks(va);
      let bits = (writeProtected ? 1n << 57n : 0n) | (guarded ? 1n << 58n : 0n);
      if (page) bits |= (1n << 63n) | (page.anon ? 0n : 1n << 61n) | (page.uses <= 1 ? 1n << 56n : 0n) | BigInt(this.showFrames ? page.frame : 0);
      else if (zero) bits |= 1n << 63n;
      else if (swapped) bits |= (1n << 62n) | BigInt(this.showFrames ? areaOf(swapped) + slotOf(swapped) * 32 : 0);
      else if (guarded || poisoned || writeProtected) bits |= 1n << 62n;
      w.u64(bits);
    }
    return buf.put(w.bytes);
  }
  override write(): number {
    return fail(EINVAL);
  }
}
class PageMapInode extends MemoryInode {
  constructor(who: Subject) {
    super(who);
    this.mode = 0o100400;
  }
  override open(t: unknown, path: Path, flags: number): OpenFile {
    const who = (this as unknown as { who: Subject }).who;
    who.survey(t as Task);
    return new PageMapFile(this, path, flags, who.space, (t as Task).capable(CAP_SYS_ADMIN, who.fs.kernel.initUserns));
  }
}

// ---------------------------------------------------------------------------
// Texts
// ---------------------------------------------------------------------------

const STATES: Record<Task['state'], string> = {
  runnable: 'R (running)', sleeping: 'S (sleeping)', blocked: 'D (disk sleep)', stopped: 'T (stopped)', traced: 't (tracing stop)', zombie: 'Z (zombie)', dead: 'Z (zombie)',
};
const stateOf = (t: Task): string => (t.process.zombie ? STATES.zombie : STATES[t.state]);

/** Signals that are ignored and caught. */
function dispositions(t: Task): [ignored: SigSet, caught: SigSet] {
  let ignored = 0n;
  let caught = 0n;
  t.handlers.actions.forEach((a, n) => {
    if (n === 0) return;
    if (a.handler === SIG_IGN) ignored |= sigBit(n);
    else if (a.handler !== SIG_DFL) caught |= sigBit(n);
  });
  return [ignored, caught];
}
const parentPid = (who: Subject): number => who.process.parent?.pid.in(who.fs.ns) ?? 0;

function stat(who: Subject, reader: Task): string {
  const { task: t, process: p, space } = who;
  const { ns } = who.fs;
  const u = who.single ? { ...t.usage } : p.usage();
  const c = p.childUsage;
  const open = mayInspect(reader, t);
  const low = (s: SigSet): string => (s & 0x7fffffffn).toString();
  const [ignored, caught] = dispositions(t);
  const running = [...p.tasks].reduce((n, o) => n + who.fs.kernel.runningTime(o), 0);
  const tty = p.terminal;
  const secret = (n: number): number => (open ? n : 0);
  const rss = p.limits[RLIMIT_RSS]!.soft;
  return [
    who.pid.in(ns), `(${t.comm})`, stateOf(t)[0], parentPid(who), p.group.in(ns), p.session.in(ns), tty?.dev ?? 0, tty?.foreground?.in(ns) ?? -1,
    0x400000, u.minorFaults + (space && !who.single ? space.minorFaults : 0), c.minorFaults, u.majorFaults + (space && !who.single ? space.majorFaults : 0), c.majorFaults,
    ticks(u.utime), ticks(u.stime + running), ticks(c.utime), ticks(c.stime), Scheduler.priority(t.role), t.nice, p.threads.length, 0,
    ticks((who.single ? t.startTime : p.startTime) + reader.ns.time.boottime), (space?.totalPages ?? 0) * PAGE_SIZE, space?.rss ?? 0,
    rss === Infinity ? '18446744073709551615' : rss,
    space ? (open ? space.codeStart : 1) : 0, space ? (open ? space.codeEnd : 1) : 0, secret(space?.stackStart ?? 0), 0, 0,
    low(t.pending.set | (who.single ? 0n : p.pending.set)), low(t.blocked), low(ignored), low(caught), secret(t.state === 'sleeping' ? 1 : 0), 0, 0, p.exitSignal, 0, t.rtPriority, t.policy, 0, 0, 0,
    secret(space?.dataStart ?? 0), secret(space?.dataEnd ?? 0), secret(space?.brkStart ?? 0), secret(space?.argStart ?? 0), secret(space?.argEnd ?? 0),
    secret(space?.envStart ?? 0), secret(space?.envEnd ?? 0), secret(p.zombie ? p.exitStatus : 0),
  ].join(' ') + '\n';
}

function status(who: Subject, reader: Task): string {
  const { task: t, process: p, space } = who;
  const { ns } = who.fs;
  const { cred } = t;
  const view = reader.cred.userns;
  const set = (s: bigint): string => s.toString(16).padStart(16, '0');
  const [ignored, caught] = dispositions(t);
  const levels = (pid: Pid): string => pid.numbers.filter((n) => n.ns.level >= ns.level).map((n) => n.nr).join('\t');
  const name = t.comm.replace(/\\/g, '\\\\').replace(/\n/g, '\\n');
  let out = `Name:\t${name}\n`;
  if (space) out += `Umask:\t0${t.fs.umask.toString(8).padStart(3, '0')}\n`;
  out += `State:\t${stateOf(t)}\nTgid:\t${p.pid.in(ns)}\nNgid:\t0\nPid:\t${who.pid.in(ns)}\nPPid:\t${parentPid(who)}\nTracerPid:\t${t.tracing?.tracer.pidRef.in(ns) ?? 0}\n`;
  out += `Uid:\t${[cred.uid, cred.euid, cred.suid, cred.fsuid].map((u) => view.showUid(u)).join('\t')}\n`;
  out += `Gid:\t${[cred.gid, cred.egid, cred.sgid, cred.fsgid].map((g) => view.showGid(g)).join('\t')}\n`;
  out += `FDSize:\t${space ? t.files.capacity : 0}\nGroups:\t${cred.groups.map((g) => `${view.showGid(g)} `).join('') || ' '}\n`;
  out += `NStgid:\t${levels(p.pid)}\nNSpid:\t${levels(who.pid)}\nNSpgid:\t${levels(p.group)}\nNSsid:\t${levels(p.session)}\nKthread:\t0\n`;
  if (space) {
    const pages = (n: string, count: number): string => `${n}:\t${String(kB(count)).padStart(8)} kB\n`;
    const text = Math.ceil((space.codeEnd - space.codeStart) / PAGE_SIZE);
    const stack = space.find(space.stackStart)?.pageCount ?? 0;
    const code = space.vmas.reduce((n, v) => (v.prot & PROT_EXEC && !v.shared ? n + v.pageCount : n), 0);
    out += pages('VmPeak', Math.max(space.peakSize, space.totalPages)) + pages('VmSize', space.totalPages) + pages('VmLck', space.lockedPages) + pages('VmPin', 0);
    out += pages('VmHWM', Math.max(space.peakRss, space.rss)) + pages('VmRSS', space.rss) + pages('RssAnon', space.rssAnon) + pages('RssFile', space.rssFile);
    out += pages('RssShmem', space.rssShared) + pages('VmData', space.dataPages) + pages('VmStk', stack) + pages('VmExe', text);
    out += pages('VmLib', Math.max(0, code - text)) + pages('VmPTE', space.tableBytes / PAGE_SIZE) + pages('VmSwap', space.swapped) + pages('HugetlbPages', 0);
    out += `CoreDumping:\t${p.coreDumping ? 1 : 0}\nTHP_enabled:\t${t.thpDisabled ? 0 : 1}\nuntag_mask:\t0xffffffffffffffff\n`;
  }
  out += `Threads:\t${p.threads.length}\nSigQ:\t${p.pending.count + t.pending.count}/${t.limit(RLIMIT_SIGPENDING)}\n`;
  out += `SigPnd:\t${set(t.pending.set)}\nShdPnd:\t${set(p.pending.set)}\nSigBlk:\t${set(t.blocked)}\nSigIgn:\t${set(ignored)}\nSigCgt:\t${set(caught)}\n`;
  out += `CapInh:\t${set(cred.inheritable)}\nCapPrm:\t${set(cred.permitted)}\nCapEff:\t${set(cred.effective)}\nCapBnd:\t${set(cred.bounding)}\nCapAmb:\t${set(cred.ambient)}\n`;
  out += `NoNewPrivs:\t${t.noNewPrivs ? 1 : 0}\nSeccomp:\t${t.seccomp?.mode ?? 0}\nSeccomp_filters:\t${t.seccomp?.filters.length ?? 0}\n`;
  out += `Speculation_Store_Bypass:\tnot vulnerable\nSpeculationIndirectBranch:\tnot affected\n`;
  out += `Cpus_allowed:\t1\nCpus_allowed_list:\t0\nMems_allowed:\t00000001\nMems_allowed_list:\t0\n`;
  return `${out}voluntary_ctxt_switches:\t${t.usage.voluntary}\nnonvoluntary_ctxt_switches:\t${t.usage.involuntary}\n`;
}

const LIMITS: [string, string, scale?: number][] = [
  ['Max cpu time', 'seconds'], ['Max file size', 'bytes'], ['Max data size', 'bytes'], ['Max stack size', 'bytes'], ['Max core file size', 'bytes'],
  ['Max resident set', 'bytes'], ['Max processes', 'processes'], ['Max open files', 'files'], ['Max locked memory', 'bytes'], ['Max address space', 'bytes'],
  ['Max file locks', 'locks'], ['Max pending signals', 'signals'], ['Max msgqueue size', 'bytes'], ['Max nice priority', ''], ['Max realtime priority', ''],
  ['Max realtime timeout', 'us'],
];
function limits(p: Process): string {
  const show = (n: number): string => (n === Infinity ? 'unlimited' : String(n));
  const row = (a: string, b: string, c: string, d: string): string => `${a.padEnd(25)} ${b.padEnd(20)} ${c.padEnd(20)} ${d && d.padEnd(10)}\n`;
  return row('Limit', 'Soft Limit', 'Hard Limit', 'Units') + LIMITS.map(([name, unit], i) => row(name, show(p.limits[i]!.soft), show(p.limits[i]!.hard), unit)).join('');
}

function posixTimers(who: Subject): string {
  const kinds: Record<number, string> = { 0: 'signal', 1: 'none', 2: 'thread', 4: 'signal' };
  let out = '';
  for (const p of ProcessTimers.of(who.process).posix.values()) {
    const target = p.notify === 4 && p.target ? `tid.${p.target.pidRef.in(who.fs.ns)}` : `pid.${who.process.pid.in(who.fs.ns)}`;
    out += `ID: ${p.id}\nsignal: ${p.signo}/${hex(Number(p.value & 0xffffffffffffffffn), 16)}\nnotify: ${kinds[p.notify] ?? 'signal'}/${target}\nClockID: ${p.clockId}\n`;
  }
  return out;
}

/** The title that the program shows. It may write over it, and over the environment behind it. */
function commandLine(space: AddressSpace): Uint8Array {
  const { argStart, argEnd, envEnd } = space;
  if (argEnd <= argStart) return new Uint8Array(0);
  const out = new Uint8Array(argEnd - argStart);
  const n = space.peek(argStart, out);
  if (n < out.length || out[n - 1] === 0) return out.subarray(0, n);
  const more = new Uint8Array(Math.max(0, Math.min(envEnd - argStart, 65536)));
  const got = more.subarray(0, space.peek(argStart, more));
  const end = got.indexOf(0);
  return got.subarray(0, end < 0 ? got.length : end + 1);
}

function schedText(who: Subject): string {
  const { task: t, process: p } = who;
  const ms = (ns: number): string => (ns / 1e6).toFixed(6);
  const rows: [string, string | number][] = [
    ['se.exec_start', ms(who.fs.kernel.now())], ['se.vruntime', ms(t.virtualTime)], ['se.sum_exec_runtime', ms(t.usage.utime + t.usage.stime)], ['se.nr_migrations', 0],
    ['nr_switches', t.usage.voluntary + t.usage.involuntary], ['nr_voluntary_switches', t.usage.voluntary], ['nr_involuntary_switches', t.usage.involuntary],
    ['policy', t.policy], ['prio', 100 + Scheduler.priority(t.role)],
  ];
  const title = `${t.comm} (${who.pid.in(who.fs.ns)}, #threads: ${p.tasks.size})\n${'-'.repeat(67)}\n`;
  return title + rows.map(([n, v]) => `${n.padEnd(45)}:${String(v).padStart(21)}\n`).join('');
}

const io = (n: IoCounts): string =>
  `rchar: ${n.readChars}\nwchar: ${n.writeChars}\nsyscr: ${n.readCalls}\nsyscw: ${n.writeCalls}\nread_bytes: ${n.readBytes}\nwrite_bytes: ${n.writeBytes}\ncancelled_write_bytes: ${n.cancelledWriteBytes}\n`;

// ---------------------------------------------------------------------------
// The directory
// ---------------------------------------------------------------------------

type Maker = (who: Subject) => Inode;
const text = (mode: number, spec: (who: Subject) => TextSpec): Maker => (who) => new PidText(who, mode, spec(who));
const show = (mode: number, read: (who: Subject, t: Task) => string | Uint8Array): Maker => text(mode, (who) => ({ read: (t) => read(who, t) }));
const memory = (mode: number, read: (who: Subject, t: Task) => string | Uint8Array): Maker =>
  text(mode, (who) => ({ open: (t) => who.survey(t), read: (t) => read(who, t) }));
/** One of the files where lseek(2) knows an end. */
const ended = (maker: Maker, positions = POSITIONS): Maker => (who) => {
  const inode = maker(who) as TextInode;
  inode.spec.positions = positions;
  return inode;
};
/** Only for those who might trace the process. */
const secret = (mode: number, error: number, read: (who: Subject, t: Task) => string | Uint8Array): Maker =>
  text(mode, (who) => ({
    read: (t) => {
      who.inspect(t, error);
      return read(who, t);
    },
  }));
const note = (mode: number, name: string, initial: string, check: (text: string, t: Task, who: Subject) => string): Maker =>
  text(mode, (who) => ({
    read: () => who.process.notes.get(name) ?? initial,
    write: (t, v) => void who.process.notes.set(name, check(v, t, who)),
  }));
const place = (who: Subject, pick: (t: Task) => Place): Inode => {
  const find = (): Place => {
    const t = who.task;
    return t.space ? pick(t) : fail(ENOENT);
  };
  return new PidLink(
    who,
    () => {
      who.inspect(who.fs.caller);
      return describePlace(find(), who.fs.caller.fs.root);
    },
    (t) => {
      who.inspect(t);
      return find();
    },
  );
};
const mountTable = (mode: number, make: (root: Place, reader: Task) => string): Maker =>
  text(mode, (who) => ({
    read: (t) => (who.task.space ? make(who.task.fs.root, t) : fail(EINVAL)),
    watch: { queue: who.task.ns.mount.queue, version: () => who.find()?.ns.mount.version ?? 0 },
    ready: readyToRead,
    spliceable: true,
    pollable: true,
  }));

/** More of a write is not looked at. */
const OOM_BYTES = 12;
function setOomAdj(t: Task, who: Subject, value: number): void {
  const p = who.process;
  if (value < p.oomScoreAdj && value < p.oomScoreAdjMin && !t.capable(CAP_SYS_RESOURCE)) fail(EACCES);
  p.oomScoreAdj = value;
  if (t.capable(CAP_SYS_RESOURCE)) p.oomScoreAdjMin = value;
}

const PER_THREAD: Record<string, Maker> = {
  attr: (who) => {
    const dir = new AttrDir(who, 0o555);
    for (const n of ['current', 'prev', 'exec', 'fscreate', 'keycreate', 'sockcreate']) {
      dir.add(n, new PidText(who, n === 'prev' ? 0o444 : 0o666, { read: () => fail(EINVAL), write: () => fail(EINVAL), positions: POSITIONS }));
    }
    return dir;
  },
  auxv: memory(0o400, (who) => who.space?.auxv ?? ''),
  cgroup: show(0o444, (who, t) => `0::${who.task.cgroup.path(t.ns.cgroup.root)}${who.task.cgroup.removed ? ' (deleted)' : ''}\n`),
  clear_refs: text(0o200, (who) => ({
    write: (_t, v) => {
      const what = parseNumber(v, { min: 1, max: 5, decimal: true });
      if (what === 5 && who.space) who.space.peakRss = who.space.rss;
    },
  })),
  cmdline: show(0o444, (who) => (who.space ? commandLine(who.space) : '')),
  comm: text(0o644, (who) => ({
    read: () => `${who.task.comm}\n`,
    write: (t, v) => (t.process === who.process ? who.task.setName(v.replace(/\n$/, '').replace(/\0.*$/s, '')) : fail(EINVAL)),
  })),
  cpuset: show(0o444, () => '/\n'),
  cwd: (who) => place(who, (t) => t.fs.cwd),
  environ: memory(0o400, (who) => {
    const { space } = who;
    if (!space) return '';
    const out = new Uint8Array(Math.max(0, space.envEnd - space.envStart));
    return out.subarray(0, space.peek(space.envStart, out));
  }),
  exe: (who) => place(who, () => (who.space?.exe?.path as Place | null | undefined) ?? fail(ENOENT)),
  fd: (who) => new FdDir(who),
  fdinfo: (who) => new FdInfoDir(who),
  gid_map: text(0o644, (who) => ({
    read: (t) => showMap(who.task.cred.userns, 'gid', t.cred.userns),
    write: (t, v) => writeMap(who.task.cred.userns, 'gid', t.cred, beforeZero(v)),
  })),
  io: secret(0o400, EACCES, (who) => io(who.single ? who.task.io : who.process.io())),
  limits: text(0o644, (who) => ({ read: () => limits(who.process) })),
  loginuid: note(0o644, 'loginuid', '4294967295', (v) => String(parseNumber(v, { max: 0xffffffff, decimal: true, bare: true }))),
  maps: text(0o444, (who) => ({
    open: (t) => who.survey(t),
    read: (t) => (who.space ? maps(who.space, t.fs.root) : ''),
    ioctl: (t, request, arg) => {
      if (request % 65536 !== 0x6611 || request >>> 30 !== 3) return fail(ENOTTY);
      return queryMap(t, who.space ?? fail(ESRCH), t.fs.root, arg);
    },
  })),
  mem: (who) => new MemoryInode(who),
  mountinfo: mountTable(0o444, mountInfo),
  mounts: mountTable(0o444, mounts),
  net: (who) => who.fs.netDir(who),
  ns: (who) => new NsDir(who, 0o511),
  numa_maps: memory(0o444, (who, t) => (who.space?.vmas ?? []).map((v) => nodeLine(who.space!, v, t, policyOf(who.task))).join('')),
  oom_adj: text(0o644, (who) => ({
    read: () => `${who.process.oomScoreAdj === 1000 ? 15 : Math.trunc((who.process.oomScoreAdj * 17) / 1000)}\n`,
    write: (t, v) => {
      const n = parseNumber(v.slice(0, OOM_BYTES), { min: -17, max: 15 });
      setOomAdj(t, who, n === 15 ? 1000 : Math.trunc((n * 1000) / 17));
      return Math.min(v.length, OOM_BYTES);
    },
  })),
  oom_score: show(0o444, (who) => `${who.fs.kernel.processes.badness(who.process)}\n`),
  oom_score_adj: text(0o644, (who) => ({
    read: () => `${who.process.oomScoreAdj}\n`,
    write: (t, v) => {
      setOomAdj(t, who, parseNumber(v.slice(0, OOM_BYTES), { min: -1000, max: 1000 }));
      return Math.min(v.length, OOM_BYTES);
    },
  })),
  pagemap: (who) => new PageMapInode(who),
  personality: secret(0o400, EPERM, (who) => `${hex(who.task.personality)}\n`),
  projid_map: text(0o644, (who) => ({ read: () => (who.task.cred.userns.parent ? '' : '         0          0 4294967295\n'), write: () => fail(EPERM) })),
  root: (who) => place(who, (t) => t.fs.root),
  sched: text(0o644, (who) => ({ read: () => schedText(who), write: () => undefined })),
  schedstat: show(0o444, (who) => `${Math.round(who.task.usage.utime + who.task.usage.stime)} ${Math.round(who.task.usage.waited)} ${timesRun(who.task)}\n`),
  sessionid: show(0o444, () => '4294967295'),
  setgroups: text(0o644, (who) => ({
    read: () => (who.task.cred.userns.setgroupsAllowed ? 'allow\n' : 'deny\n'),
    write: (t, v) => writeSetgroups(who.task.cred.userns, t.cred, beforeZero(v)),
  })),
  smaps: memory(0o444, (who, t) => (who.space ? smaps(who.space, t.fs.root) : '')),
  smaps_rollup: memory(0o444, (who) => (who.space ? smapsRollup(who.space) : fail(ESRCH))),
  stack: text(0o400, (who) => ({
    read: (t) => {
      if (!t.capable(CAP_SYS_ADMIN)) fail(EACCES);
      who.inspect(t, EPERM);
      return '';
    },
  })),
  stat: show(0o444, stat),
  statm: show(0o444, (who) => {
    const { space: s } = who;
    if (!s) return '0 0 0 0 0 0 0\n';
    return `${s.totalPages} ${s.rss} ${s.rssFile + s.rssShared} ${Math.ceil((s.codeEnd - s.codeStart) / PAGE_SIZE)} 0 ${s.dataPages} 0\n`;
  }),
  status: show(0o444, status),
  syscall: secret(0o400, EPERM, (who) => {
    const { task: t } = who;
    if (t.state === 'runnable') return 'running\n';
    const at = `0x${t.x(2).toString(16)} 0x${t.pc.toString(16)}\n`;
    if (t.syscallNr < 0) return `-1 ${at}`;
    const args = [t.syscallArg0, ...[11, 12, 13, 14, 15].map((n) => t.xBig(n))];
    return `${t.syscallNr} ${args.map((a) => `0x${a.toString(16)}`).join(' ')} ${at}`;
  }),
  uid_map: text(0o644, (who) => ({
    read: (t) => showMap(who.task.cred.userns, 'uid', t.cred.userns),
    write: (t, v) => writeMap(who.task.cred.userns, 'uid', t.cred, beforeZero(v)),
  })),
  wchan: show(0o444, () => '0'),
};
for (const name of ['auxv', 'clear_refs', 'cmdline', 'environ', 'loginuid', 'sessionid']) PER_THREAD[name] = ended(PER_THREAD[name]!);
for (const name of ['oom_adj', 'oom_score_adj']) PER_THREAD[name] = ended(PER_THREAD[name]!, Infinity);

const PER_PROCESS: Record<string, Maker> = {
  autogroup: text(0o644, () => ({ read: () => '/autogroup-1 nice 0\n', write: (_t, v) => void parseNumber(v, { min: -20, max: 19 }) })),
  coredump_filter: ended(note(0o644, 'coredump_filter', '00000033\n', (v) => `${hex(parseNumber(v, { max: 0xffffffff, bare: true }) & 0x1ff)}\n`)),
  map_files: (who) => new MapFilesDir(who, 0o500),
  mountstats: text(0o400, (who) => ({ read: () => (who.task.space ? mountStats(who.task.fs.root) : fail(EINVAL)), spliceable: true })),
  task: (who) => new TaskDir(who),
  timens_offsets: text(0o644, (who) => ({
    read: () => {
      const { timeForChildren: time } = who.task.ns;
      const row = (name: string, ns: number): string => {
        const seconds = Math.floor(ns / 1e9);
        return `${name.padEnd(10)} ${String(seconds).padStart(10)} ${String(ns - seconds * 1e9).padStart(9)}\n`;
      };
      return row('monotonic', time.monotonic) + row('boottime', time.boottime);
    },
    write: (t, v) => setTimeOffsets(t, who, v),
  })),
  timers: text(0o444, (who) => ({ open: (t) => who.inspect(t), read: () => posixTimers(who) })),
  timerslack_ns: text(0o666, (who) => ({
    read: (t) => {
      if (t.process !== who.process && !t.capable(CAP_SYS_NICE, who.task.cred.userns)) fail(EPERM);
      return `${who.task.timerSlack}\n`;
    },
    write: (t, v) => {
      if (t.process !== who.process && !t.capable(CAP_SYS_NICE, who.task.cred.userns)) fail(EPERM);
      who.task.timerSlack = parseNumber(v, { decimal: true, bare: true }) || who.task.defaultSlack;
    },
  })),
};

/** See "/proc/[pid]/timens_offsets" in time_namespaces(7). */
function setTimeOffsets(t: Task, who: Subject, v: string): Maybe<void> {
  const time = who.task.ns.timeForChildren;
  if (!t.capable(25, time.userns)) fail(EPERM);
  if (time.sealed) fail(EACCES);
  const changes: [string, number][] = [];
  for (const line of v.replace(/\n$/, '').split('\n')) {
    const m = /^\s*(monotonic|boottime|1|7)\s+(-?\d+)\s+(\d+)\s*$/.exec(line) ?? fail(EINVAL);
    const ns = Number(m[2]) * 1e9 + Number(m[3]);
    if (Number(m[3]) > 999999999) fail(EINVAL);
    // The clock may not become negative, nor come near its end.
    if (who.fs.kernel.now() + ns < 0 || Number(m[2]) > 4611686018) fail(34);
    changes.push([m[1]!, ns]);
  }
  if (changes.length === 0 || changes.length > 2) fail(EINVAL);
  for (const [clock, ns] of changes) {
    if (clock === 'monotonic' || clock === '1') time.monotonic = ns;
    else time.boottime = ns;
  }
}

class AttrDir extends PidDir {}

export class ProcessDir extends PidDir {
  readonly made = new Map<ByteString, Inode>();
  constructor(who: Subject) {
    super(who, 0o555);
    this.attributes = FS_IMMUTABLE_FL;
    this.nlink = who.single ? 7 : 9;
  }
  get subject(): Subject {
    return this.who;
  }
  private table(name: ByteString): Maker | undefined {
    if (this.who.single) return name === 'children' ? children : Object.hasOwn(PER_THREAD, name) ? PER_THREAD[name] : undefined;
    return Object.hasOwn(PER_THREAD, name) ? PER_THREAD[name] : Object.hasOwn(PER_PROCESS, name) ? PER_PROCESS[name] : undefined;
  }
  override lookup(name: ByteString): Inode | null {
    if (this.who.gone) return null;
    const have = this.made.get(name);
    if (have) return have;
    const make = this.table(name);
    if (!make) return null;
    const inode = make(this.who);
    this.made.set(name, inode);
    return inode;
  }
  override iterate(cookie: number, emit: DirEmit): void {
    if (this.who.gone) fail(ENOENT);
    const names = this.who.single ? [...Object.keys(PER_THREAD), 'children'] : [...Object.keys(PER_THREAD), ...Object.keys(PER_PROCESS)];
    for (let i = Math.max(0, cookie - 2); i < names.length; i++) {
      const inode = this.lookup(names[i]!);
      if (inode && !emit(names[i]!, inode.ino, dirType(inode.mode), i + 3)) return;
    }
  }
}
const children: Maker = show(0o444, (who) =>
  [...who.process.children].filter((c) => c.parentTask === who.task || (c.parentTask?.exited && who.task === who.process.leader)).map((c) => `${c.pid.in(who.fs.ns)} `).join(''));

/** The name in /proc for the caller. */
export function selfPid(fs: ProcFs, t: Task): number {
  return t.process.pid.in(fs.ns) || fail(ENOENT);
}
