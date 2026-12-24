/** Shared memory segments: shmget(2), shmat(2), shmctl(2). */
import { PAGE_SIZE } from '../../cpu/layout.ts';
import type { RegularFile } from '../../fs/regular.ts';
import { StructWriter } from '../../lib/struct.ts';
import { pageUp } from '../../mm/address-space.ts';
import type { AddressSpace } from '../../mm/address-space.ts';
import { PROT_EXEC, PROT_READ, PROT_WRITE } from '../../mm/vma.ts';
import { CAP_IPC_LOCK } from '../cred.ts';
import { EINVAL, ENOMEM, ENOSPC, EPERM, fail } from '../errno.ts';
import type { Kernel } from '../kernel.ts';
import { RLIMIT_AS, RLIMIT_MEMLOCK } from '../limits.ts';
import type { Pid } from '../pid.ts';
import type { Task } from '../task.ts';
import type { IpcNamespace } from './namespace.ts';
import { IPC_INFO, IPC_RMID, IPC_SET, IPC_STAT, IpcObject, showPid } from './table.ts';

const SHM_HUGETLB = 0o4000;
const SHM_NORESERVE = 0o10000;
const SHM_RDONLY = 0o10000;
const SHM_RND = 0o20000;
const SHM_REMAP = 0o40000;
const SHM_EXEC = 0o100000;
const SHM_DEST = 0o1000;
const SHM_LOCKED = 0o2000;
const SHM_LOCK = 11;
const SHM_UNLOCK = 12;
const SHM_STAT = 13;
const SHM_INFO = 14;
const SHM_STAT_ANY = 15;
const TASK_END = 2 ** 38;

export class Segment extends IpcObject {
  readonly size: number;
  readonly file: RegularFile;
  readonly creator: Pid;
  private readonly kernel: Kernel;
  private readonly ns: IpcNamespace;
  private readonly charged: number;
  lastPid: Pid | null = null;
  attaches = 0;
  attached = 0;
  detached = 0;
  locked = false;
  /** Goes away with its last user. */
  doomed = false;

  constructor(t: Task, ns: IpcNamespace, key: number, size: number, flags: number) {
    super(t, key, flags);
    this.kernel = t.kernel;
    this.ns = ns;
    this.size = size;
    this.creator = t.process.pid;
    const pages = pageUp(size) / PAGE_SIZE;
    this.charged = flags & SHM_NORESERVE ? 0 : pages;
    if (!t.kernel.mayCommit(this.charged, t.space!)) fail(ENOMEM);
    t.kernel.committed += this.charged;
    this.file = t.kernel.filesystems.sharedMemory(pageUp(size), `SYSV${(key >>> 0).toString(16).padStart(8, '0')}`, { uid: this.uid, gid: this.gid });
  }
  get pages(): number {
    return pageUp(this.size) / PAGE_SIZE;
  }
  get resident(): number {
    return this.file.inode.pages?.count ?? 0;
  }
  get swapped(): number {
    return this.file.inode.pages?.swappedCount ?? 0;
  }
  /** SHM_LOCK: the pages stay in memory. */
  lock(on: boolean): void {
    this.locked = on;
    this.file.inode.pages!.swappable = !on;
  }

  // ---- called by mappings

  attach(_space: AddressSpace): void {
    this.attaches++;
    this.used();
    this.attached = this.now();
  }
  detach(_space: AddressSpace): void {
    this.attaches--;
    this.used();
    this.detached = this.now();
    // A mapping that is being split lets go for a moment, so look again later.
    if (this.attaches === 0) this.kernel.defer(() => this.tidy());
  }
  private used(): void {
    this.lastPid = this.kernel.currentTask()?.process.pid ?? this.lastPid;
  }
  private now(): number {
    return Number(this.kernel.realtime() / 1000000000n);
  }
  private tidy(): void {
    if (this.attaches === 0 && !this.removed && (this.doomed || this.ns.shmRmidForced)) this.destroy();
  }

  /** IPC_RMID */
  condemn(): void {
    this.doomed = true;
    this.ns.shm.hide(this);
    if (this.attaches === 0) this.destroy();
  }
  destroy(): void {
    if (this.removed) return;
    this.ns.shm.remove(this);
    this.kernel.committed -= this.charged;
    this.file.drop();
  }

  struct(t: Task): Uint8Array {
    const w = this.writePerm(t, new StructWriter(112), (this.doomed ? SHM_DEST : 0) | (this.locked ? SHM_LOCKED : 0));
    w.u64(this.size).u64(this.attached).u64(this.detached).u64(this.changed);
    return w.u32(showPid(t, this.creator)).u32(showPid(t, this.lastPid)).u64(this.attaches).bytes;
  }
}

export function shmget(t: Task, key: number, size: number, flags: number): number {
  const ns = t.ns.ipc;
  return ns.shm.open(
    t, key, flags, ns.shmMni,
    () => {
      if (size < 1 || BigInt(size) > ns.shmMax) fail(EINVAL);
      if (flags & SHM_HUGETLB) fail(EINVAL);
      const used = ns.shm.all().reduce((n, s) => n + s.pages, 0);
      if (BigInt(used + Math.ceil(size / PAGE_SIZE)) > ns.shmAll) fail(ENOSPC);
      if (ns.shm.size >= ns.shmMni) fail(ENOSPC);
      return new Segment(t, ns, key, size, flags);
    },
    (s) => {
      if (size > s.size) fail(EINVAL);
    },
  );
}

export function shmat(t: Task, id: number, addr: number, flags: number): number {
  const seg = t.ns.ipc.shm.get(id);
  const space = t.space!;
  if (addr !== 0) {
    if (addr % PAGE_SIZE !== 0) {
      if (!(flags & SHM_RND)) fail(EINVAL);
      addr -= addr % PAGE_SIZE;
      if (addr === 0 && flags & SHM_REMAP) fail(EINVAL);
    }
  } else if (flags & SHM_REMAP) {
    fail(EINVAL);
  }
  const readOnly = (flags & SHM_RDONLY) !== 0;
  let prot = readOnly ? PROT_READ : PROT_READ | PROT_WRITE;
  let wanted = readOnly ? 4 : 6;
  if (flags & SHM_EXEC) {
    prot |= PROT_EXEC;
    wanted |= 1;
  }
  seg.demand(t, wanted);
  const length = pageUp(seg.size);
  if (addr === 0) {
    addr = space.findFree(length);
  } else {
    if (addr + length > TASK_END) fail(EINVAL);
    if (!(flags & SHM_REMAP) && !space.isFree(addr, addr + length)) fail(EINVAL);
  }
  if (space.totalPages * PAGE_SIZE + length > t.limit(RLIMIT_AS)) fail(ENOMEM);
  if (space.vmas.length > t.kernel.settings.maxMapCount) fail(ENOMEM);
  space.map({ start: addr, length, prot, maxProt: readOnly ? PROT_READ | PROT_EXEC : 7, shared: true, pages: seg.file.inode.pages, file: seg.file, segment: seg });
  return addr;
}

export function shmdt(t: Task, addr: number): number {
  if (addr % PAGE_SIZE !== 0) fail(EINVAL);
  const space = t.space!;
  let seg: Segment | null = null;
  // Parts of it may be unmapped already.
  for (const v of [...space.vmas]) {
    if (v.start < addr || !v.segment || v.start - v.pageOffset * PAGE_SIZE !== addr) continue;
    if (seg && v.segment !== seg) continue;
    seg = v.segment as Segment;
    space.unmap(v.start, v.end);
  }
  return seg ? 0 : fail(EINVAL);
}

export function shmctl(t: Task, id: number, cmd: number, buf: number): number {
  const ns = t.ns.ipc;
  if (id < 0) fail(EINVAL);
  switch (cmd) {
    case IPC_INFO:
      t.mem.write(buf, new StructWriter(72).u64(ns.shmMax).u64(1).u64(ns.shmMni).u64(ns.shmMni).u64(ns.shmAll).bytes);
      return ns.shm.highest;
    case SHM_INFO: {
      const all = ns.shm.all();
      const sum = (f: (s: Segment) => number): number => all.reduce((n, s) => n + f(s), 0);
      t.mem.write(buf, new StructWriter(48).u64(all.length).u64(sum((s) => s.pages)).u64(sum((s) => s.resident)).u64(sum((s) => s.swapped)).bytes);
      return ns.shm.highest;
    }
    case IPC_STAT:
    case SHM_STAT:
    case SHM_STAT_ANY: {
      const seg = cmd === IPC_STAT ? ns.shm.get(id) : ns.shm.at(id);
      if (cmd !== SHM_STAT_ANY) seg.demand(t, 4);
      t.mem.write(buf, seg.struct(t));
      return cmd === IPC_STAT ? 0 : seg.id;
    }
    case IPC_SET: {
      const bytes = t.mem.read(buf, 112);
      const seg = ns.shm.get(id);
      seg.demandOwner(t);
      seg.setPerm(t, bytes);
      return 0;
    }
    case IPC_RMID: {
      const seg = ns.shm.get(id);
      seg.demandOwner(t);
      seg.condemn();
      return 0;
    }
    case SHM_LOCK:
    case SHM_UNLOCK: {
      const seg = ns.shm.get(id);
      const { euid } = t.cred;
      if (!t.cred.capable(CAP_IPC_LOCK, ns.userns)) {
        if (euid !== seg.uid && euid !== seg.cuid) fail(EPERM);
        if (cmd === SHM_LOCK && t.limit(RLIMIT_MEMLOCK) === 0) fail(EPERM);
        if (cmd === SHM_LOCK && seg.size > t.limit(RLIMIT_MEMLOCK)) fail(ENOMEM);
      }
      seg.lock(cmd === SHM_LOCK);
      return 0;
    }
    default:
      return fail(EINVAL);
  }
}
/** Limits near 2^64 lose their last digits as numbers. Show the one everybody has. */
const big = (n: number): bigint => (n >= 2 ** 64 - 2 ** 25 ? (1n << 64n) - 1n - (1n << 24n) : BigInt(n));
export { big as showLimit };

export function shmTable(t: Task): string {
  const p = (v: string | number, n: number): string => String(v).padStart(n);
  const u = t.cred.userns;
  return (
    '       key      shmid perms                  size  cpid  lpid nattch   uid   gid  cuid  cgid      atime      dtime      ctime                   rss                  swap\n' +
    t.ns.ipc.shm.all().map((s) => {
      const mode = (s.mode | (s.doomed ? SHM_DEST : 0) | (s.locked ? SHM_LOCKED : 0)).toString(8);
      return (
        `${p(s.key | 0, 10)} ${p(s.id, 10)}  ${p(mode, 4)} ${p(s.size, 21)} ${p(showPid(t, s.creator), 5)} ${p(showPid(t, s.lastPid), 5)}  ${p(s.attaches, 5)} ` +
        `${p(u.showUid(s.uid), 5)} ${p(u.showGid(s.gid), 5)} ${p(u.showUid(s.cuid), 5)} ${p(u.showGid(s.cgid), 5)} ${p(s.attached, 10)} ${p(s.detached, 10)} ${p(s.changed, 10)} ` +
        `${p(s.resident * PAGE_SIZE, 21)} ${p(s.swapped * PAGE_SIZE, 21)}\n`
      );
    }).join('')
  );
}
