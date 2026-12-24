/** /proc/kpagecount, kpageflags and kpagecgroup: one 64-bit number for every frame of memory. */
import { FIRST_FRAME } from '../../cpu/layout.ts';
import { CAP_SYS_ADMIN } from '../../kernel/cred.ts';
import { EINVAL, EPERM, fail } from '../../kernel/errno.ts';
import type { IoBuf } from '../../kernel/iobuf.ts';
import type { Kernel } from '../../kernel/kernel.ts';
import type { Task } from '../../kernel/task.ts';
import { StructWriter } from '../../lib/struct.ts';
import { OpenFile, SEEK_CUR, SEEK_SET } from '../vfs.ts';
import type { Path } from '../vfs.ts';
import { VirtualInode } from '../virtual.ts';
import type { ProcFs } from './index.ts';

const REFERENCED = 1 << 2;
const UPTODATE = 1 << 3;
const DIRTY = 1 << 4;
const LRU = 1 << 5;
const ACTIVE = 1 << 6;
const BUDDY = 1 << 10;
const MMAP = 1 << 11;
const ANON = 1 << 12;
const SWAPBACKED = 1 << 14;
const PGTABLE = 1 << 26;

/** What every frame is used for right now. */
function flagsOf(kernel: Kernel): Uint32Array {
  const { phys } = kernel;
  const flags = new Uint32Array(phys.frames);
  for (let f = FIRST_FRAME; f < phys.frames; f++) if (phys.uses[f] === 0) flags[f] = BUDDY;
  for (const cache of phys.caches) {
    for (const index of cache.indexes()) {
      const dirty = cache.isDirty(index) || cache.permanent;
      flags[cache.peek(index)!] = REFERENCED | UPTODATE | LRU | (dirty ? DIRTY : 0) | (cache.permanent ? SWAPBACKED : 0);
    }
  }
  for (const space of kernel.processes.spaces()) {
    for (const f of space.tableFrames()) flags[f] = PGTABLE;
    space.eachPage((frame, anon) => {
      flags[frame]! |= MMAP | (anon ? ANON | SWAPBACKED | DIRTY | UPTODATE | LRU | ACTIVE : 0);
    });
  }
  return flags;
}
function countsOf(kernel: Kernel): Uint32Array {
  const counts = new Uint32Array(kernel.phys.frames);
  for (const space of kernel.processes.spaces()) space.eachPage((frame) => counts[frame]!++);
  return counts;
}
function groupsOf(kernel: Kernel): Uint32Array {
  return kernel.phys.payers.map((payer) => kernel.cgroups.inodeOf(payer));
}
const KINDS = { kpagecount: countsOf, kpageflags: flagsOf, kpagecgroup: groupsOf };

class FrameFile extends OpenFile {
  private readonly kernel: Kernel;
  private readonly table: (kernel: Kernel) => Uint32Array;
  constructor(kernel: Kernel, inode: VirtualInode, path: Path, flags: number, table: (kernel: Kernel) => Uint32Array) {
    super(inode, path, flags);
    this.kernel = kernel;
    this.table = table;
  }
  override get seekable(): boolean {
    return true;
  }
  override seek(_t: unknown, offset: number, whence: number): number {
    return (this.pos = whence === SEEK_SET ? offset : whence === SEEK_CUR ? this.pos + offset : fail(EINVAL));
  }
  override read(_t: unknown, buf: IoBuf, at: number): number {
    if (at % 8 !== 0 || buf.left % 8 !== 0) fail(EINVAL);
    const { frames } = this.kernel.phys;
    const first = at / 8;
    const count = Math.min(buf.left / 8, frames - first);
    if (count <= 0) return 0;
    const table = this.table(this.kernel);
    const w = new StructWriter(count * 8);
    for (let f = first; f < first + count; f++) w.u64(table[f]!);
    return buf.put(w.bytes);
  }
}
class FrameInode extends VirtualInode {
  private readonly table: (kernel: Kernel) => Uint32Array;
  constructor(fs: ProcFs, table: (kernel: Kernel) => Uint32Array) {
    super(fs, 0o100400);
    this.table = table;
  }
  override open(t: unknown, path: Path, flags: number): OpenFile {
    if (!(t as Task).capable(CAP_SYS_ADMIN)) fail(EPERM);
    return new FrameFile(this.sb.kernel, this, path, flags, this.table);
  }
}

export const frameFiles = (fs: ProcFs): [string, FrameInode][] => Object.entries(KINDS).map(([name, table]) => [name, new FrameInode(fs, table)]);
