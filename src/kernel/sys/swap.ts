/** swapon(2) and swapoff(2). */
import { PAGE_SIZE } from '../../cpu/layout.ts';
import { fromBytes } from '../../lib/bytes.ts';
import type { Disk } from '../../fs/devices.ts';
import { isReg, O_EXCL, O_RDWR, S_IFBLK, S_IFMT } from '../../fs/vfs.ts';
import type { OpenFile } from '../../fs/vfs.ts';
import { pathString } from '../../fs/walk.ts';
import type { Place } from '../../fs/walk.ts';
import { MAX_SLOTS } from '../../mm/swap.ts';
import type { SwapRun } from '../../mm/swap.ts';
import { CAP_SYS_ADMIN } from '../cred.ts';
import { EBUSY, EINVAL, EPERM, fail } from '../errno.ts';
import type { Kernel } from '../kernel.ts';
import type { Task } from '../task.ts';
import { settle } from '../wait.ts';
import type { Blocking } from '../wait.ts';
import type { Table } from './common.ts';

const PREFER = 0x8000;
const PRIORITY = 0x7fff;
const DISCARD = 0x10000;
const DISCARD_ONCE = 0x20000;
const DISCARD_PAGES = 0x40000;
const KNOWN = PREFER | PRIORITY | DISCARD | DISCARD_ONCE | DISCARD_PAGES;

// What mkswap(8) writes into the first page.
const HEADER = { version: 1024, last: 1028, badCount: 1032, bad: 1536, signature: 4086 };
const MAX_BAD = Math.floor((HEADER.signature - HEADER.bad) / 4);

const kB = (pages: number): number => (pages * PAGE_SIZE) / 1024;
const nameOf = (t: Task, file: OpenFile): string => (file.path && pathString(file.path as Place, t.fs.root)) ?? '';

/** The disk behind a block device or a regular file. */
function diskOf(kernel: Kernel, { inode }: OpenFile): Disk | null {
  const { mode } = inode;
  return isReg(mode) ? kernel.filesystems.diskOf(inode.sb) : (mode & S_IFMT) === S_IFBLK ? (kernel.devices.blockDevice(inode.rdev) ?? null) : null;
}

/** Where a file is on its disk. Swap goes there without asking the filesystem, so there must not be holes. */
function runsOf(t: Task, file: OpenFile, length: number): SwapRun[] {
  const { inode } = file;
  if (!isReg(inode.mode)) return [{ logical: 0, physical: 0, length }];
  if (!inode.extents) return fail(EINVAL);
  const NOT_IN_PLACE = 0x1 | 0x100 | 0x200;
  const runs: SwapRun[] = [];
  let at = 0;
  for (const e of inode.extents(0, length, Infinity)) {
    // The first bit only says that this is the last one.
    if (e.logical > at || e.physical === 0 || (e.flags & NOT_IN_PLACE) > 1) break;
    runs.push({ logical: e.logical, physical: e.physical, length: e.length });
    at = e.logical + e.length;
  }
  if (at < length) {
    t.kernel.log(3, `swapon: file ${nameOf(t, file)} has unallocated extents`);
    return fail(EINVAL);
  }
  return runs;
}

function prepare(t: Task, file: OpenFile, flags: number): void {
  const { kernel } = t;
  const { inode } = file;
  const { swap } = kernel.phys;
  const regular = isReg(inode.mode);
  const disk = diskOf(kernel, file);
  if (!disk || inode.sb.remote) return fail(EINVAL);
  if (inode.swapping) fail(EBUSY);
  // From here on the content is only what is on the disk.
  file.sync(false);
  const size = regular ? inode.size : disk.size;
  const { pages } = file.mappable(t, false, false, 0, PAGE_SIZE);
  const page = size < PAGE_SIZE || !pages ? new Uint8Array(PAGE_SIZE) : kernel.phys.page(pages.load(0)).slice();
  const view = new DataView(page.buffer);
  const refuse = (text: string): never => {
    kernel.log(3, text);
    return fail(EINVAL);
  };
  if (fromBytes(page.subarray(HEADER.signature)) !== 'SWAPSPACE2') refuse('Unable to find swap-space signature');
  // It may come from a machine that writes numbers the other way round.
  const little = view.getUint32(HEADER.version, false) !== 1;
  const number = (at: number): number => view.getUint32(at, little);
  const version = number(HEADER.version);
  if (version !== 1) refuse(`Unable to handle swap header version ${version}`);
  let last = number(HEADER.last);
  const badCount = number(HEADER.badCount);
  if (last === 0) refuse('Empty swap-file');
  if ((last + 1) * PAGE_SIZE > size) refuse('Swap area shorter than signature indicates');
  if (badCount > 0 && (regular || badCount > MAX_BAD)) fail(EINVAL);
  const bad = Array.from({ length: badCount }, (_, i) => number(HEADER.bad + i * 4));
  if (bad.some((n) => n === 0 || n > last)) fail(EINVAL);
  if (last >= MAX_SLOTS) {
    kernel.log(4, `Truncating oversized swap area, only using ${(MAX_SLOTS * PAGE_SIZE) / 1024}k out of ${((last + 1) * PAGE_SIZE) / 1024}k`);
    last = MAX_SLOTS - 1;
  }
  const length = (last + 1) * PAGE_SIZE;
  const runs = runsOf(t, file, length);
  if (new Set(bad).size === last) refuse('Empty swap-file');

  const discards = (flags & DISCARD) !== 0 && disk.discard !== undefined;
  const once = discards && (flags & DISCARD_ONCE || !(flags & DISCARD_PAGES));
  const always = discards && !(flags & DISCARD_ONCE);
  if (once) {
    for (const r of runs) {
      const skip = Math.max(0, PAGE_SIZE - r.logical);
      if (r.length > skip) disk.discard!(r.physical + skip, r.length - skip);
    }
  }
  const area = swap.add({
    file, device: disk, runs, last, bad: bad.filter((n) => n <= last), priority: flags & PREFER ? flags & PRIORITY : null, discards: always,
  });
  if (!area) return fail(EPERM);
  inode.swapping = regular;
  const from = Math.min(...runs.map((r) => r.physical + Math.max(0, PAGE_SIZE - r.logical)));
  const across = Math.max(...runs.map((r) => r.physical + r.length)) - from;
  kernel.log(
    6,
    `Adding ${kB(area.size)}k swap on ${nameOf(t, file)}.  Priority:${area.priority} extents:${runs.length} across:${across / 1024}k ${discards ? 'D' : ''}${once ? 's' : ''}${always ? 'c' : ''}`,
  );
}

function* swapon(t: Task, path: string, flags: number): Blocking<number> {
  const file = yield* settle(t.kernel.files.open(t, path, O_RDWR | O_EXCL, 0));
  try {
    prepare(t, file, flags);
  } catch (e) {
    file.drop();
    throw e;
  }
  return 0;
}

function* swapoff(t: Task, path: string): Blocking<number> {
  const { kernel } = t;
  const { phys } = kernel;
  const { swap } = phys;
  const file = yield* settle(kernel.files.open(t, path, O_RDWR, 0));
  const { inode } = file;
  const disk = isReg(inode.mode) ? null : diskOf(kernel, file);
  file.drop();
  // A device can have several names.
  const area = swap.areas.find((a) => a && (a.file.inode === inode || (disk !== null && !isReg(a.file.inode.mode) && diskOf(kernel, a.file) === disk))) ?? fail(EINVAL);
  if (area.closing) fail(EBUSY);
  area.closing = true;
  try {
    for (const space of [...phys.spaces]) space.returnFrom(area.number);
    for (const cache of [...swap.caches]) cache.returnFrom(area.number);
  } catch (e) {
    area.closing = false;
    throw e;
  }
  swap.remove(area);
  area.file.inode.swapping = false;
  area.file.drop();
  return 0;
}

const admin = (t: Task): void => void (t.capable(CAP_SYS_ADMIN) || fail(EPERM));

export const swapCalls: Table = {
  swapon: (t, path, flags) => {
    if (flags & ~KNOWN) fail(EINVAL);
    admin(t);
    return swapon(t, t.mem.readString(path), flags);
  },
  swapoff: (t, path) => {
    admin(t);
    return swapoff(t, t.mem.readString(path));
  },
};
