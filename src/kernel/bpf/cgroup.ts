/**
 * Programs at control groups, see "BPF_PROG_ATTACH" in bpf(2), bpftool-cgroup(8)
 * and "Device controller" in the document on control groups. A group's own
 * programs come first, then those of the groups above, as far as these allow
 * others below them.
 */
import { devMajor, devMinor, O_ACCMODE, S_IFBLK, S_IFCHR, S_IFMT } from '../../fs/vfs.ts';
import type { Cgroup } from '../cgroup.ts';
import { E2BIG, EINVAL, ENOENT, ENOLINK, EPERM, ESTALE, fail } from '../errno.ts';
import type { Task } from '../task.ts';
import { CGROUP_DEVICE, CGROUP_SKB } from './programs.ts';
import type { Bpf, Program } from './programs.ts';

// Flags of BPF_PROG_ATTACH.
/** Groups below may put their own program in the place of this one. */
const OVERRIDE = 1;
/** Many programs, and those of groups below run in addition. */
export const MULTI = 2;
export const REPLACE = 4;
const BEFORE = 8;
const AFTER = 16;
const BY_ID = 32;
const MOST_PROGRAMS = 64;

export const ARRIVING = 0;
export const LEAVING = 1;
export const DEVICE = 6;
/** Which programs fit which place. */
const PLACES: Readonly<Record<number, number>> = { [ARRIVING]: CGROUP_SKB, [LEAVING]: CGROUP_SKB, [DEVICE]: CGROUP_DEVICE };

interface Entry {
  program: Program;
  link: CgroupLink | null;
}
/** The programs of one group at one place. */
class List {
  mode = 0;
  entries: Entry[] = [];
  revision = 1;
}

/** Where a new program goes, relative to another one. */
export interface Position {
  /** Descriptor or number that the caller gave, resolved. */
  relative: Program | null;
  given: boolean;
}

export class Attachments {
  private readonly bpf: Bpf;
  readonly group: Cgroup;
  private readonly lists = new Map<number, List>();

  constructor(bpf: Bpf, group: Cgroup) {
    this.bpf = bpf;
    this.group = group;
  }
  static of(bpf: Bpf, group: Cgroup): Attachments {
    if (group.removed) fail(ENOENT);
    return (group.programs ??= new Attachments(bpf, group));
  }
  private list(place: number): List {
    let l = this.lists.get(place);
    if (!l) this.lists.set(place, (l = new List()));
    return l;
  }
  private count(): void {
    if ([...this.lists.values()].some((l) => l.entries.length > 0)) this.bpf.attached.add(this);
    else this.bpf.attached.delete(this);
  }

  /** The nearest group above with programs decides whether there may be others below. */
  private demandRoom(place: number): void {
    for (let g = this.group.parent; g; g = g.parent) {
      const l = g.programs?.lists.get(place);
      if (l && l.entries.length > 0) return l.mode === 0 ? fail(EPERM) : undefined;
    }
  }
  attach(place: number, program: Program, link: CgroupLink | null, flags: number, replaced: Program | null, at: Position, revision: bigint): void {
    const mode = flags & (OVERRIDE | MULTI);
    if (flags & ~(OVERRIDE | MULTI | REPLACE | BEFORE | AFTER | BY_ID) || mode === (OVERRIDE | MULTI)) fail(EINVAL);
    if (flags & REPLACE && !(flags & MULTI)) fail(EINVAL);
    if ((flags & BEFORE && flags & AFTER) || (at.given && !(flags & (BEFORE | AFTER)))) fail(EINVAL);
    const l = this.list(place);
    if (revision !== 0n && revision !== BigInt(l.revision)) fail(ESTALE);
    this.demandRoom(place);
    if (l.entries.length > 0 && l.mode !== mode) fail(EPERM);
    if (l.entries.length >= MOST_PROGRAMS) fail(E2BIG);
    if (mode !== MULTI) {
      const old = l.entries[0];
      program.hold();
      l.entries = [{ program, link }];
      old?.program.drop();
    } else {
      if (l.entries.some((e) => e.program === program && !e.link && !link && program !== replaced)) fail(EINVAL);
      if (flags & REPLACE) {
        const entry = l.entries.find((e) => e.program === replaced && !e.link) ?? fail(ENOENT);
        program.hold();
        entry.program.drop();
        entry.program = program;
      } else {
        let to = flags & BEFORE ? 0 : l.entries.length;
        if (at.relative) {
          to = l.entries.findIndex((e) => e.program === at.relative);
          if (to < 0) fail(ENOENT);
          if (flags & AFTER) to++;
        }
        l.entries.splice(to, 0, { program: program.hold(), link });
      }
    }
    l.mode = mode;
    l.revision++;
    this.count();
  }
  detach(place: number, program: Program | null, link: CgroupLink | null, revision = 0n): void {
    const l = this.list(place);
    if (revision !== 0n && revision !== BigInt(l.revision)) fail(ESTALE);
    let i = 0;
    if (link) i = l.entries.findIndex((e) => e.link === link);
    else if (l.mode === MULTI && l.entries.length > 0) {
      if (!program) fail(EINVAL);
      i = l.entries.findIndex((e) => e.program === program && !e.link);
    }
    if (i < 0 || i >= l.entries.length || (!link && l.entries[i]!.link)) fail(ENOENT);
    l.entries.splice(i, 1)[0]!.program.drop();
    if (l.entries.length === 0) l.mode = 0;
    l.revision++;
    this.count();
  }
  exchange(place: number, link: CgroupLink, program: Program): void {
    const l = this.list(place);
    const entry = l.entries.find((e) => e.link === link)!;
    program.hold();
    entry.program.drop();
    entry.program = program;
    l.revision++;
  }
  programOf(place: number, link: CgroupLink): Program {
    return this.list(place).entries.find((e) => e.link === link)!.program;
  }

  /** For BPF_PROG_QUERY. */
  shown(place: number): { mode: number; programs: Program[]; revision: number } {
    const l = this.list(place);
    return { mode: l.mode, programs: l.entries.map((e) => e.program), revision: l.revision };
  }
  /** The programs that count for threads and sockets in a group. */
  static effective(group: Cgroup, place: number): Program[] {
    const out: Program[] = [];
    for (let g: Cgroup | null = group; g; g = g.parent) {
      const l = g.programs?.lists.get(place);
      if (l && l.entries.length > 0 && (out.length === 0 || l.mode === MULTI)) out.push(...l.entries.map((e) => e.program));
    }
    return out;
  }
  /** The group is gone and so are its sockets, and the programs go with them. */
  clear(): void {
    for (const l of this.lists.values()) {
      for (const e of l.entries.splice(0)) {
        if (e.link) e.link.lost(e.program);
        else e.program.drop();
      }
    }
    this.count();
  }
}

export function demandPlace(place: number, program: Program | null): void {
  const type = PLACES[place];
  if (type === undefined || (program && (program.type !== type || (program.only !== null && program.only !== place)))) fail(EINVAL);
}

/** A program at a group that stays for as long as somebody has the descriptor. */
export class CgroupLink {
  id = 0;
  onFree: (() => void) | null = null;
  readonly place: number;
  private at: Attachments | null;
  /** The program once the link is cut. */
  private left: Program | null = null;
  private uses = 1;

  constructor(at: Attachments, place: number, program: Program) {
    this.place = place;
    this.at = at;
    at.attach(place, program, this, MULTI, null, { relative: null, given: false }, 0n);
  }
  get program(): Program {
    return this.left ?? this.at!.programOf(this.place, this);
  }
  get group(): Cgroup | null {
    return this.at?.group ?? null;
  }
  hold(): this {
    this.uses++;
    return this;
  }
  enter(): this {
    return this.hold();
  }
  leave(): void {
    this.drop();
  }
  drop(): void {
    if (--this.uses > 0) return;
    this.cut();
    this.left!.drop();
    this.onFree?.();
  }
  cut(): void {
    const { at } = this;
    if (!at) return;
    this.left = this.program.hold();
    this.at = null;
    at.detach(this.place, null, this);
  }
  /** The group went away. Its hold on the program becomes the link's. */
  lost(program: Program): void {
    this.left = program;
    this.at = null;
  }
  update(program: Program, expected: Program | null): void {
    if (!this.at) return fail(ENOLINK);
    if (expected && this.program !== expected) fail(EPERM);
    if (program.type !== this.program.type) fail(EINVAL);
    this.at.exchange(this.place, this, program);
  }
}

// What a device program is asked about.
export const MAKE = 1;
export const READ = 2;
export const WRITE = 4;
const BLOCK = 1;
const CHARACTER = 2;

/** Whether the groups of `t` let it use a device. */
function mayUseDevice(bpf: Bpf, t: Task, block: boolean, major: number, minor: number, access: number): boolean {
  if (bpf.attached.size === 0) return true;
  let allowed = true;
  for (const program of Attachments.effective(t.cgroup, DEVICE)) {
    const context = new Uint8Array(12);
    const view = new DataView(context.buffer);
    view.setUint32(0, (access << 16) | (block ? BLOCK : CHARACTER), true);
    view.setUint32(4, major, true);
    view.setUint32(8, minor, true);
    if (bpf.run(program, { context }, t) === 0) allowed = false;
  }
  return allowed;
}

/** Fails when the groups of `t` keep it away from a device. */
export function demandDevice(t: Task, mode: number, rdev: number, access: number): void {
  const type = mode & S_IFMT;
  if (type !== S_IFCHR && type !== S_IFBLK) return;
  if (!mayUseDevice(t.kernel.bpf, t, type === S_IFBLK, devMajor(rdev), devMinor(rdev), access)) fail(EPERM);
}
/** What open(2) asks for. The access mode 3 means both. */
export const deviceAccess = (flags: number): number => [READ, WRITE, READ | WRITE, READ | WRITE][flags & O_ACCMODE]!;
