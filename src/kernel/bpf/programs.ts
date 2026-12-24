/** BPF programs and the kinds of them, and everything that bpf(2) keeps by number. */
import type { Task } from '../task.ts';
import type { KernelServices } from '../services.ts';
import { ENOENT, fail } from '../errno.ts';
import type { Attachments, CgroupLink } from './cgroup.ts';
import type { Helper } from './helpers.ts';
import { HELPERS } from './helpers.ts';
import type { Code } from './instructions.ts';
import type { BpfMap, MapHost } from './maps.ts';
import { SharedBuffer } from './memory.ts';
import { Machine } from './run.ts';
import type { Input, Library } from './run.ts';
import type { HiddenFs } from '../../fs/anon.ts';
import type { PhysMem } from '../../mm/phys.ts';

export const SOCKET_FILTER = 1;
export const CGROUP_DEVICE = 15;

export interface ProgramType {
  readonly number: number;
  /** Whoever loads it needs CAP_NET_ADMIN as well. */
  readonly network: boolean;
  readonly contextSize: number;
  /** Which parts of the context may be read and written. */
  access(off: number, size: number, write: boolean): boolean;
  /** What it may return, null for anything. */
  readonly returns: readonly [number, number] | null;
  /** Has a packet: BPF_ABS and BPF_IND work, and the helpers for packets. */
  readonly packetLoads: boolean;
}

/** Offsets of the 32-bit fields of struct __sk_buff that a filter on a socket may look at. */
const PACKET_FIELDS = new Set([0, 4, 8, 12, 16, 20, 24, 28, 32, 36, 40, 44, 68, 84, 164, 176]);
/** Five words for the program's own use. */
const NOTES = 48;
const NOTES_END = 68;

export const TYPES: Readonly<Record<number, ProgramType>> = {
  [SOCKET_FILTER]: {
    number: SOCKET_FILTER, network: false, contextSize: 192, returns: null, packetLoads: true,
    access: (off, size, write) => {
      if (off % size !== 0) return false;
      if (off >= NOTES && off + size <= NOTES_END) return true;
      return !write && size <= 4 && PACKET_FIELDS.has(off & ~3);
    },
  },
  [CGROUP_DEVICE]: {
    number: CGROUP_DEVICE, network: true, contextSize: 12, returns: [0, 1], packetLoads: false,
    access: (off, size, write) => !write && off >= 0 && off % size === 0 && (off < 4 ? size <= 4 : size === 4 && off < 12),
  },
};

export class Program {
  readonly type: number;
  /** With map numbers and the places of values filled in. */
  readonly code: Code;
  readonly helpers: ReadonlyMap<number, Helper>;
  readonly name: string;
  /** Eight bytes that are the same for the same instructions. */
  readonly tag: string;
  readonly maps: BpfMap[];
  readonly gpl: boolean;
  readonly uid: number;
  readonly loadedAt: number;
  readonly steps: number;
  id = 0;
  onFree: (() => void) | null = null;
  private uses = 1;

  constructor(from: Pick<Program, 'type' | 'code' | 'helpers' | 'name' | 'tag' | 'maps' | 'gpl' | 'uid' | 'loadedAt' | 'steps'>) {
    this.type = from.type;
    this.code = from.code;
    this.helpers = from.helpers;
    this.name = from.name;
    this.tag = from.tag;
    this.maps = from.maps;
    this.gpl = from.gpl;
    this.uid = from.uid;
    this.loadedAt = from.loadedAt;
    this.steps = from.steps;
  }
  /** The map stays as long as the program. */
  use(map: BpfMap): void {
    if (!this.maps.includes(map)) this.maps.push(map.hold());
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
    for (const m of this.maps) m.drop();
    this.onFree?.();
  }
}

/** Numbers up to here have a meaning on a real system. */
const LAST_HELPER = 211;

/** The helper, or why this program cannot have it. */
export function helperFor(type: ProgramType, id: number, gpl: boolean, strict: boolean): Helper | string {
  const h = HELPERS[id];
  if (!h) return id >= 0 && id <= LAST_HELPER ? `program of this type cannot use helper ${id === 0 ? 'bpf_unspec' : ''}#${id}` : `invalid func unknown#${id}`;
  if ((h.packet && !type.packetLoads) || (h.watches && strict)) return `program of this type cannot use helper bpf_${h.name}#${id}`;
  if (h.gpl && !gpl) return 'cannot call GPL-restricted function from non-GPL compatible program';
  return h;
}

/** Things with a number. Numbers are not used again. */
export class Numbered<T extends { id: number; onFree: (() => void) | null }> {
  private readonly all = new Map<number, T>();
  private last = 0;
  add(x: T): T {
    x.id = ++this.last;
    this.all.set(x.id, x);
    x.onFree = () => this.all.delete(x.id);
    return x;
  }
  get size(): number {
    return this.all.size;
  }
  get(id: number): T | undefined {
    return this.all.get(id);
  }
  after(id: number): number {
    for (const k of this.all.keys()) if (k > id) return k;
    return fail(ENOENT);
  }
}

interface Needs extends KernelServices {
  readonly phys: PhysMem;
  readonly filesystems: { readonly anonFs: HiddenFs };
}

/** All of it, one for each kernel. */
export class Bpf implements Library, MapHost {
  readonly kernel: Needs;
  readonly maps = new Numbered<BpfMap>();
  readonly programs = new Numbered<Program>();
  readonly links = new Numbered<CgroupLink>();
  private readonly byRegion = new Map<number, BpfMap>();
  private readonly machine: Machine;
  /** Groups with programs. While there are none, nobody has to look. */
  readonly attached = new Set<Attachments>();

  constructor(kernel: Needs) {
    this.kernel = kernel;
    this.machine = new Machine(this);
  }
  get limit(): number {
    return Math.min(2 ** 30, (this.kernel.phys.total * 4096) / 4);
  }
  pages(size: number, mirror = 0): SharedBuffer {
    return new SharedBuffer(this.kernel.filesystems.anonFs, this.kernel.phys, size, this.kernel.realtime(), mirror);
  }
  mapAt(id: number): BpfMap | undefined {
    return this.maps.get(id);
  }
  mapOfRegion(number: number): BpfMap | undefined {
    return this.byRegion.get(number);
  }
  addMap(map: BpfMap): BpfMap {
    this.maps.add(map);
    const { onFree } = map;
    const { number } = map.region;
    this.byRegion.set(number, map);
    map.onFree = () => {
      this.byRegion.delete(number);
      onFree!();
    };
    return map;
  }
  run(program: Program, input: Input, task: Task | null = null): number {
    const machine = this.machine.busy ? new Machine(this) : this.machine;
    return machine.run(program, input, task);
  }
}
