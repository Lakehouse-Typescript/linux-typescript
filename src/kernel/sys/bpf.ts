/** bpf(2). Layouts and numbers are those of the man page and of github.com/cilium/ebpf (MIT). */
import type { OpenFile } from '../../fs/vfs.ts';
import type { Pinned } from '../../fs/bpffs.ts';
import { pin, pinnedAt } from '../../fs/bpffs.ts';
import { CgroupDir } from '../../fs/cgroupfs.ts';
import { demand as demandAccess, MAY_READ, MAY_WRITE, walk } from '../../fs/walk.ts';
import type { WalkOptions } from '../../fs/walk.ts';
import type { ByteString } from '../../lib/bytes.ts';
import { fromBytes, toBytes } from '../../lib/bytes.ts';
import { sha256 } from '../../lib/sha256.ts';
import { StructReader, StructWriter } from '../../lib/struct.ts';
import { Attachments, CgroupLink, demandPlace, MULTI, REPLACE } from '../bpf/cgroup.ts';
import { check, Rejected } from '../bpf/check.ts';
import type { MapUse } from '../bpf/check.ts';
import { LinkFile, MapFile, ProgramFile } from '../bpf/files.ts';
import type { Helper } from '../bpf/helpers.ts';
import { CALL, CALL_HELPER, Code, JMP, LD_IMM64, MAP_FD, MAP_IDX, MAP_IDX_VALUE, MAP_VALUE } from '../bpf/instructions.ts';
import { ARRAY, BpfMap, createMap, demandWritable, NUMA_NODE, ProgramMap, RDONLY, SeenMap, WRONLY } from '../bpf/maps.ts';
import { CGROUP_SKB, helperFor, kindOf, Program, SOCKET_FILTER, TYPES } from '../bpf/programs.ts';
import type { ProgramType } from '../bpf/programs.ts';
import { CAP_BPF, CAP_NET_ADMIN, CAP_PERFMON, CAP_SYS_ADMIN } from '../cred.ts';
import { E2BIG, EBADF, EBADFD, EINVAL, ENOENT, ENOSPC, ENOTSUPP, EPERM, Errno, fail } from '../errno.ts';
import type { Task } from '../task.ts';
import { baseOf, pathArg } from './common.ts';
import type { Table } from './common.ts';

/** Bytes in the attributes of the newest command that is known. */
const KNOWN = 168;
const PAGE = 4096;

/** The attributes of a call, and where answers go. */
class Attributes {
  readonly task: Task;
  private readonly at: number;
  private readonly size: number;
  readonly view: DataView;
  constructor(task: Task, at: number, size: number) {
    if (size > PAGE) fail(E2BIG);
    const bytes = task.mem.read(at, size);
    if (bytes.subarray(KNOWN).some((b) => b !== 0)) fail(E2BIG);
    const all = new Uint8Array(KNOWN);
    all.set(bytes.subarray(0, KNOWN));
    this.view = new DataView(all.buffer);
    this.task = task;
    this.at = at;
    this.size = size;
  }
  /** What the command does not know has to be zero. */
  end(n: number): void {
    if (new Uint8Array(this.view.buffer, n).some((b) => b !== 0)) fail(EINVAL);
  }
  u32(at: number): number {
    return this.view.getUint32(at, true);
  }
  u64(at: number): bigint {
    return this.view.getBigUint64(at, true);
  }
  pointer(at: number): number {
    return Number(this.u64(at));
  }
  /** Answers only where the caller has room. */
  put32(at: number, v: number): void {
    if (at + 4 <= this.size) this.task.mem.writeU32(this.at + at, v);
  }
  put64(at: number, v: number): void {
    if (at + 8 <= this.size) this.task.mem.write(this.at + at, new StructWriter(8).u64(v).bytes);
  }
  name(at: number): string {
    const bytes = new Uint8Array(this.view.buffer, at, 16);
    const end = bytes.indexOf(0);
    const name = fromBytes(bytes.subarray(0, Math.max(0, end)));
    return end < 0 || !/^[\w.]*$/.test(name) ? fail(EINVAL) : name;
  }
}

// ---------------------------------------------------------------------------
// Who may, and what descriptors stand for
// ---------------------------------------------------------------------------

const may = (t: Task, cap: number): boolean => t.capable(cap) || t.capable(CAP_SYS_ADMIN);
function demand(t: Task, cap: number): void {
  if (!may(t, cap)) fail(EPERM);
}

function mapAt(t: Task, fd: number): BpfMap {
  return mapFileAt(t, fd).map;
}
function mapFileAt(t: Task, fd: number): MapFile {
  const f = t.files.get(fd);
  return f instanceof MapFile ? f : fail(EINVAL);
}
export function programAt(t: Task, fd: number): Program {
  const f = t.files.get(fd);
  return f instanceof ProgramFile ? f.program : fail(EINVAL);
}
function linkAt(t: Task, fd: number): CgroupLink {
  const f = t.files.get(fd);
  return f instanceof LinkFile ? f.link : fail(EINVAL);
}
function groupAt(t: Task, fd: number): Attachments {
  const { inode } = t.files.get(fd, true);
  return inode instanceof CgroupDir ? Attachments.of(t.kernel.bpf, inode.group) : fail(EBADF);
}
const give = (t: Task, file: OpenFile): number => t.files.install(file, true);
/** From now on only the descriptor keeps it. */
function giveNew(t: Task, made: { drop(): void }, file: OpenFile): number {
  made.drop();
  return give(t, file);
}
/** A descriptor for a map, a program or a link. */
function open(t: Task, what: Pinned, flags: number): number {
  const { kernel } = t;
  return give(t, what instanceof BpfMap ? new MapFile(kernel, what, flags) : what instanceof Program ? new ProgramFile(kernel, what) : new LinkFile(kernel, what as CgroupLink));
}

// ---------------------------------------------------------------------------
// Maps
// ---------------------------------------------------------------------------

function createOne(t: Task, a: Attributes): number {
  a.end(80);
  if (t.kernel.settings.unprivilegedBpfDisabled) demand(t, CAP_BPF);
  if (a.u32(44) || a.u32(48) || a.u32(52) || a.u32(56) || a.u32(60) || a.u32(72) || a.u32(76)) fail(EINVAL);
  const flags = a.u32(16);
  if (a.u32(20) || (flags & NUMA_NODE && a.u32(24) !== 0)) fail(EINVAL);
  const { bpf } = t.kernel;
  const map = createMap(
    { type: a.u32(0), keySize: a.u32(4), valueSize: a.u32(8), maxEntries: a.u32(12), flags, name: a.name(28), extra: Number(a.u64(64)) },
    bpf,
  );
  bpf.addMap(map);
  return giveNew(t, map, new MapFile(t.kernel, map, flags));
}

/** Keys of maps without keys have to be null. */
function keyArg(t: Task, a: Attributes, map: BpfMap): Uint8Array {
  const at = a.pointer(8);
  if (map.keySize === 0) return at === 0 ? new Uint8Array(0) : fail(EINVAL);
  return t.mem.read(at, map.keySize);
}
const ELEMENT = 32;
const LOCKED = 4n;
function lookup(t: Task, a: Attributes): number {
  a.end(ELEMENT);
  const file = mapFileAt(t, a.u32(0));
  const { map } = file;
  if (!file.readable) fail(EPERM);
  if (a.u64(24) !== 0n) fail(EINVAL);
  const key = keyArg(t, a, map);
  if (map instanceof SeenMap) {
    map.demand(t.mem.read(a.pointer(16), map.valueSize));
    return 0;
  }
  t.mem.write(a.pointer(16), map.lookup(key));
  return 0;
}
function update(t: Task, a: Attributes): number {
  a.end(ELEMENT);
  const file = mapFileAt(t, a.u32(0));
  const { map } = file;
  if (!file.writable) fail(EPERM);
  demandWritable(map);
  const flags = a.u64(24);
  if (flags & LOCKED || flags > 0xffffffffn) fail(EINVAL);
  const key = keyArg(t, a, map);
  const value = t.mem.read(a.pointer(16), map.userValueSize);
  if (map instanceof ProgramMap) {
    if (flags !== 0n) fail(EINVAL);
    map.set(new DataView(key.buffer, key.byteOffset).getUint32(0, true), programAt(t, new DataView(value.buffer, value.byteOffset).getInt32(0, true)));
  } else map.update(key, value, Number(flags));
  return 0;
}
function remove(t: Task, a: Attributes): number {
  a.end(16);
  const file = mapFileAt(t, a.u32(0));
  if (!file.writable) fail(EPERM);
  demandWritable(file.map);
  file.map.remove(keyArg(t, a, file.map));
  return 0;
}
function next(t: Task, a: Attributes): number {
  a.end(24);
  const file = mapFileAt(t, a.u32(0));
  if (!file.readable) fail(EPERM);
  const at = a.pointer(8);
  t.mem.write(a.pointer(16), file.map.next(at === 0 ? null : keyArg(t, a, file.map)));
  return 0;
}
function take(t: Task, a: Attributes): number {
  a.end(ELEMENT);
  const file = mapFileAt(t, a.u32(0));
  if (!file.readable || !file.writable) fail(EPERM);
  if (a.u64(24) & ~LOCKED) fail(EINVAL);
  demandWritable(file.map);
  t.mem.write(a.pointer(16), file.map.take(keyArg(t, a, file.map)));
  return 0;
}
function freeze(t: Task, a: Attributes): number {
  a.end(4);
  const file = mapFileAt(t, a.u32(0));
  if (!file.writable) fail(EPERM);
  file.map.checkFreeze();
  demandWritable(file.map);
  file.map.frozen = true;
  return 0;
}

// ---------------------------------------------------------------------------
// Programs
// ---------------------------------------------------------------------------

/** License strings that the documentation of MODULE_LICENSE counts as compatible with the GPL. */
const FREE = new Set(['GPL', 'GPL v2', 'GPL and additional rights', 'Dual BSD/GPL', 'Dual MIT/GPL', 'Dual MPL/GPL']);
const STRICT_ALIGNMENT = 1;
const LOAD_FLAGS = 0xef;
const MOST_INSTRUCTIONS = 1000000;
const MOST_UNPRIVILEGED = 4096;
/** Keeps the first bytes of the log instead of the last ones. */
const LOG_FIXED = 8;

/** Finds the maps that a program names, and puts their numbers into the code that runs. */
class Resolver {
  private readonly task: Task;
  private readonly code: Code;
  private readonly fds: number;
  readonly maps = new Set<BpfMap>();
  readonly changes: { pc: number; low: number; high: number }[] = [];
  constructor(task: Task, code: Code, fds: number) {
    this.task = task;
    this.code = code;
    this.fds = fds;
  }
  resolve(pc: number): MapUse | null {
    const { code, task } = this;
    const kind = code.src[pc]!;
    if (kind !== MAP_FD && kind !== MAP_VALUE && kind !== MAP_IDX && kind !== MAP_IDX_VALUE) return null;
    let fd = code.imm[pc]!;
    if (kind === MAP_IDX || kind === MAP_IDX_VALUE) {
      if (this.fds === 0) throw new Rejected(EINVAL, 'fd_idx without fd_array is invalid');
      fd = task.mem.readU32(this.fds + fd * 4) | 0;
    }
    let map: BpfMap;
    try {
      map = mapAt(task, fd);
    } catch (e) {
      if (!(e instanceof Errno)) throw e;
      throw new Rejected(e.errno, `fd ${fd} is not pointing to valid bpf_map`);
    }
    this.maps.add(map);
    if (kind === MAP_FD || kind === MAP_IDX) {
      this.changes.push({ pc, low: map.id, high: 0 });
      return { map, offset: null };
    }
    const offset = code.imm[pc + 1]! >>> 0;
    if (map.type !== ARRAY) throw new Rejected(EINVAL, 'no direct value access support for this map type');
    const outside = map.spec.maxEntries !== 1 ? ENOTSUPP : offset >= map.valueSize ? EINVAL : 0;
    if (outside) throw new Rejected(outside, `invalid access to map value pointer, value_size=${map.valueSize} off=${offset}`);
    this.changes.push({ pc, low: offset, high: map.region.number });
    return { map, offset };
  }
}

/** The same for the same instructions, whichever maps they work with. */
function tagOf(raw: Uint8Array, code: Code): string {
  const plain = raw.slice();
  for (let i = 0; i < code.length; i++) {
    if (code.op[i] !== LD_IMM64) continue;
    if (code.src[i] === MAP_FD || code.src[i] === MAP_VALUE) for (const at of [i * 8 + 4, i * 8 + 12]) plain.fill(0, at, at + 4);
    i++;
  }
  return Array.from(sha256(plain).subarray(0, 8), (b) => b.toString(16).padStart(2, '0')).join('');
}

function load(t: Task, a: Attributes): number {
  a.end(144);
  const { kernel } = t;
  const flags = a.u32(44);
  if (flags & ~LOAD_FLAGS) fail(EINVAL);
  const trusted = may(t, CAP_BPF);
  const type = a.u32(0);
  if (!trusted && (kernel.settings.unprivilegedBpfDisabled || type !== SOCKET_FILTER)) fail(EPERM);
  const count = a.u32(4);
  if (count === 0 || count > (trusted ? MOST_INSTRUCTIONS : MOST_UNPRIVILEGED)) fail(E2BIG);
  const place = a.u32(68);
  const kind: ProgramType = kindOf(type, place) ?? fail(EINVAL);
  if (kind.network) demand(t, CAP_NET_ADMIN);
  const license = t.mem.readString(a.pointer(16), 128);
  const name = a.name(48);
  // Types and line numbers for debuggers are not kept, and neither are programs that attach to others.
  if (a.u32(64) || a.u32(108) || a.u32(112)) fail(EINVAL);
  const raw = t.mem.read(a.pointer(8), count * 8);
  const code = new Code(raw);
  const [level, size, buffer] = [a.u32(24), a.u32(28), a.pointer(32)];
  if (level > 15 || (size === 0) !== (buffer === 0) || (level === 0 && size > 0)) fail(EINVAL);

  const gpl = FREE.has(license);
  const strict = !may(t, CAP_PERFMON);
  const resolver = new Resolver(t, code, a.pointer(120));
  const helper = (id: number): Helper | string => helperFor(kind, id, gpl, strict);
  const { errno, log, logSize, steps, most } = check({
    code, type: kind, resolve: (pc) => resolver.resolve(pc), helper, strict,
    aligned: (flags & STRICT_ALIGNMENT) !== 0, logLevel: level, logSize: size,
  });
  if (level > 0) {
    a.put32(140, logSize + 1);
    if (size > 0) {
      const text = level & LOG_FIXED ? log.slice(0, size - 1) : log.slice(-(size - 1));
      t.mem.write(buffer, toBytes(`${size > 1 ? text : ''}\0`));
      if (logSize + 1 > size) fail(ENOSPC);
    }
  }
  if (errno) fail(errno);

  const helpers = new Map<number, Helper>();
  for (let i = 0; i < code.length; i += code.width(i)) {
    if (code.op[i] !== (JMP | (CALL << 4)) || code.src[i] !== CALL_HELPER) continue;
    const id = code.imm[i]!;
    helpers.set(id, helper(id) as Helper);
  }
  const tag = tagOf(raw, code);
  for (const { pc, low, high } of resolver.changes) {
    code.imm[pc] = low;
    code.imm[pc + 1] = high;
  }
  const maps = [...resolver.maps];
  for (const m of maps) m.hold();
  const program = kernel.bpf.programs.add(new Program({ type, code, helpers, name, tag, maps, gpl, uid: t.cred.uid, loadedAt: kernel.now(), steps, only: type === CGROUP_SKB && most > 1n ? place : null }));
  return giveNew(t, program, new ProgramFile(kernel, program));
}

const ETHERNET_HEAD = 14;
/** BPF_PROG_TEST_RUN with a packet that the caller made up. */
function run(t: Task, a: Attributes): number {
  a.end(76);
  const program = programAt(t, a.u32(0));
  if (program.type !== SOCKET_FILTER) fail(ENOTSUPP);
  if ((a.u32(40) === 0) !== (a.u64(48) === 0n) || a.u32(44) || a.u64(56) !== 0n || a.u32(64) || a.u32(68) || a.u32(72)) fail(EINVAL);
  const size = a.u32(8);
  if (size < ETHERNET_HEAD || size > PAGE - 640) fail(EINVAL);
  const packet = t.mem.read(a.pointer(16), size);
  const inner = packet.subarray(ETHERNET_HEAD);
  const protocol = (packet[12]! << 8) | packet[13]!;
  // Context fields: length, kind of packet (for another host), protocol as it is in the packet, network device.
  const context = new Uint8Array(TYPES[SOCKET_FILTER]!.contextSize);
  const view = new DataView(context.buffer);
  view.setUint32(0, inner.length, true);
  view.setUint32(4, 3, true);
  view.setUint32(16, ((protocol & 0xff) << 8) | (protocol >> 8), true);
  view.setUint32(40, 1, true);
  let result = 0;
  for (let i = Math.max(1, a.u32(32)); i > 0; i--) {
    result = t.kernel.bpf.run(program, { context: context.slice(), packet: { bytes: packet, data: ETHERNET_HEAD, network: ETHERNET_HEAD, link: 0 } }, t);
    if (t.interrupted) break;
  }
  a.put32(4, result);
  a.put32(36, 0);
  const [room, out] = [a.u32(12), a.pointer(24)];
  // The program saw what is behind the head, which was taken away.
  packet.fill(0, 0, ETHERNET_HEAD);
  if (out !== 0) t.mem.write(out, packet.subarray(0, room > 0 ? Math.min(room, size) : size));
  a.put32(12, size);
  return out !== 0 && room > 0 && room < size ? fail(ENOSPC) : 0;
}

// ---------------------------------------------------------------------------
// Control groups
// ---------------------------------------------------------------------------

const BY_ID = 32;
function relativeTo(t: Task, a: Attributes, flags: number): { relative: Program | null; given: boolean } {
  const v = a.u32(20);
  if (v === 0) return { relative: null, given: false };
  return { relative: flags & BY_ID ? (t.kernel.bpf.programs.get(v) ?? fail(ENOENT)) : programAt(t, v), given: true };
}
function attach(t: Task, a: Attributes): number {
  a.end(32);
  const place = a.u32(8);
  const flags = a.u32(12);
  demandPlace(place, null);
  const program = programAt(t, a.u32(4));
  demandPlace(place, program);
  const group = groupAt(t, a.u32(0));
  const replaced = flags & REPLACE && flags & MULTI ? programAt(t, a.u32(16)) : null;
  group.attach(place, program, null, flags, replaced, relativeTo(t, a, flags), a.u64(24));
  return 0;
}
function detach(t: Task, a: Attributes): number {
  a.end(32);
  const place = a.u32(8);
  if (!GROUP_PLACES.has(place)) fail(EINVAL);
  if (a.u32(12)) fail(EINVAL);
  const group = groupAt(t, a.u32(0));
  let program: Program | null = null;
  try {
    program = programAt(t, a.u32(4));
  } catch (e) {
    if (!(e instanceof Errno)) throw e;
  }
  group.detach(place, program, null, a.u64(24));
  return 0;
}

/** The places at control groups. Those that nothing can attach to yet are empty. */
const GROUP_PLACES = new Set([0, 1, 2, 3, 6, 8, 9, 10, 11, 12, 13, 14, 15, 18, 19, 20, 21, 22, 29, 30, 31, 32, 34, 49, 50, 51, 52, 53]);
const EFFECTIVE = 1;
function query(t: Task, a: Attributes): number {
  a.end(64);
  demand(t, CAP_NET_ADMIN);
  const place = a.u32(4);
  if (!GROUP_PLACES.has(place) || a.u32(8) & ~EFFECTIVE) fail(EINVAL);
  const at = groupAt(t, a.u32(0));
  const effective = (a.u32(8) & EFFECTIVE) !== 0;
  const [ids, room, flagsAt] = [a.pointer(16), a.u32(24), a.pointer(32)];
  if (effective && flagsAt !== 0) fail(EINVAL);
  const own = at.shown(place);
  const programs = effective ? Attachments.effective(at.group, place) : own.programs;
  a.put32(12, effective ? 0 : own.mode);
  a.put64(56, effective ? 0 : own.revision);
  a.put32(24, programs.length);
  if (room === 0 || ids === 0 || programs.length === 0) return 0;
  const n = Math.min(room, programs.length);
  const w = new StructWriter(n * 4);
  for (const p of programs.slice(0, n)) w.u32(p.id);
  t.mem.write(ids, w.bytes);
  if (flagsAt !== 0) {
    const f = new StructWriter(n * 4);
    for (let i = 0; i < n; i++) f.u32(own.mode);
    t.mem.write(flagsAt, f.bytes);
  }
  return n < programs.length ? fail(ENOSPC) : 0;
}

function link(t: Task, a: Attributes): number {
  a.end(64);
  const place = a.u32(8);
  const program = programAt(t, a.u32(0));
  demandPlace(place, program);
  if (a.u32(12) || a.u32(16) || a.u64(24) !== 0n) fail(EINVAL);
  const l = t.kernel.bpf.links.add(new CgroupLink(groupAt(t, a.u32(4)), place, program));
  return giveNew(t, l, new LinkFile(t.kernel, l));
}
function updateLink(t: Task, a: Attributes): number {
  a.end(16);
  const flags = a.u32(8);
  if (flags & ~REPLACE) fail(EINVAL);
  const l = linkAt(t, a.u32(0));
  const program = programAt(t, a.u32(4));
  const expected = flags & REPLACE ? programAt(t, a.u32(12)) : null;
  if (!expected && a.u32(12)) fail(EINVAL);
  l.update(program, expected);
  return 0;
}
function cutLink(t: Task, a: Attributes): number {
  a.end(4);
  linkAt(t, a.u32(0)).cut();
  return 0;
}

// ---------------------------------------------------------------------------
// Numbers and information
// ---------------------------------------------------------------------------

function afterId(t: Task, a: Attributes, list: 'maps' | 'programs' | 'links'): number {
  a.end(8);
  demand(t, CAP_SYS_ADMIN);
  a.put32(4, t.kernel.bpf[list].after(a.u32(0)));
  return 0;
}
function byId(t: Task, a: Attributes, list: 'maps' | 'programs' | 'links'): number {
  a.end(12);
  const { kernel } = t;
  const flags = a.u32(8);
  if (flags & ~(RDONLY | WRONLY) || (flags && list !== 'maps') || flags === (RDONLY | WRONLY)) fail(EINVAL);
  demand(t, CAP_SYS_ADMIN);
  return open(t, kernel.bpf[list].get(a.u32(0)) ?? fail(ENOENT), flags);
}

const CGROUP_LINK = 3;
function mapInfo(map: BpfMap): Uint8Array {
  const { spec } = map;
  const w = new StructWriter(104).u32(spec.type).u32(map.id).u32(spec.keySize).u32(spec.valueSize).u32(spec.maxEntries).u32(spec.flags);
  return w.str(spec.name, 16).at(80).u64(spec.extra).bytes;
}
/** `asked` has the lengths and places of lists that the caller wants. */
function programInfo(t: Task, p: Program, asked: Uint8Array): Uint8Array {
  const r = new StructReader(asked);
  const [insns, codeAt, mapCount, mapsAt] = [r.at(20).u32(), r.at(32).u64(), r.at(52).u32(), r.at(56).u64()];
  const size = p.code.length * 8;
  if (codeAt !== 0 && insns > 0 && may(t, CAP_PERFMON)) t.mem.write(codeAt, p.code.raw.subarray(0, Math.min(insns, size)));
  if (mapsAt !== 0) for (const [i, m] of p.maps.slice(0, mapCount).entries()) t.mem.writeU32(mapsAt + i * 4, m.id);
  const w = new StructWriter(232).u32(p.type).u32(p.id);
  for (let i = 0; i < 16; i += 2) w.u8(parseInt(p.tag.slice(i, i + 2), 16));
  w.u32(0).u32(size).u64(0).u64(codeAt).u64(p.loadedAt).u32(t.cred.userns.showUid(p.uid)).u32(p.maps.length).u64(mapsAt).str(p.name, 16);
  return w.at(84).u32(p.gpl ? 1 : 0).at(216).u32(p.steps).bytes;
}
function linkInfo(l: CgroupLink): Uint8Array {
  return new StructWriter(64).u32(CGROUP_LINK).u32(l.id).u32(l.program.id).u32(0).u64(l.group?.id ?? 0).u32(l.place).bytes;
}
function info(t: Task, a: Attributes): number {
  a.end(16);
  const f = t.files.peek(a.u32(0) | 0) ?? fail(EBADFD);
  const [size, at] = [a.u32(4), a.pointer(8)];
  if (!(f instanceof MapFile || f instanceof ProgramFile || f instanceof LinkFile)) return fail(EINVAL);
  if (size > PAGE) fail(E2BIG);
  const asked = t.mem.read(at, size);
  const full = new Uint8Array(256);
  full.set(asked.subarray(0, 256));
  const out = f instanceof MapFile ? mapInfo(f.map) : f instanceof ProgramFile ? programInfo(t, f.program, full) : linkInfo(f.link);
  if (asked.subarray(out.length).some((b) => b !== 0)) fail(E2BIG);
  const n = Math.min(size, out.length);
  t.mem.write(at, out.subarray(0, n));
  a.put32(4, n);
  return 0;
}

// ---------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------

/** The path starts at a directory that was given. */
const PATH_FD = 0x4000;
function pathOf(t: Task, a: Attributes, flags: number): { path: ByteString; options: WalkOptions } {
  if (!(flags & PATH_FD) && a.u32(16)) fail(EINVAL);
  const path = pathArg(t, a.pointer(0));
  return { path, options: { base: flags & PATH_FD ? baseOf(t, a.u32(16) | 0, path) : undefined } };
}
function pinAt(t: Task, a: Attributes): number {
  a.end(20);
  const flags = a.u32(12);
  if (flags & ~PATH_FD) fail(EINVAL);
  const f = t.files.get(a.u32(8));
  const what = f instanceof MapFile ? f.map : f instanceof ProgramFile ? f.program : f instanceof LinkFile ? f.link : fail(EINVAL);
  const { path, options } = pathOf(t, a, flags);
  pin(t.kernel.files, t, what, path, options);
  return 0;
}
function getAt(t: Task, a: Attributes): number {
  a.end(20);
  const flags = a.u32(12);
  if (flags & ~(PATH_FD | RDONLY | WRONLY) || (flags & RDONLY && flags & WRONLY) || a.u32(8)) fail(EINVAL);
  const { path, options } = pathOf(t, a, flags);
  const place = walk(t, path, options);
  demandAccess(t, place, flags & RDONLY ? MAY_READ : flags & WRONLY ? MAY_WRITE : MAY_READ | MAY_WRITE);
  return open(t, pinnedAt(place.dentry.inode), flags);
}

// ---------------------------------------------------------------------------

function bind(t: Task, a: Attributes): number {
  a.end(12);
  if (a.u32(8)) fail(EINVAL);
  programAt(t, a.u32(0)).use(mapAt(t, a.u32(4)));
  return 0;
}

const COMMANDS: readonly (((t: Task, a: Attributes) => number) | undefined)[] = [
  createOne, lookup, update, remove, next, load, pinAt, getAt, attach, detach, run,
  (t, a) => afterId(t, a, 'programs'), (t, a) => afterId(t, a, 'maps'), (t, a) => byId(t, a, 'programs'), (t, a) => byId(t, a, 'maps'),
  info, query, undefined, undefined, undefined, undefined, take, freeze, undefined, undefined, undefined, undefined, undefined,
  link, updateLink, (t, a) => byId(t, a, 'links'), (t, a) => afterId(t, a, 'links'), undefined, undefined, cutLink, bind,
];

export const bpfCalls: Table = {
  bpf: (t, command, at, size) => {
    const a = new Attributes(t, at, size >>> 0);
    const run = COMMANDS[command] ?? fail(EINVAL);
    return run(t, a);
  },
};
