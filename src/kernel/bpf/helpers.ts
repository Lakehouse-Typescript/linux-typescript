/** Functions that BPF programs can call, see bpf-helpers(7). */
import { fromBytes, toBytes } from '../../lib/bytes.ts';
import { E2BIG, EAGAIN, EFAULT, EINVAL, ERANGE, fail } from '../errno.ts';
import { ARRAY, BLOOM_FILTER, HASH, LPM_TRIE, LRU_HASH, LRU_PERCPU_HASH, PERCPU_ARRAY, PERCPU_HASH, PROG_ARRAY, ProgramMap, QUEUE, QueueMap, RingMap, RINGBUF, SeenMap, STACK } from './maps.ts';
import type { Cgroup } from '../cgroup.ts';
import type { BpfMap } from './maps.ts';
import type { Machine } from './run.ts';

/** What the checker demands of an argument. */
export type Arg =
  | 'any' | 'ctx' | 'map'
  /** Memory as long as a key or a value of the map before. `empty`: the helper fills it. */
  | 'key' | 'value' | 'emptyValue'
  /** Memory whose length is in the next argument. */
  | 'mem' | 'emptyMem' | 'memOrNull' | 'size' | 'sizeOrZero'
  | 'constant' | 'out4' | 'out8' | 'record';

export interface Helper {
  readonly name: string;
  readonly args: readonly Arg[];
  readonly returns: 'number' | 'nothing' | 'value' | 'record';
  /** Only for programs under a license that fits the GPL. */
  readonly gpl?: boolean;
  /** Tells about other programs, which not everyone may learn. */
  readonly watches?: boolean;
  /** Needs a packet. */
  readonly packet?: boolean;
  /** Needs a socket in a control group. */
  readonly group?: boolean;
  /** Map types that work, where these are not the usual ones. */
  readonly maps?: readonly number[];
  readonly changes?: boolean;
  run(m: Machine): bigint | number;
}

const PER_CPU = [PERCPU_HASH, PERCPU_ARRAY, LRU_PERCPU_HASH];
const KEYED = [HASH, ARRAY, LRU_HASH, LPM_TRIE, ...PER_CPU];
const AWAY = 0n;

function lookup(m: Machine, map: BpfMap): bigint | number {
  const at = map.find(m.read(2, map.keySize), true);
  return at < 0 ? AWAY : m.address(map.region.number, at);
}
const queueOf = (map: BpfMap): QueueMap | SeenMap => (map instanceof QueueMap || map instanceof SeenMap ? map : fail(EINVAL));
const ring = (m: Machine, n: number): RingMap => m.map(n) as RingMap;

/** strtol(3) as bpf_strtol does it: returns how many characters belong to the number. */
function parse(m: Machine, signed: boolean): number {
  const text = fromBytes(m.read(1, m.word(2)));
  const flags = m.r[3]!;
  const base = Number(flags & 31n);
  if (flags >> 5n || ![0, 8, 10, 16].includes(base)) fail(EINVAL);
  const found = /^\s*([-+]?)(0x|0)?/i.exec(text)!;
  const [head, sign, prefix = ''] = [found[0], found[1], found[2]];
  const radix = base || (prefix.toLowerCase() === '0x' ? 16 : prefix ? 8 : 10);
  let at = head.length;
  // The 0 in front is a digit unless it belongs to 0x.
  if (prefix && !(radix === 16 && prefix.length === 2)) at = head.length - prefix.length;
  const digits = (radix === 16 ? /^[0-9a-f]+/i : radix === 8 ? /^[0-7]+/ : /^\d+/).exec(text.slice(at))?.[0];
  if (!digits || (sign && !signed)) return fail(EINVAL);
  let v = BigInt(radix === 16 ? `0x${digits}` : radix === 8 ? `0o${digits}` : digits);
  if (sign === '-') v = -v;
  if (signed ? BigInt.asIntN(64, v) !== v : BigInt.asUintN(64, v) !== v) fail(ERANGE);
  m.write(4, new Uint8Array(new BigInt64Array([BigInt.asIntN(64, v)]).buffer));
  return at + digits.length;
}

/** The number of the group at a level of the tree, on the way to `g`. */
function above(g: Cgroup | null, level: bigint): number {
  if (!g || level > BigInt(g.depth)) return 0;
  while (g && BigInt(g.depth) > level) g = g.parent;
  return g?.id ?? 0;
}

/** Packet bytes for the program, or zeros and an error. */
function packetBytes(m: Machine, start: 'data' | 'network' | 'link'): number {
  const size = m.word(4);
  const from = m.word(2) > 0xffff ? -1 : m.inPacket(start, m.word(2), size);
  m.write(3, from < 0 ? new Uint8Array(size) : m.packetBytes(from, size));
  return from < 0 ? -EFAULT : 0;
}

export const HELPERS: Readonly<Record<number, Helper>> = {
  1: { name: 'map_lookup_elem', args: ['map', 'key'], returns: 'value', maps: KEYED, run: (m) => lookup(m, m.map(1)) },
  2: {
    name: 'map_update_elem', args: ['map', 'key', 'value', 'any'], returns: 'number', maps: KEYED, changes: true,
    run: (m) => {
      const map = m.map(1);
      if (m.r[4]! > 0xffffffffn) fail(EINVAL);
      map.update(m.read(2, map.keySize), m.read(3, map.valueSize), m.word(4));
      return 0;
    },
  },
  3: {
    name: 'map_delete_elem', args: ['map', 'key'], returns: 'number', maps: KEYED, changes: true,
    run: (m) => {
      m.map(1).remove(m.read(2, m.map(1).keySize));
      return 0;
    },
  },
  5: { name: 'ktime_get_ns', args: [], returns: 'number', run: (m) => m.kernel.now() },
  7: { name: 'get_prandom_u32', args: [], returns: 'number', run: (m) => new DataView(m.kernel.random(4).slice().buffer).getUint32(0) },
  8: { name: 'get_smp_processor_id', args: [], returns: 'number', run: () => 0 },
  12: {
    name: 'tail_call', args: ['ctx', 'map', 'any'], returns: 'nothing', maps: [PROG_ARRAY],
    run: (m) => {
      const next = (m.map(2) as ProgramMap).at(m.word(3));
      if (next) m.goOnWith(next);
      return 0;
    },
  },
  14: { name: 'get_current_pid_tgid', args: [], returns: 'number', run: (m) => (m.task ? (BigInt(m.task.process.pid.global) << 32n) | BigInt(m.task.pidRef.global) : -EINVAL) },
  15: { name: 'get_current_uid_gid', args: [], returns: 'number', run: (m) => (m.task ? (BigInt(m.task.cred.gid) << 32n) | BigInt(m.task.cred.uid) : -EINVAL) },
  16: {
    name: 'get_current_comm', args: ['emptyMem', 'size'], returns: 'number', watches: true,
    run: (m) => {
      const out = new Uint8Array(m.word(2));
      if (m.task) out.set(toBytes(m.task.comm).subarray(0, out.length - 1));
      m.write(1, out);
      return m.task ? 0 : -EINVAL;
    },
  },
  26: { name: 'skb_load_bytes', args: ['ctx', 'any', 'emptyMem', 'size'], returns: 'number', packet: true, run: (m) => packetBytes(m, 'data') },
  42: { name: 'get_numa_node_id', args: [], returns: 'number', run: () => 0 },
  46: { name: 'get_socket_cookie', args: ['ctx'], returns: 'number', packet: true, run: (m) => m.socket?.cookie ?? 0 },
  47: { name: 'get_socket_uid', args: ['ctx'], returns: 'number', packet: true, run: (m) => m.socket?.uid ?? 65534 },
  68: {
    name: 'skb_load_bytes_relative', args: ['ctx', 'any', 'emptyMem', 'size', 'any'], returns: 'number', packet: true,
    run: (m) => packetBytes(m, m.word(5) === 1 ? 'network' : 'link'),
  },
  79: { name: 'skb_cgroup_id', args: ['ctx'], returns: 'number', group: true, run: (m) => m.socket?.group.id ?? 0 },
  80: { name: 'get_current_cgroup_id', args: [], returns: 'number', run: (m) => m.task?.cgroup.id ?? 0 },
  83: { name: 'skb_ancestor_cgroup_id', args: ['ctx', 'any'], returns: 'number', group: true, run: (m) => above(m.socket?.group ?? null, m.r[2]!) },
  87: {
    name: 'map_push_elem', args: ['map', 'value', 'any'], returns: 'number', maps: [QUEUE, STACK, BLOOM_FILTER], changes: true,
    run: (m) => {
      if (m.r[3]! > 0xffffffffn) fail(EINVAL);
      queueOf(m.map(1)).push(m.read(2, m.map(1).valueSize), m.word(3));
      return 0;
    },
  },
  88: { name: 'map_pop_elem', args: ['map', 'emptyValue'], returns: 'number', maps: [QUEUE, STACK], changes: true, run: (m) => fromQueue(m, true) },
  89: { name: 'map_peek_elem', args: ['map', 'emptyValue'], returns: 'number', maps: [QUEUE, STACK, BLOOM_FILTER], run: (m) => fromQueue(m, false) },
  105: { name: 'strtol', args: ['mem', 'size', 'any', 'out8'], returns: 'number', run: (m) => parse(m, true) },
  106: { name: 'strtoul', args: ['mem', 'size', 'any', 'out8'], returns: 'number', run: (m) => parse(m, false) },
  118: { name: 'jiffies64', args: [], returns: 'number', run: (m) => Math.floor(m.kernel.now() / 1e7) },
  123: {
    name: 'get_current_ancestor_cgroup_id', args: ['any'], returns: 'number',
    run: (m) => above(m.task?.cgroup ?? null, m.r[1]!),
  },
  125: { name: 'ktime_get_boot_ns', args: [], returns: 'number', run: (m) => m.kernel.now() },
  130: {
    name: 'ringbuf_output', args: ['map', 'mem', 'sizeOrZero', 'any'], returns: 'number', maps: [RINGBUF], changes: true,
    run: (m) => {
      if (m.r[4]! > 3n) fail(EINVAL);
      const size = m.word(3);
      const off = ring(m, 1).reserve(size);
      if (off < 0) fail(EAGAIN);
      m.put(ring(m, 1).region, off, m.read(2, size));
      ring(m, 1).commit(off, false, m.word(4));
      return 0;
    },
  },
  131: {
    name: 'ringbuf_reserve', args: ['map', 'constant', 'any'], returns: 'record', maps: [RINGBUF], changes: true,
    run: (m) => {
      if (m.r[3] !== 0n || m.r[2]! > 0x3fffffffn) return AWAY;
      const off = ring(m, 1).reserve(m.word(2));
      return off < 0 ? AWAY : m.address(ring(m, 1).region.number, off);
    },
  },
  132: { name: 'ringbuf_submit', args: ['record', 'any'], returns: 'nothing', run: (m) => finish(m, false) },
  133: { name: 'ringbuf_discard', args: ['record', 'any'], returns: 'nothing', run: (m) => finish(m, true) },
  134: {
    name: 'ringbuf_query', args: ['map', 'any'], returns: 'number', maps: [RINGBUF],
    run: (m) => {
      const r = ring(m, 1);
      return [r.written - r.read, r.spec.maxEntries, r.read, r.written][Number(m.r[2]!)] ?? 0;
    },
  },
  160: { name: 'ktime_get_coarse_ns', args: [], returns: 'number', run: (m) => m.kernel.now() },
  195: {
    name: 'map_lookup_percpu_elem', args: ['map', 'key', 'any'], returns: 'value', maps: PER_CPU,
    run: (m) => (m.word(3) === 0 ? lookup(m, m.map(1)) : AWAY),
  },
  208: { name: 'ktime_get_tai_ns', args: [], returns: 'number', run: (m) => m.kernel.realtime() },
};

function fromQueue(m: Machine, remove: boolean): number {
  const map = queueOf(m.map(1));
  if (map instanceof SeenMap) {
    map.demand(m.read(2, map.valueSize));
    return 0;
  }
  try {
    m.write(2, remove ? map.pop() : map.peek());
    return 0;
  } catch (e) {
    m.write(2, new Uint8Array(map.valueSize));
    throw e;
  }
}
function finish(m: Machine, discard: boolean): number {
  const { region, off } = m.place(1);
  const map = m.ringOf(region.number) ?? fail(E2BIG);
  map.commit(off, discard, m.word(2));
  return 0;
}
