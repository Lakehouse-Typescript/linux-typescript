/** io_uring_register(2). */
import { PAGE_SIZE } from '../../cpu/layout.ts';
import { MemInode } from '../../fs/tmpfs.ts';
import type { OpenFile } from '../../fs/vfs.ts';
import { StructReader, StructWriter } from '../../lib/struct.ts';
import {
  EBADF, EBADFD, EBUSY, EEXIST, EFAULT, EINVAL, ENOENT, ENOMEM, ENXIO, EOPNOTSUPP, EOVERFLOW, ERANGE, Errno, ETIME, fail,
} from '../errno.ts';
import { EventFile } from '../eventfd.ts';
import type { Task } from '../task.ts';
import type { Blocking, Maybe } from '../wait.ts';
import {
  ENTER_ALL, FEATURES, FILE_INDEX_ALLOC, OFF_PBUF_RING, OFF_REGION, OPS, SETUP_ALL, SETUP_CLAMP, SETUP_CQE32, SETUP_CQE_MIXED, SETUP_CQSIZE,
  SETUP_DEFER_TASKRUN, SETUP_NO_SQARRAY, SETUP_R_DISABLED, SETUP_SINGLE_ISSUER, SETUP_SQE128, Sqe, SQE_ALL,
} from './abi.ts';
import { BufferRing } from './buffers.ts';
import { ringMemory, shapeOf } from './calls.ts';
import { pagesOfArea, UringFile } from './file.ts';
import { cancelling, CANCEL_FLAGS, isSupported, tellRing } from './ops.ts';
import { Node } from './ring.ts';
import type { FixedBuffer, Ring, Slots } from './ring.ts';
import { KernelPages, ProgramPages } from './rings.ts';

const FILES_SKIP = -2;
const RSRC_REGISTER_SPARSE = 1;
const MAX_FILES = 1 << 20;
const MAX_BUFFERS = 1 << 14;
const MAX_BUFFER = 2 ** 30;
/** IORING_REGISTER_QUERY. */
const LAST_REGISTER = 35;
const CLOCK_MONOTONIC = 1;
const CLOCK_BOOTTIME = 7;

// ---- files

function fileFrom(t: Task, ring: Ring, fd: number, tag: bigint): Node<OpenFile> | null {
  if (fd === -1) return tag === 0n ? null : fail(EINVAL);
  const f = t.files.get(fd);
  // A ring that holds itself would never go away.
  if (f instanceof UringFile) return fail(EBADF);
  return ring.fileNode(f.hold(), tag);
}
const tagAt = (t: Task, tags: number, i: number): bigint => (tags === 0 ? 0n : t.mem.readBig(tags + i * 8));

function registerFiles(t: Task, ring: Ring, addr: number, count: number, tags: number): number {
  if (ring.files) fail(EBUSY);
  if (count === 0) fail(EINVAL);
  if (count > MAX_FILES || count > t.limit(7)) fail(24);
  const files: Slots<OpenFile> = [];
  try {
    for (let i = 0; i < count; i++) {
      const tag = tagAt(t, tags, i);
      files.push(addr === 0 ? null : fileFrom(t, ring, t.mem.readI32(addr + i * 4), tag));
    }
  } catch (e) {
    // Nobody hears about tags that were never there.
    for (const n of files) n?.value?.drop();
    throw e;
  }
  ring.files = files;
  ring.freeRange = [0, count];
  return 0;
}
/** Returns how many slots it changed. An error is only told when there is none. */
export function updateFiles(ring: Ring, t: Task, from: number, addr: number, tags: number, count: number): number {
  const { files } = ring;
  if (!files) return -ENXIO;
  let done = 0;
  try {
    if (from === FILE_INDEX_ALLOC) {
      for (; done < count; done++) {
        const f = t.files.get(t.mem.readI32(addr + done * 4));
        if (f instanceof UringFile) fail(EBADF);
        t.mem.writeU32(addr + done * 4, ring.install(f.hold(), FILE_INDEX_ALLOC));
      }
      return done;
    }
    if (from + count > files.length) return -EINVAL;
    for (; done < count; done++) {
      const fd = t.mem.readI32(addr + done * 4);
      const tag = tagAt(t, tags, done);
      if ((fd === -1 || fd === FILES_SKIP) && tag !== 0n) fail(EINVAL);
      if (fd === FILES_SKIP) continue;
      ring.replaceFile(from + done, null);
      ring.replaceFile(from + done, fileFrom(t, ring, fd, tag));
    }
  } catch (e) {
    if (!(e instanceof Errno)) throw e;
    if (done === 0) return -e.errno;
  }
  return done;
}

// ---- buffers

function bufferNode(ring: Ring, value: FixedBuffer, tag: bigint): Node<FixedBuffer> {
  return new Node(value, () => {
    if (tag !== 0n) ring.post(tag, 0);
  });
}
function bufferFrom(t: Task, ring: Ring, addr: number, length: number, tag: bigint): Node<FixedBuffer> | null {
  if (addr === 0) {
    if (length !== 0) fail(EFAULT);
    return tag === 0n ? null : fail(EINVAL);
  }
  if (length === 0 || length > MAX_BUFFER) fail(EFAULT);
  if (addr + length > 2 ** 53) fail(EOVERFLOW);
  const space = t.space!;
  const start = Math.floor(addr / PAGE_SIZE) * PAGE_SIZE;
  const end = Math.ceil((addr + length) / PAGE_SIZE) * PAGE_SIZE;
  if (!space.covers(start, end, true)) fail(EFAULT);
  // A file on a disk wants to know about every change.
  for (const v of space.overlapping(start, end)) if (v.shared && v.file && !(v.file.inode instanceof MemInode)) fail(EFAULT);
  return bufferNode(ring, { space, addr, length }, tag);
}
function registerBuffers(t: Task, ring: Ring, addr: number, count: number, tags: number): number {
  if (ring.buffers) fail(EBUSY);
  if (count === 0 || count > MAX_BUFFERS) fail(EINVAL);
  const buffers: Slots<FixedBuffer> = [];
  for (let i = 0; i < count; i++) {
    const tag = tagAt(t, tags, i);
    const at = addr + i * 16;
    buffers.push(addr === 0 ? null : bufferFrom(t, ring, t.mem.readU64(at), t.mem.readU64(at + 8), tag));
  }
  ring.buffers = buffers;
  return 0;
}
function updateBuffers(t: Task, ring: Ring, from: number, addr: number, tags: number, count: number): number {
  const { buffers } = ring;
  if (!buffers) return -ENXIO;
  if (from + count > buffers.length) return -EINVAL;
  let done = 0;
  try {
    for (; done < count; done++) {
      const at = addr + done * 16;
      const node = bufferFrom(t, ring, t.mem.readU64(at), t.mem.readU64(at + 8), tagAt(t, tags, done));
      buffers[from + done]?.drop();
      buffers[from + done] = node;
    }
  } catch (e) {
    if (!(e instanceof Errno)) throw e;
    if (done === 0) return -e.errno;
  }
  return done;
}

function cloneBuffers(t: Task, ring: Ring, arg: number): number {
  const r = new StructReader(t.mem.read(arg, 32));
  const [fd, flags, srcOff, dstOff, count, ...pad] = [r.u32(), r.u32(), r.u32(), r.u32(), r.u32(), r.u32(), r.u32(), r.u32()] as number[];
  if (flags! & ~3 || pad.some((v) => v !== 0)) fail(EINVAL);
  if (ring.buffers && !(flags! & 2)) fail(EBUSY);
  const source = flags! & 1 ? registeredRing(t, fd!) : t.files.get(fd!);
  if (!(source instanceof UringFile)) return fail(EOPNOTSUPP);
  const from = source.ring.buffers;
  if (!from) return fail(ENXIO);
  if (count! > from.length) fail(EINVAL);
  const n = count! === 0 ? from.length : count!;
  if (srcOff! + n > from.length) fail(EOVERFLOW);
  if (source.ring === ring && !(flags! & 2)) fail(EBUSY);
  const buffers: Slots<FixedBuffer> = ring.buffers ? [...ring.buffers] : [];
  while (buffers.length < dstOff! + n) buffers.push(null);
  const copies = from.slice(srcOff!, srcOff! + n);
  for (const [i, node] of copies.entries()) {
    const copy = node?.hold() ?? null;
    buffers[dstOff! + i]?.drop();
    buffers[dstOff! + i] = copy;
  }
  ring.buffers = buffers;
  return 0;
}

// ---- rings of buffers

const IOU_PBUF_RING_MMAP = 1;
const IOU_PBUF_RING_INC = 2;
function registerBufferRing(t: Task, ring: Ring, arg: number): number {
  const r = new StructReader(t.mem.read(arg, 40));
  const addr = r.u64();
  const entries = r.u32();
  const id = r.u16();
  const flags = r.u16();
  const least = r.u32();
  if (r.raw(20).some((v) => v !== 0)) fail(EINVAL);
  if (flags & ~(IOU_PBUF_RING_MMAP | IOU_PBUF_RING_INC)) fail(EINVAL);
  if (least !== 0 && !(flags & IOU_PBUF_RING_INC)) fail(EINVAL);
  if (entries === 0 || entries & (entries - 1)) fail(EINVAL);
  if (entries >= 65536) fail(EINVAL);
  const mapped = (flags & IOU_PBUF_RING_MMAP) !== 0;
  if (mapped ? addr !== 0 : addr === 0) fail(mapped ? EINVAL : EFAULT);
  if (addr % PAGE_SIZE !== 0) fail(EINVAL);
  const old = ring.groups.get(id);
  if (old && (old instanceof BufferRing || old.count > 0)) fail(EEXIST);
  const size = entries * 16;
  let pages: KernelPages | null = null;
  if (mapped) {
    const first = (OFF_PBUF_RING + id * 65536) / PAGE_SIZE;
    pages = new KernelPages(ring.kernel, size, (index) => (index >= first ? index - first : index));
  } else if (!t.space!.covers(addr, addr + Math.ceil(size / PAGE_SIZE) * PAGE_SIZE)) {
    fail(EFAULT);
  }
  ring.groups.set(id, new BufferRing(pages ?? new ProgramPages(t.space!, addr, size), pages, entries, (flags & IOU_PBUF_RING_INC) !== 0, least));
  return 0;
}
function unregisterBufferRing(t: Task, ring: Ring, arg: number): number {
  const r = new StructReader(t.mem.read(arg, 40));
  if (r.u64() !== 0 || r.u32() !== 0) fail(EINVAL);
  const id = r.u16();
  if (r.u16() !== 0 || r.raw(24).some((v) => v !== 0)) fail(EINVAL);
  const group = ring.groups.get(id);
  if (!group) return fail(ENOENT);
  if (!(group instanceof BufferRing)) return fail(EINVAL);
  ring.groups.delete(id);
  group.pages?.free();
  return 0;
}
function bufferRingStatus(t: Task, ring: Ring, arg: number): number {
  const r = new StructReader(t.mem.read(arg, 40));
  const group = ring.groups.get(r.u32());
  if (r.skip(4).raw(32).some((v) => v !== 0)) fail(EINVAL);
  if (!group) return fail(ENOENT);
  if (!(group instanceof BufferRing)) return fail(EINVAL);
  t.mem.writeU32(arg + 4, group.head);
  return 0;
}

// ---- the rest

function registerEvent(t: Task, ring: Ring, arg: number, onlyWaited: boolean): number {
  if (ring.event) fail(EBUSY);
  const f = t.files.get(t.mem.readI32(arg));
  if (!(f instanceof EventFile)) return fail(EINVAL);
  ring.event = { file: f.hold() as EventFile, onlyWaited };
  return 0;
}

function probe(t: Task, arg: number, count: number): number {
  const n = Math.min(count, 256);
  const bytes = t.mem.read(arg, 16 + n * 8);
  if (bytes.some((v) => v !== 0)) fail(EINVAL);
  const known = Math.min(n, OPS.length);
  const w = new StructWriter(16 + n * 8).u8(OPS.length - 1).u8(known).at(16);
  for (let i = 0; i < known; i++) w.u8(i).u8(0).u16(isSupported(i) ? 1 : 0).u32(0);
  t.mem.write(arg, w.bytes);
  return 0;
}

function restrict(t: Task, ring: Ring, arg: number, count: number): number {
  if (!(ring.setup & SETUP_R_DISABLED) || ring.enabled) fail(EBADFD);
  if (ring.restrictions) fail(EBUSY);
  if (count > 128) fail(EINVAL);
  const rules = { register: new Set<number>(), ops: new Set<number>(), allowed: 0, required: 0 };
  for (let i = 0; i < count; i++) {
    const r = new StructReader(t.mem.read(arg + i * 16, 16));
    const kind = r.u16();
    const value = r.u8();
    if (kind === 0 && value < 35) rules.register.add(value);
    else if (kind === 1 && value < OPS.length) rules.ops.add(value);
    else if (kind === 2) rules.allowed = value;
    else if (kind === 3) rules.required = value;
    else fail(EINVAL);
  }
  ring.restrictions = rules;
  return 0;
}

const RING_SLOTS = 16;
const ringSlots = Symbol('io_uring rings');
/** Rings that the thread registered for itself, see IORING_REGISTER_RING_FDS. */
function slotsOf(t: Task): (UringFile | null)[] {
  let slots = t.extra.get(ringSlots) as (UringFile | null)[] | undefined;
  if (!slots) t.extra.set(ringSlots, (slots = new Array<UringFile | null>(RING_SLOTS).fill(null)));
  return slots;
}
export function registeredRing(t: Task, index: number): UringFile {
  return slotsOf(t)[index] ?? fail(EBADF);
}
export function forgetRings(t: Task): void {
  const slots = t.extra.get(ringSlots) as (UringFile | null)[] | undefined;
  t.extra.delete(ringSlots);
  for (const f of slots ?? []) f?.drop();
}
export function addRing(t: Task, file: UringFile, from = 0, to = RING_SLOTS): number {
  const slots = slotsOf(t);
  for (let i = from; i < to; i++) {
    if (slots[i]) continue;
    slots[i] = file;
    return i;
  }
  return fail(EBUSY);
}
function registerRings(t: Task, arg: number, count: number): number {
  if (count === 0 || count > RING_SLOTS) fail(EINVAL);
  let done = 0;
  try {
    for (; done < count; done++) {
      const r = new StructReader(t.mem.read(arg + done * 16, 16));
      const offset = r.u32();
      if (r.u32() !== 0) fail(EINVAL);
      const f = t.files.get(r.i64());
      if (!(f instanceof UringFile)) return done > 0 ? done : -EOPNOTSUPP;
      if (offset !== 0xffffffff && offset >= RING_SLOTS) fail(EINVAL);
      const at = offset === 0xffffffff ? addRing(t, f) : addRing(t, f, offset, offset + 1);
      f.hold();
      t.mem.writeU32(arg + done * 16, at);
    }
  } catch (e) {
    if (!(e instanceof Errno)) throw e;
    if (done === 0) return -e.errno;
  }
  return done;
}
function unregisterRings(t: Task, arg: number, count: number): number {
  if (count === 0 || count > RING_SLOTS) fail(EINVAL);
  const slots = slotsOf(t);
  let done = 0;
  for (; done < count; done++) {
    const r = new StructReader(t.mem.read(arg + done * 16, 16));
    const offset = r.u32();
    if (r.u32() !== 0 || r.u64() !== 0 || offset >= RING_SLOTS) return done > 0 ? done : -EINVAL;
    slots[offset]?.drop();
    slots[offset] = null;
  }
  return done;
}

function* cancelNow(t: Task, ring: Ring, arg: number): Blocking<number> {
  const r = new StructReader(t.mem.read(arg, 64));
  const data = r.big();
  const fd = r.i32();
  const flags = r.u32();
  const seconds = r.i64();
  const nanos = r.i64();
  const op = r.u8();
  if (r.raw(31).some((v) => v !== 0) || flags & ~CANCEL_FLAGS) return -EINVAL;
  const { match, all } = cancelling(ring, flags, data, op, () => {
    if (!(flags & 8)) return t.files.get(fd);
    return ring.files?.[fd]?.value ?? fail(EBADF);
  });
  const n = ring.cancel(match, all);
  if (n === 0) return all ? 0 : -ENOENT;
  const deadline = seconds === -1 && nanos === -1 ? Infinity : t.kernel.now() + seconds * 1e9 + nanos;
  // Whatever cannot be stopped is given the time to end.
  while (ring.matching(match, false).length > 0) {
    const why = yield* t.sleep(ring.arrived, { deadline });
    if (why === 'signal') return -4;
    if (why === 'timeout') return -ETIME;
  }
  return all ? n : 0;
}

function setClock(t: Task, ring: Ring, arg: number): number {
  const r = new StructReader(t.mem.read(arg, 16));
  const clock = r.u32();
  if (r.raw(12).some((v) => v !== 0) || (clock !== CLOCK_MONOTONIC && clock !== CLOCK_BOOTTIME)) fail(EINVAL);
  ring.clock = clock;
  return 0;
}

function resize(t: Task, ring: Ring, arg: number): number {
  if (!(ring.setup & SETUP_DEFER_TASKRUN)) fail(EINVAL);
  if (!(ring.rings.head instanceof KernelPages)) fail(EINVAL);
  const params = t.mem.read(arg, 120);
  const r = new StructReader(params);
  const sq = r.u32();
  const cq = r.u32();
  const flags = r.u32();
  if (flags & ~(SETUP_CQSIZE | SETUP_CLAMP)) fail(EINVAL);
  const shape = shapeOf(sq, cq, flags | ring.setup);
  shape.setup = ring.setup;
  const old = ring.rings;
  if (old.ready > shape.cqEntries || (old.sqTail - old.taken) >>> 0 > shape.sqEntries) fail(EOVERFLOW);
  const next = ringMemory(ring.kernel, shape);
  next.adopt(old);
  ring.rings = next;
  const told = flags | (ring.setup & (SETUP_SQE128 | SETUP_CQE32 | SETUP_CQE_MIXED | SETUP_NO_SQARRAY));
  t.mem.write(arg, new StructWriter(120).raw(params).at(0).u32(shape.sqEntries).u32(shape.cqEntries).u32(told).at(40).raw(next.offsets()).bytes);
  for (const area of [old.head, old.entries]) (area as KernelPages).free();
  return 0;
}

const MEM_REGION_TYPE_USER = 1;
const MEM_REGION_REG_WAIT_ARG = 1;
function memoryRegion(t: Task, ring: Ring, arg: number): number {
  if (ring.region) fail(EBUSY);
  const r = new StructReader(t.mem.read(arg, 32));
  const at = r.u64();
  const flags = r.u64();
  if (r.u64() !== 0 || r.u64() !== 0 || flags & ~MEM_REGION_REG_WAIT_ARG) fail(EINVAL);
  const d = new StructReader(t.mem.read(at, 64));
  const addr = d.u64();
  const size = d.u64();
  const kind = d.u32();
  if (d.raw(44).some((v) => v !== 0) || kind & ~MEM_REGION_TYPE_USER) fail(EINVAL);
  const forWaiting = (flags & MEM_REGION_REG_WAIT_ARG) !== 0;
  if (forWaiting && ring.enabled) fail(EINVAL);
  const own = !(kind & MEM_REGION_TYPE_USER);
  if (own !== (addr === 0)) fail(EFAULT);
  if (size === 0 || size % PAGE_SIZE !== 0 || addr % PAGE_SIZE !== 0) fail(EINVAL);
  if (!own) {
    if (!t.space!.covers(addr, addr + size, true)) fail(EFAULT);
    ring.region = { memory: new ProgramPages(t.space!, addr, size), pages: null, forWaiting };
    return 0;
  }
  if (size > MAX_BUFFER) fail(ENOMEM);
  const pages = new KernelPages(ring.kernel, size, pagesOfArea);
  ring.region = { memory: pages, pages, forWaiting };
  t.mem.writeU64(at + 24, OFF_REGION);
  return 0;
}

/** IORING_REGISTER_QUERY: what this kernel can do. The questions are a list. */
function query(t: Task, at: number): number {
  const answer = new StructWriter(48).u32(OPS.length).u32(LAST_REGISTER + 1).u64(FEATURES).u64(SETUP_ALL).u64(ENTER_ALL).u64(SQE_ALL).u32(1).u32(0).bytes;
  for (let i = 0; at !== 0; i++) {
    // A list can bite its own tail.
    if (i === 1000) return -ERANGE;
    const r = new StructReader(t.mem.read(at, 40));
    const next = r.u64();
    const data = r.u64();
    const op = r.u32();
    const size = r.u32();
    let result = 0;
    let known = 0;
    if (size > PAGE_SIZE) fail(EFAULT);
    t.mem.read(data, size);
    if (r.i32() !== 0 || r.u32() !== 0 || r.u64() !== 0 || size === 0) result = EINVAL;
    else if (op !== 0) result = EOPNOTSUPP;
    else known = Math.min(size, answer.length);
    if (known > 0) {
      const out = new Uint8Array(size);
      out.set(answer.subarray(0, known));
      t.mem.write(data, out);
    }
    t.mem.write(at + 20, new StructWriter(8).u32(known).u32(-result >>> 0).bytes);
    at = next;
  }
  return 0;
}

const USE_REGISTERED_RING = 0x80000000;

export function register(t: Task, fd: number, op: number, arg: number, count: number): Maybe<number> {
  const viaSlot = (op & USE_REGISTERED_RING) !== 0;
  op = op & ~USE_REGISTERED_RING;
  if (op > LAST_REGISTER) fail(EINVAL);
  if (fd === -1) {
    if (op === LAST_REGISTER) return count === 0 ? query(t, arg) : fail(EINVAL);
    if (op !== 31) fail(EINVAL);
    if (count !== 1) fail(EINVAL);
    const sqe = new Sqe(t.mem.read(arg, 64));
    if (sqe.op !== OPS.indexOf('MSG_RING') || sqe.flags !== 0) fail(EINVAL);
    return tellRing({ sqe, ring: null }, t.files.get(sqe.fd), () => fail(EINVAL));
  }
  const file = viaSlot ? registeredRing(t, fd) : t.files.get(fd);
  if (!(file instanceof UringFile)) return fail(EOPNOTSUPP);
  const { ring } = file;
  if (ring.issuer && ring.issuer !== t) fail(EEXIST);
  if (ring.restrictions && ring.enabled && !ring.restrictions.register.has(op)) fail(13);
  const { mem } = t;
  const none = (): void => void ((arg !== 0 || count !== 0) && fail(EINVAL));
  const one = (): void => void ((arg === 0 || count !== 1) && fail(EINVAL));
  /** struct io_uring_rsrc_register and struct io_uring_rsrc_update2 say themselves how long they are. */
  const resources = (): { nr: number; flags: number; data: number; tags: number } => {
    if (count !== 32) fail(EINVAL);
    const r = new StructReader(mem.read(arg, 32));
    const nr = r.u32();
    const flags = r.u32();
    if (nr === 0 || r.u64() !== 0 || flags & ~RSRC_REGISTER_SPARSE) fail(EINVAL);
    const data = r.u64();
    const tags = r.u64();
    if (flags & RSRC_REGISTER_SPARSE && (data !== 0 || tags !== 0)) fail(EINVAL);
    return { nr, flags, data, tags };
  };
  const changes = (): { offset: number; data: number; tags: number; nr: number } => {
    if (count !== 32) fail(EINVAL);
    const r = new StructReader(mem.read(arg, 32));
    const offset = r.u32();
    if (r.u32() !== 0) fail(EINVAL);
    const data = r.u64();
    const tags = r.u64();
    const nr = r.u32();
    if (nr === 0 || r.u32() !== 0) fail(EINVAL);
    return { offset, data, tags, nr };
  };
  switch (op) {
    case 0:
      if (arg === 0) fail(EFAULT);
      return registerBuffers(t, ring, arg, count, 0);
    case 1: {
      none();
      const { buffers } = ring;
      if (!buffers) return fail(ENXIO);
      ring.buffers = null;
      for (const n of buffers) n?.drop();
      return 0;
    }
    case 2:
      if (arg === 0) fail(EFAULT);
      return registerFiles(t, ring, arg, count, 0);
    case 3: {
      none();
      const { files } = ring;
      if (!files) return fail(ENXIO);
      ring.files = null;
      for (const n of files) n?.drop();
      return 0;
    }
    case 4:
    case 7:
      if (count !== 1) fail(EINVAL);
      return registerEvent(t, ring, arg, op === 7);
    case 5:
      none();
      if (!ring.event) fail(ENXIO);
      ring.event!.file.drop();
      ring.event = null;
      return 0;
    case 6: {
      if (count === 0) fail(EINVAL);
      const r = new StructReader(mem.read(arg, 16));
      const offset = r.u32();
      if (r.u32() !== 0) fail(EINVAL);
      return updateFiles(ring, t, offset, r.u64(), 0, count);
    }
    case 8:
      if (arg === 0 || count > 256) fail(EINVAL);
      return probe(t, arg, count);
    case 9: {
      none();
      const id = ring.nextPersonality++;
      ring.personalities.set(id, t.cred);
      return id;
    }
    case 10:
      if (arg !== 0) fail(EINVAL);
      return ring.personalities.delete(count) ? 0 : fail(EINVAL);
    case 11:
      return restrict(t, ring, arg, count);
    case 12:
      none();
      if (ring.enabled) fail(EBADFD);
      ring.enabled = true;
      if (ring.setup & SETUP_SINGLE_ISSUER) ring.issuer ??= t;
      return 0;
    case 13: {
      const r = resources();
      return registerFiles(t, ring, r.data, r.nr, r.tags);
    }
    case 14: {
      const r = changes();
      return updateFiles(ring, t, r.offset, r.data, r.tags, r.nr);
    }
    case 15: {
      const r = resources();
      return registerBuffers(t, ring, r.data, r.nr, r.tags);
    }
    case 16: {
      const r = changes();
      return updateBuffers(t, ring, r.offset, r.data, r.tags, r.nr);
    }
    case 17:
      if (arg === 0 || count === 0) fail(EINVAL);
      mem.read(arg, Math.min(count, 128));
      return 0;
    case 18:
      none();
      return 0;
    case 19: {
      if (arg === 0 || count !== 2) fail(EINVAL);
      const next = [mem.readU32(arg), mem.readU32(arg + 4)];
      if (next.some((n) => n > 0x7fffffff)) fail(EINVAL);
      const usual = [Math.min(ring.rings.shape.sqEntries, 4), Math.min(t.limit(6), 0x7fffffff)];
      for (const i of [0, 1]) {
        mem.writeU32(arg + i * 4, ring.workers[i] || usual[i]!);
        if (next[i] !== 0) ring.workers[i] = Math.min(next[i]!, i === 1 ? usual[1]! : Infinity);
      }
      return 0;
    }
    case 20:
      return registerRings(t, arg, count);
    case 21:
      return unregisterRings(t, arg, count);
    case 22:
      one();
      return registerBufferRing(t, ring, arg);
    case 23:
      one();
      return unregisterBufferRing(t, ring, arg);
    case 24:
      one();
      return cancelNow(t, ring, arg);
    case 25: {
      if (arg === 0 || count !== 0) fail(EINVAL);
      const r = new StructReader(mem.read(arg, 16));
      const from = r.u32();
      const length = r.u32();
      if (from + length > 0xffffffff) fail(EOVERFLOW);
      if (r.u64() !== 0 || from + length > (ring.files?.length ?? 0)) fail(EINVAL);
      ring.freeRange = [from, from + length];
      return 0;
    }
    case 26:
      one();
      return bufferRingStatus(t, ring, arg);
    case 27:
    case 28:
      if (count !== 1) fail(EINVAL);
      if (arg !== 0) mem.write(arg, new Uint8Array(16));
      return 0;
    case 29:
      if (arg === 0 || count !== 0) fail(EINVAL);
      return setClock(t, ring, arg);
    case 30:
      one();
      return cloneBuffers(t, ring, arg);
    case 32:
      // It takes a network card that can put data into chosen memory.
      if (!(ring.setup & SETUP_DEFER_TASKRUN) || !(ring.setup & (SETUP_CQE32 | SETUP_CQE_MIXED))) fail(EINVAL);
      mem.read(arg, 96);
      return fail(EOPNOTSUPP);
    case 33:
      one();
      return resize(t, ring, arg);
    case LAST_REGISTER:
      return count === 0 ? query(t, arg) : fail(EINVAL);
    case 34:
      one();
      return memoryRegion(t, ring, arg);
    default:
      return fail(EINVAL);
  }
}
