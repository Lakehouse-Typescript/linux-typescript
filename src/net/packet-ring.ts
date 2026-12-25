/**
 * Rings of packets in memory that the program shares with the kernel:
 * PACKET_RX_RING and PACKET_TX_RING of packet(7). A status word at the start
 * of every slot (or block of slots, in version 3) says whose turn it is.
 */
import { PAGE_SHIFT, PAGE_SIZE } from '../cpu/layout.ts';
import { PageCache } from '../fs/pagecache.ts';
import { EINVAL, ENOMEM, fail } from '../kernel/errno.ts';
import type { KernelServices, Timer } from '../kernel/services.ts';
import type { StructReader } from '../lib/struct.ts';
import type { Inode } from '../fs/vfs.ts';

export const TPACKET_V1 = 0;
export const TPACKET_V2 = 1;
export const TPACKET_V3 = 2;

const STATUS_USER = 1;
const STATUS_COPY = 2;
const STATUS_LOSING = 4;
const STATUS_VLAN = 0x10 | 0x40;
const STATUS_TIMEOUT = 0x20;
const SEND_REQUEST = 1;
const WRONG_FORMAT = 4;

const LINK_ADDRESS = 20;
/** Space for the header of a packet, by version. */
const HEADER = [32, 32, 48];
const BLOCK_HEADER = 48;
const align16 = (n: number): number => (n + 15) & ~15;
const align8 = (n: number): number => (n + 7) & ~7;
/** The least that a slot holds. */
const least = (version: number): number => HEADER[version]! + LINK_ADDRESS;

export interface RingShape {
  version: number;
  blockSize: number;
  blocks: number;
  frameSize: number;
  frames: number;
  /** Version 3: milliseconds until a block is handed over although it has room, private bytes, wishes. */
  timeout: number;
  privateSize: number;
  features: number;
}

/** Read and check struct tpacket_req or tpacket_req3. Null when it asks to remove the ring. */
export function readShape(r: StructReader, version: number, receive: boolean, reserve: number, memory: number): RingShape | null {
  const s: RingShape = { version, blockSize: r.i32(), blocks: r.u32(), frameSize: r.u32(), frames: r.u32(), timeout: 0, privateSize: 0, features: 0 };
  if (version === TPACKET_V3) {
    s.timeout = r.u32();
    s.privateSize = r.u32();
    s.features = r.u32();
  }
  if (s.blocks === 0) return s.frames === 0 ? null : fail(EINVAL);
  if (s.blockSize <= 0 || s.blockSize % PAGE_SIZE !== 0) fail(EINVAL);
  if (version === TPACKET_V3) {
    if (receive && BLOCK_HEADER + align8(Math.min(s.privateSize, 2 ** 30)) + least(version) > s.blockSize) fail(EINVAL);
    if (!receive && (s.timeout || s.privateSize || s.features)) fail(EINVAL);
  }
  const wanted = least(version) + (receive ? reserve : 0);
  if (s.frameSize < wanted || s.frameSize % 16 !== 0 || s.frameSize > s.blockSize) fail(EINVAL);
  if (Math.floor(s.blockSize / s.frameSize) * s.blocks !== s.frames) fail(EINVAL);
  if (s.blockSize * s.blocks > memory / 2) fail(ENOMEM);
  return s;
}

/** Memory of both rings, as one file that the socket pretends to be. */
export class RingMemory {
  readonly pages: PageCache;
  private readonly services: KernelServices;

  /** The inode only carries the size of the memory. */
  constructor(services: KernelServices, inode: Inode) {
    this.services = services;
    this.pages = new PageCache(services.phys, inode, true);
  }
  /** Get all of it now, since packets come at times when nothing may fail. */
  reserve(size: number): void {
    this.pages.inode.size = size;
    try {
      for (let i = 0; i < size / PAGE_SIZE; i++) this.pages.load(i);
    } catch (e) {
      this.pages.drop();
      throw e;
    }
  }
  release(): void {
    this.pages.drop();
  }
  get mapped(): boolean {
    return this.pages.users.size > 0;
  }
  private at(offset: number): number {
    return (this.pages.load(offset >>> PAGE_SHIFT) << PAGE_SHIFT) + (offset & (PAGE_SIZE - 1));
  }
  u32(offset: number): number {
    return this.services.phys.view.getUint32(this.at(offset), true);
  }
  u16(offset: number): number {
    return this.services.phys.view.getUint16(this.at(offset), true);
  }
  set32(offset: number, v: number): void {
    this.services.phys.view.setUint32(this.at(offset), v >>> 0, true);
  }
  set16(offset: number, v: number): void {
    this.services.phys.view.setUint16(this.at(offset), v, true);
  }
  write(offset: number, b: Uint8Array): void {
    for (let done = 0; done < b.length; ) {
      const n = Math.min(b.length - done, PAGE_SIZE - ((offset + done) & (PAGE_SIZE - 1)));
      this.services.phys.u8.set(b.subarray(done, done + n), this.at(offset + done));
      done += n;
    }
  }
  read(offset: number, length: number): Uint8Array {
    const out = new Uint8Array(length);
    for (let done = 0; done < length; ) {
      const n = Math.min(length - done, PAGE_SIZE - ((offset + done) & (PAGE_SIZE - 1)));
      const from = this.at(offset + done);
      out.set(this.services.phys.u8.subarray(from, from + n), done);
      done += n;
    }
    return out;
  }
  clear(offset: number, length: number): void {
    this.write(offset, new Uint8Array(length));
  }
}

abstract class Ring {
  readonly shape: RingShape;
  protected readonly memory: RingMemory;
  protected readonly base: number;
  protected head = 0;

  constructor(memory: RingMemory, base: number, shape: RingShape) {
    this.memory = memory;
    this.base = base;
    this.shape = shape;
  }
  get size(): number {
    return this.shape.blockSize * this.shape.blocks;
  }
  protected slot(i: number): number {
    const { blockSize, frameSize } = this.shape;
    const each = Math.floor(blockSize / frameSize);
    return this.base + Math.floor(i / each) * blockSize + (i % each) * frameSize;
  }
  protected before(i: number, count: number): number {
    return (i + count - 1) % count;
  }
}

/** One received frame. */
export interface Taken {
  data: Uint8Array;
  /** Length before the filter or the slot cut it. */
  length: number;
  /** Length of the link header at the start of `data`, 0 when it was left out. */
  header: number;
  from: Uint8Array;
  vlan: number;
  vlanType: number;
  stamp: bigint;
  hash: number;
}

export interface ReceiveRing {
  readonly shape: RingShape;
  readonly size: number;
  /** Returns false when there was no room. `losing` tells that packets were lost before. */
  take(p: Taken, reserve: number, losing: boolean, copied: boolean): boolean;
  /** Something waits for the program. */
  readonly ready: boolean;
  /** Bytes of data that fit behind the headers. */
  room(header: number, reserve: number): number;
  /** Times that no block was free. */
  freezes: number;
  stop(): void;
}

/** Where packet data goes within a slot. The network header is aligned. */
function place(version: number, header: number, reserve: number): { mac: number; net: number } {
  const net = align16(least(version) + Math.max(header, 16)) + reserve;
  return { mac: net - header, net };
}

/** Versions 1 and 2: every packet has a slot of its own. */
export class SlotRing extends Ring implements ReceiveRing {
  freezes = 0;
  private status(slot: number): number {
    return this.memory.u32(slot);
  }
  room(header: number, reserve: number): number {
    return Math.max(0, this.shape.frameSize - place(this.shape.version, header, reserve).mac);
  }
  take(p: Taken, reserve: number, losing: boolean, copied: boolean): boolean {
    const { shape, memory } = this;
    const slot = this.slot(this.head);
    if (this.status(slot) !== 0) return false;
    this.head = (this.head + 1) % shape.frames;
    const { mac, net } = place(shape.version, p.header, reserve);
    const data = p.data.subarray(0, Math.max(0, shape.frameSize - mac));
    memory.write(slot + mac, data);
    memory.write(slot + HEADER[shape.version]!, p.from.subarray(0, LINK_ADDRESS));
    const old = shape.version === TPACKET_V1;
    const at = slot + (old ? 8 : 4);
    memory.set32(at, p.length);
    memory.set32(at + 4, data.length);
    memory.set16(at + 8, mac);
    memory.set16(at + 10, net);
    memory.set32(at + 12, Number(p.stamp / 1_000_000_000n));
    const fraction = Number(p.stamp % 1_000_000_000n);
    memory.set32(at + 16, old ? Math.floor(fraction / 1000) : fraction);
    if (!old) {
      memory.set16(at + 20, Math.max(p.vlan, 0));
      memory.set16(at + 22, p.vlan >= 0 ? p.vlanType : 0);
      memory.set32(at + 24, 0);
    }
    // The status goes last. That is what the program waits for.
    memory.set32(slot, STATUS_USER | (losing ? STATUS_LOSING : 0) | (copied ? STATUS_COPY : 0) | (p.vlan >= 0 && !old ? STATUS_VLAN : 0));
    return true;
  }
  get ready(): boolean {
    return this.status(this.slot(this.before(this.head, this.shape.frames))) !== 0;
  }
  stop(): void {}
}

/** Version 3: packets fill blocks one after the other, and whole blocks change hands. */
export class BlockRing extends Ring implements ReceiveRing {
  freezes = 0;
  private readonly services: KernelServices;
  private readonly handedOver: () => void;
  private sequence = 1;
  /** Where the next packet goes within the block, and where the last one began. */
  private at = 0;
  private last = 0;
  private count = 0;
  private frozen = false;
  private timer: Timer | null = null;

  constructor(memory: RingMemory, base: number, shape: RingShape, services: KernelServices, handedOver: () => void) {
    super(memory, base, shape);
    this.services = services;
    this.handedOver = handedOver;
    this.open();
  }
  private get block(): number {
    return this.base + this.head * this.shape.blockSize;
  }
  private get first(): number {
    return BLOCK_HEADER + align8(this.shape.privateSize);
  }
  private stamp(offset: number, t: bigint): void {
    this.memory.set32(offset, Number(t / 1_000_000_000n));
    this.memory.set32(offset + 4, Number(t % 1_000_000_000n));
  }

  /** Begin a block. Returns false when the program still has it. */
  private open(): boolean {
    const { memory, block } = this;
    if (memory.u32(block + 8) & STATUS_USER) return false;
    memory.set32(block, 2);
    memory.set32(block + 4, BLOCK_HEADER);
    memory.set32(block + 8, 0);
    memory.set32(block + 12, 0);
    memory.set32(block + 16, this.first);
    memory.set32(block + 20, this.first);
    memory.set32(block + 24, this.sequence);
    memory.set32(block + 28, Math.floor(this.sequence / 2 ** 32));
    this.sequence++;
    this.stamp(block + 32, this.services.realtime());
    this.stamp(block + 40, 0n);
    this.at = this.first;
    this.count = 0;
    this.frozen = false;
    return true;
  }
  private close(reason: number): void {
    const { memory, block } = this;
    this.timer?.cancel();
    this.timer = null;
    memory.set32(block + this.last, 0);
    memory.set32(block + 8, STATUS_USER | reason);
    this.head = (this.head + 1) % this.shape.blocks;
    if (!this.open()) {
      this.frozen = true;
      this.freezes++;
    }
    this.handedOver();
  }

  room(header: number, reserve: number): number {
    return Math.max(0, this.shape.blockSize - this.first - place(TPACKET_V3, header, reserve).mac);
  }
  take(p: Taken, reserve: number, losing: boolean): boolean {
    const { memory, shape } = this;
    if (this.frozen && !this.open()) return false;
    const { mac, net } = place(TPACKET_V3, p.header, reserve);
    const data = p.data.subarray(0, this.room(p.header, reserve));
    const size = align8(mac + data.length);
    if (this.at + size > shape.blockSize) {
      this.close(0);
      if (this.frozen) return false;
    }
    const at = this.block + this.at;
    memory.set32(at, size);
    this.stamp(at + 4, p.stamp);
    memory.set32(at + 12, data.length);
    memory.set32(at + 16, p.length);
    memory.set32(at + 20, STATUS_USER | (losing ? STATUS_LOSING : 0) | (p.vlan >= 0 ? STATUS_VLAN : 0));
    memory.set16(at + 24, mac);
    memory.set16(at + 26, net);
    memory.set32(at + 28, shape.features & 1 ? p.hash : 0);
    memory.set32(at + 32, Math.max(p.vlan, 0));
    memory.set32(at + 36, p.vlan >= 0 ? p.vlanType : 0);
    memory.clear(at + 40, 8);
    memory.write(at + HEADER[TPACKET_V3]!, p.from.subarray(0, LINK_ADDRESS));
    memory.write(at + mac, data);
    this.last = this.at;
    this.at += size;
    this.count++;
    const { block } = this;
    memory.set32(block + 12, this.count);
    memory.set32(block + 20, this.at);
    this.stamp(block + 40, p.stamp);
    // Blocks without a packet are never handed over, so the clock starts with the first one.
    this.timer ??= this.services.addTimer(this.services.now() + (shape.timeout || 8) * 1e6, () => {
      this.timer = null;
      this.close(STATUS_TIMEOUT);
    });
    return true;
  }
  get ready(): boolean {
    return (this.memory.u32(this.base + this.before(this.head, this.shape.blocks) * this.shape.blockSize + 8) & STATUS_USER) !== 0;
  }
  stop(): void {
    this.timer?.cancel();
    this.timer = null;
  }
}

/** Slots that the program fills and the kernel sends. */
export class SendRing extends Ring {
  /** At which offset the program puts its data. */
  private get statusAt(): number {
    return this.shape.version === TPACKET_V3 ? 20 : 0;
  }
  get writable(): boolean {
    const status = this.memory.u32(this.slot(this.head) + this.statusAt);
    return status === 0 || status === WRONG_FORMAT;
  }
  /**
   * Send all slots that are due, in order. `emit` returns 0 or a negative
   * error number. `skip` is PACKET_LOSS, `offsets` PACKET_TX_HAS_OFF.
   */
  flush(emit: (data: Uint8Array) => number, skip: boolean, offsets: boolean): number {
    const { memory, shape } = this;
    const v3 = shape.version === TPACKET_V3;
    let total = 0;
    for (let n = 0; n < shape.frames; n++) {
      const slot = this.slot(this.head);
      if (memory.u32(slot + this.statusAt) !== SEND_REQUEST) break;
      const length = memory.u32(slot + (v3 ? 16 : shape.version === TPACKET_V1 ? 8 : 4));
      let from = HEADER[shape.version]!;
      if (offsets) from = memory.u16(slot + (v3 ? 24 : shape.version === TPACKET_V1 ? 16 : 12)) || from;
      let error = from + length > shape.frameSize ? -90 : 0;
      if (error === 0) error = emit(memory.read(slot + from, length));
      if (error < 0 && !skip) {
        memory.set32(slot + this.statusAt, WRONG_FORMAT);
        return total > 0 ? total : error;
      }
      memory.set32(slot + this.statusAt, 0);
      this.head = (this.head + 1) % shape.frames;
      if (error === 0) total += length;
    }
    return total;
  }
}
