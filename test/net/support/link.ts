/** Cables that lose, delay, repeat, reorder and damage frames, and a dice whose throws can be repeated. */
import { NetDevice } from '../../../src/net/device.ts';
import { makeAddress } from '../../../src/net/addresses.ts';
import { checksum } from '../../../src/net/checksum.ts';
import { parseIp } from '../../../src/net/addr.ts';
import type { NetNamespace } from '../../../src/net/namespace.ts';
import { Packet } from '../../../src/net/packet.ts';

export type Dice = () => number;
/** Mulberry32, a small generator that is good enough for tests. */
export function dice(seed: number): Dice {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), a | 1);
    t = (t + Math.imul(t ^ (t >>> 7), t | 61)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
export const between = (d: Dice, low: number, high: number): number => low + Math.floor(d() * (high - low + 1));
export const pick = <T>(d: Dice, ...of: T[]): T => of[Math.floor(d() * of.length)]!;

export interface Quality {
  /** Bytes per second. */
  rate: number;
  /** Seconds. */
  delay: number;
  jitter: number;
  loss: number;
  duplicate: number;
  damage: number;
  /** Bytes that may wait for their turn. */
  queue: number;
  /** Mark packets instead when the queue gets long. */
  marks?: boolean;
}
export const GOOD: Quality = { rate: 1e9, delay: 0.001, jitter: 0, loss: 0, duplicate: 0, damage: 0, queue: 1e6 };

export class BadLink extends NetDevice {
  other: BadLink | null = null;
  quality: Quality = GOOD;
  dice: Dice = Math.random;
  /** Sees every frame first. Returns true to lose it. */
  watch: ((frame: Uint8Array) => boolean) | null = null;
  lost = 0;
  sent = 0;
  private freeAt = 0;

  protected override transmit(p: Packet): void {
    const { quality: q, dice: d, ns: { kernel } } = this;
    this.sent++;
    const now = kernel.now();
    const frame = p.view().slice();
    if (this.watch?.(frame)) return void this.lost++;
    this.freeAt = Math.max(this.freeAt, now);
    // Without neighbours there is no network, and ARP has no checksum of its own. So it is spared.
    const asks = frame[13] === 6 || (frame[13] === 0xdd && frame[20] === 58);
    if ((d() < q.loss && !asks) || ((this.freeAt - now) / 1e9) * q.rate > q.queue) return void this.lost++;
    this.freeAt += (frame.length / q.rate) * 1e9;
    if (q.marks && !asks && ((this.freeAt - now) / 1e9) * q.rate > q.queue / 3) mark(frame);
    if (d() < q.damage && !asks) frame[14 + Math.floor(d() * (frame.length - 14))]! ^= 1 << Math.floor(d() * 8);
    for (let n = d() < q.duplicate ? 2 : 1; n > 0; n--) {
      const at = this.freeAt + (q.delay + d() * q.jitter) * 1e9;
      kernel.addTimer(at, () => this.other?.up && this.other.receive(new Packet(frame.slice())));
    }
  }
}

/** Congestion experienced, RFC 3168, if both ends of the connection want to know. */
function mark(frame: Uint8Array): void {
  const v4 = frame[12] === 8 && frame[13] === 0;
  const at = 15;
  const shift = v4 ? 0 : 4;
  if (((frame[at]! >> shift) & 3) === 0) return;
  frame[at]! |= 3 << shift;
  if (!v4) return;
  frame[24] = frame[25] = 0;
  const sum = checksum(frame, 14, 14 + (frame[14]! & 15) * 4);
  frame[24] = sum >> 8;
  frame[25] = sum & 255;
}

/** Join two namespaces. They get 10.9.0.1 and fd09::1 on one side, .2 on the other. */
export function cable(a: NetNamespace, b: NetNamespace, quality: Quality, d: Dice = Math.random, mtu = 1500): [BadLink, BadLink] {
  const ends = [a, b].map((ns, i) => {
    const dev = new BadLink(ns, 'eth0');
    dev.address = new Uint8Array([2, 0, 0, 0, 0, i + 1]);
    dev.quality = quality;
    dev.dice = d;
    dev.mtu = mtu;
    ns.addDevice(dev);
    return dev;
  });
  ends[0]!.other = ends[1]!;
  ends[1]!.other = ends[0]!;
  ends.forEach((dev, i) => {
    dev.ns.setUp(dev, true);
    dev.ns.addresses.add4(dev, makeAddress(dev.ns, parseIp(`10.9.0.${i + 1}`)!, 24));
    if (mtu >= 1280) dev.ns.addresses.add6(dev, makeAddress(dev.ns, parseIp(`fd09::${i + 1}`)!, 64, { flags: 2 }));
  });
  return ends as [BadLink, BadLink];
}
