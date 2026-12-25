/** Groups of packet sockets that share the traffic, PACKET_FANOUT in packet(7). */
import { EALREADY, EINVAL, ENOSPC, fail } from '../kernel/errno.ts';
import { contextOf } from './filter.ts';
import type { PacketProgram } from './filter.ts';
import type { NetDevice } from './device.ts';
import type { Packet } from './packet.ts';
import type { PacketSocket } from './packet-socket.ts';

const HASH = 0;
const BALANCE = 1;
const ROLLOVER = 3;
const RANDOM = 4;
export const FANOUT_CLASSIC = 6;
export const FANOUT_BPF = 7;
const FLAG_ROLLOVER = 0x1000;
const FLAG_UNIQUE = 0x2000;
const FLAG_IGNORE_OUTGOING = 0x4000;
const FLAG_DEFRAGMENT = 0x8000;
const USUAL_MEMBERS = 256;
const MOST_MEMBERS = 65536;

/** Equal for both directions of a connection. */
export function flowHash(p: Packet): number {
  const mix = (h: number, v: number): number => Math.imul(h ^ v, 0x9e3779b1) ^ (h >>> 15);
  const { buf } = p;
  let a = 0;
  let b = 0;
  let at = p.net;
  const v4 = p.protocol === 0x800;
  if ((v4 || p.protocol === 0x86dd) && p.end - at >= (v4 ? 20 : 40)) {
    const n = v4 ? 4 : 16;
    const src = at + (v4 ? 12 : 8);
    for (let i = 0; i < n; i++) {
      a = mix(a, buf[src + i]!);
      b = mix(b, buf[src + n + i]!);
    }
    const protocol = buf[at + (v4 ? 9 : 6)]!;
    const whole = !v4 || !((buf[at + 6]! & 0x3f) | buf[at + 7]!);
    at += v4 ? (buf[at]! & 15) * 4 : 40;
    if ((protocol === 6 || protocol === 17) && whole && p.end - at >= 4) {
      a = mix(a, (buf[at]! << 8) | buf[at + 1]!);
      b = mix(b, (buf[at + 2]! << 8) | buf[at + 3]!);
    }
    a = mix(a, protocol);
    b = mix(b, protocol);
  }
  return mix(Math.imul(a, b) >>> 0, (a + b) | 0) >>> 0;
}

export class Fanout {
  readonly id: number;
  readonly mode: number;
  readonly flags: number;
  readonly protocol: number;
  readonly dev: NetDevice | null;
  readonly most: number;
  readonly members: PacketSocket[] = [];
  /** PACKET_FANOUT_DATA. */
  program: PacketProgram | null = null;
  private turn = 0;

  constructor(id: number, mode: number, flags: number, protocol: number, dev: NetDevice | null, most: number) {
    this.id = id;
    this.mode = mode;
    this.flags = flags;
    this.protocol = protocol;
    this.dev = dev;
    this.most = most;
  }
  /** What getsockopt shows. */
  get value(): number {
    return (this.id | ((this.mode | this.flags) << 16)) >>> 0;
  }

  static join(groups: Map<number, Fanout>, s: PacketSocket, value: number, most = 0): Fanout {
    let id = value & 0xffff;
    const mode = (value >>> 16) & 0xff;
    const flags = (value >>> 16) & 0xff00;
    if (mode > 7 || flags & ~(FLAG_ROLLOVER | FLAG_UNIQUE | FLAG_IGNORE_OUTGOING | FLAG_DEFRAGMENT)) fail(EINVAL);
    if (mode === ROLLOVER && flags & FLAG_ROLLOVER) fail(EINVAL);
    if (most > MOST_MEMBERS) fail(EINVAL);
    if (s.fanout) fail(EALREADY);
    if (s.wanted === 0) fail(EINVAL);
    if (flags & FLAG_UNIQUE) {
      if (id !== 0) fail(EINVAL);
      while (groups.has(id)) if (++id > 0xffff) fail(ENOSPC);
    }
    let g = groups.get(id);
    const kept = flags & ~FLAG_UNIQUE;
    if (!g) groups.set(id, (g = new Fanout(id, mode, kept, s.wanted, s.dev, most || USUAL_MEMBERS)));
    else if (g.mode !== mode || g.flags !== kept || g.protocol !== s.wanted || g.dev !== s.dev || (most !== 0 && g.most !== most)) fail(EINVAL);
    if (g.members.length >= g.most) fail(ENOSPC);
    g.members.push(s);
    return g;
  }
  leave(groups: Map<number, Fanout>, s: PacketSocket): void {
    const i = this.members.indexOf(s);
    if (i >= 0) this.members.splice(i, 1);
    if (this.members.length > 0) return;
    groups.delete(this.id);
    this.program?.drop?.();
  }

  use(program: PacketProgram): void {
    this.program?.drop?.();
    this.program = program;
  }
  private pick(p: Packet): number {
    const n = this.members.length;
    switch (this.mode) {
      case HASH: return flowHash(p) % n;
      case BALANCE: return ++this.turn % n;
      case ROLLOVER: return this.turn % n;
      case RANDOM: return Math.floor(Math.random() * n);
      case FANOUT_CLASSIC:
      case FANOUT_BPF: {
        return this.program ? this.program.run(contextOf(p, 0, p.net)) % n : 0;
      }
      // There is one processor and one queue.
      default: return 0;
    }
  }
  /** The socket that gets a packet. */
  choose(p: Packet): PacketSocket {
    const { members } = this;
    const first = this.pick(p);
    if (this.mode !== ROLLOVER && !(this.flags & FLAG_ROLLOVER)) return members[first]!;
    for (let i = 0; i < members.length; i++) {
      const at = (first + i) % members.length;
      if (members[at]!.crowded) continue;
      if (this.mode === ROLLOVER) this.turn = at;
      return members[at]!;
    }
    return members[first]!;
  }
}
