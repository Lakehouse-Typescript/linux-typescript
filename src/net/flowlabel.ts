/**
 * Flow labels, RFC 6437: 20 bits by which a router tells the packets of a flow
 * without looking for ports. Programs lease labels with IPV6_FLOWLABEL_MGR.
 */
import type { TaskContext } from '../kernel/context.ts';
import { EEXIST, EINVAL, ENOBUFS, ENOENT, ENOPROTOOPT, EPERM, ERANGE, ESRCH, fail } from '../kernel/errno.ts';
import { StructReader, StructWriter } from '../lib/struct.ts';
import { ANY6, isMapped, readIp6, writeIp } from './addr.ts';
import type { Ip, Ip6 } from './addr.ts';
import { SOCK_STREAM } from './constants.ts';
import type { SentHeaders } from './headers6.ts';
import type { InetSocket } from './inet.ts';
import type { NetNamespace } from './namespace.ts';
import { netAdmin } from './sockopt.ts';
import type { OptionInput } from './sockopt.ts';

export const LABEL = 0xfffff;
/** The half of the numbers for labels that nobody leases, once flowlabel_state_ranges is on. */
const STATELESS = 0x80000;
/** struct in6_flowlabel_req. */
const REQUEST = 32;

const GET = 0;
const PUT = 1;
const RENEW = 2;

const EXCLUSIVE = 1;
const PROCESS = 2;
const USER = 3;
const ANYONE = 255;

const CREATE = 1;
const MUST_BE_NEW = 2;
const REFLECT = 4;
const REMOTE = 8;

// Whose packets get the label of the one that they answer, flowlabel_reflect.
export const REFLECT_ESTABLISHED = 1;
export const REFLECT_RESET = 2;
export const REFLECT_ECHO = 4;

/** Seconds. */
const SHORTEST = 6;
const LONGEST_FOR_USERS = 150;
const MOST = 4096;
const MOST_FOR_USERS = 32;

export interface Lease {
  readonly label: number;
  readonly dst: Ip6;
  readonly share: number;
  /** Process or user, depending on `share`. */
  readonly owner: number;
  readonly headers: SentHeaders | null;
  users: number;
  /** Seconds that it stays after its last use. */
  linger: number;
  lastUse: number;
  expires: number;
}

export class FlowLabels {
  private readonly ns: NetNamespace;
  private readonly leases = new Map<number, Lease>();
  private readonly secret: number;

  constructor(ns: NetNamespace) {
    this.ns = ns;
    this.secret = ns.kernel.random(4).reduce((a, x) => (a * 256 + x) >>> 0, 0);
  }

  /** A label for a flow that has none. */
  automatic(src: Ip, dst: Ip, protocol: number, sport: number, dport: number): number {
    let h = this.secret;
    const mix = (v: number): void => void (h = Math.imul(h ^ v, 16777619));
    for (const ip of [src, dst]) for (let i = 0; typeof ip === 'string' && i < 16; i++) mix(ip.charCodeAt(i));
    mix(protocol);
    mix(sport);
    mix(dport);
    return this.shape(h ^ (h >>> 13));
  }
  /** One that says nothing about its flow. */
  random(): number {
    return this.shape(this.ns.kernel.random(4).reduce((a, x) => (a << 8) | x, 0)) || 1;
  }
  shape(v: number): number {
    return (v & LABEL) | (this.ns.sysctl.flowlabel_state_ranges ? STATELESS : 0);
  }
  /** Whether packets without a label get one, see "auto_flowlabels" in ip-sysctl. */
  wantsAutomatic(s: InetSocket | null, forced = true): boolean {
    const { auto_flowlabels: mode } = this.ns.sysctl;
    if (forced && (mode === 0 || mode === 3)) return mode === 3;
    return s?.autoFlowLabel ?? (mode === 1 || mode === 3);
  }

  /** The lease of a label that a program wants to send with. Null when labels are free for everyone. */
  use(s: InetSocket, label: number): Lease | null {
    const lease = s.labels.find((l) => l.label === label);
    if (lease) {
      lease.lastUse = this.ns.kernel.now();
      return lease;
    }
    this.sweep();
    for (const l of this.leases.values()) if (l.share !== ANYONE) return fail(EINVAL);
    return null;
  }
  release(s: InetSocket): void {
    for (const l of s.labels.splice(0)) this.giveBack(l);
  }
  private giveBack(l: Lease): void {
    l.users--;
    l.lastUse = this.ns.kernel.now();
  }
  /** Forget what nobody has used for long enough. */
  private sweep(): void {
    const now = this.ns.kernel.now();
    for (const l of this.leases.values()) if (l.users === 0 && now >= Math.max(l.expires, l.lastUse + l.linger * 1e9)) this.leases.delete(l.label);
  }

  // ---- IPV6_FLOWLABEL_MGR

  manage(task: TaskContext, s: InetSocket, value: OptionInput): void {
    const b = value.bytes();
    const r = new StructReader(b);
    const dst = readIp6(b, 0);
    const label = r.at(16).be32();
    const action = r.at(20).u8();
    const share = r.u8();
    const flags = r.u16();
    const expires = r.u16();
    const linger = r.u16();
    if (flags & REFLECT && action !== RENEW) return this.reflect(s, action);
    switch (action) {
      case PUT: {
        const i = s.labels.findIndex((l) => l.label === label);
        if (i < 0) fail(ESRCH);
        this.giveBack(s.labels.splice(i, 1)[0]!);
        break;
      }
      case RENEW: {
        const l = s.labels.find((x) => x.label === label) ?? fail(ESRCH);
        this.extend(task, s, l, linger, expires);
        break;
      }
      case GET: {
        const l = this.get(task, s, dst, label, share, flags, expires, linger, () => {
          const more = b.length > REQUEST ? s.headersFrom(task, b.subarray(REQUEST)) : null;
          return more?.length ? more : null;
        });
        s.labels.push(l);
        l.users++;
        if (label === 0) value.write(16, new StructWriter(4).be32(l.label).bytes);
        break;
      }
      default:
        fail(EINVAL);
    }
  }
  private get(
    task: TaskContext, s: InetSocket, dst: Ip6, label: number, share: number, flags: number, expires: number, linger: number, headers: () => SentHeaders | null,
  ): Lease {
    if (label & ~LABEL) fail(EINVAL);
    if (label & STATELESS && this.ns.sysctl.flowlabel_state_ranges) fail(ERANGE);
    if (dst === ANY6 || isMapped(dst) || ![EXCLUSIVE, PROCESS, USER, ANYONE].includes(share)) fail(EINVAL);
    const now = this.ns.kernel.now();
    const l: Lease = { label, dst, share, owner: share === PROCESS ? task.pid : share === USER ? task.cred.euid : 0, headers: headers(), users: 0, linger: 0, lastUse: now, expires: now };
    this.extend(task, s, l, linger, expires);
    this.sweep();
    const known = label === 0 ? undefined : this.leases.get(label);
    // One that nobody holds any more is only found by those who would make it.
    if (known && (known.users > 0 || flags & CREATE)) {
      if (flags & MUST_BE_NEW) fail(EEXIST);
      if (known.share !== share || share === EXCLUSIVE || known.owner !== l.owner) fail(EPERM);
      known.linger = Math.max(known.linger, l.linger);
      known.expires = Math.max(known.expires, l.expires);
      return known;
    }
    if (!(flags & CREATE)) fail(ENOENT);
    if (this.leases.size >= MOST || (s.labels.length >= MOST_FOR_USERS && !netAdmin(task, s))) fail(ENOBUFS);
    if (label !== 0) {
      this.leases.set(label, l);
      return l;
    }
    for (;;) {
      const free = this.random();
      if (this.leases.has(free)) continue;
      const own = { ...l, label: free };
      this.leases.set(free, own);
      return own;
    }
  }
  private extend(task: TaskContext, s: InetSocket, l: Lease, linger: number, expires: number): void {
    if ((linger > LONGEST_FOR_USERS || expires > LONGEST_FOR_USERS) && !netAdmin(task, s)) fail(EPERM);
    const now = this.ns.kernel.now();
    l.lastUse = now;
    l.linger = Math.max(l.linger, linger, SHORTEST);
    l.expires = Math.max(l.expires, now + Math.max(expires, l.linger) * 1e9);
  }
  /** Answer with the labels that come in. */
  private reflect(s: InetSocket, action: number): void {
    if (action === GET && this.ns.sysctl.flowlabel_consistency) fail(EPERM);
    if (s.type !== SOCK_STREAM) fail(ENOPROTOOPT);
    if (action === PUT && !s.reflectsLabel) fail(ESRCH);
    if (action !== GET && action !== PUT) fail(EINVAL);
    s.reflectsLabel = action === GET;
    if (action === PUT) s.flowLabel = 0;
  }

  /** What the socket sends with, or with REMOTE what came from its peer. */
  describe(s: InetSocket, length: number, input: OptionInput): Uint8Array {
    if (length < REQUEST) fail(EINVAL);
    const r = new StructReader(input.bytes(REQUEST));
    if (r.at(20).u8() !== GET) fail(EINVAL);
    const flags = r.at(22).u16();
    const w = new StructWriter(REQUEST);
    if (flags & REMOTE) return w.at(16).be32(s.peerLabel).bytes;
    if (s.reflectsLabel) return w.at(16).be32(s.flowLabel).at(22).u16(REFLECT).bytes;
    const l = s.labels.find((x) => x.label === s.flowLabel) ?? fail(ENOENT);
    writeIp(w.bytes, 0, l.dst);
    return w.at(16).be32(l.label).u8(0).u8(l.share).u16(0).u16(this.left(l)).u16(l.linger).bytes;
  }
  private left(l: Lease): number {
    return Math.max(0, Math.trunc((l.expires - this.ns.kernel.now()) / 1e9));
  }

  /** /proc/net/ip6_flowlabel. */
  table(pidSeen: (pid: number) => number, uidSeen: (uid: number) => number): string {
    this.sweep();
    let out = 'Label S Owner  Users  Linger Expires  Dst                              Opt\n';
    const now = this.ns.kernel.now();
    for (const l of [...this.leases.values()].reverse().sort((a, b) => (a.label & 255) - (b.label & 255))) {
      const owner = l.share === PROCESS ? pidSeen(l.owner) : l.share === USER ? uidSeen(l.owner) : 0;
      const dst = Array.from(l.dst, (c) => c.charCodeAt(0).toString(16).padStart(2, '0')).join('');
      const label = l.label.toString(16).toUpperCase().padStart(5, '0');
      const seconds = String(Math.trunc((l.expires - now) / 1e9));
      out += `${label} ${l.share} ${String(owner).padEnd(6)} ${String(l.users).padEnd(6)} ${String(l.linger).padEnd(6)} ${seconds.padEnd(8)} ${dst} ${String(l.headers?.length ?? 0).padEnd(4)}\n`;
    }
    return out;
  }
}
