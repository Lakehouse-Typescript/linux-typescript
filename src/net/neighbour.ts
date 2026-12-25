/** Finding the hardware address of a neighbour: the states of RFC 4861 7.3, for ARP and IPv6 alike. */
import type { Timer } from '../kernel/services.ts';
import { isMulticast, multicastMac } from './addr.ts';
import type { Ip } from './addr.ts';
import { QUEUED_PACKET } from './conf.ts';
import type { NeighbourConf } from './conf.ts';
import { AF_INET, IFF_NOARP, IFF_POINTOPOINT } from './constants.ts';
import type { NetDevice } from './device.ts';
import { RTN_BROADCAST } from './fib.ts';
import type { NetNamespace } from './namespace.ts';
import type { Packet } from './packet.ts';

export const NUD_INCOMPLETE = 0x01;
export const NUD_REACHABLE = 0x02;
export const NUD_STALE = 0x04;
export const NUD_DELAY = 0x08;
export const NUD_PROBE = 0x10;
export const NUD_FAILED = 0x20;
export const NUD_NOARP = 0x40;
export const NUD_PERMANENT = 0x80;
export const NUD_NONE = 0;
/** States in which the hardware address can be used. */
export const NUD_VALID = NUD_PERMANENT | NUD_NOARP | NUD_REACHABLE | NUD_PROBE | NUD_STALE | NUD_DELAY;
const NUD_FIXED = NUD_PERMANENT | NUD_NOARP;

const MS = 1e6;
const SECOND = 1e9;

export class Neighbour {
  readonly table: NeighbourTable;
  readonly dev: NetDevice;
  readonly ip: Ip;
  mac: Uint8Array | null = null;
  state = NUD_NONE;
  /** NTF_* flags. */
  flags = 0;
  updated: number;
  confirmed: number;
  used: number;
  probes = 0;
  /** Who set it, NDA_PROTOCOL. */
  origin = 0;
  waiting: Packet[] = [];
  timer: Timer | null = null;

  constructor(table: NeighbourTable, dev: NetDevice, ip: Ip) {
    this.table = table;
    this.dev = dev;
    this.ip = ip;
    this.updated = this.confirmed = this.used = table.ns.kernel.now();
  }

  get conf(): NeighbourConf {
    return this.table.family === AF_INET ? this.dev.neigh4 : this.dev.neigh6;
  }
  /** The state, after taking into account that knowledge gets old. */
  current(): number {
    if (this.state === NUD_REACHABLE && this.table.ns.kernel.now() > this.confirmed + this.conf.base_reachable_time_ms * MS) {
      this.state = NUD_STALE;
      this.updated = this.table.ns.kernel.now();
    }
    return this.state;
  }

  /** Someone heard from the neighbour, for instance TCP got an acknowledgement of new data. */
  confirm(): void {
    this.confirmed = this.table.ns.kernel.now();
    if (this.state === NUD_STALE || this.state === NUD_DELAY || this.state === NUD_PROBE) this.enter(NUD_REACHABLE);
  }

  enter(state: number): void {
    if (state === this.state) return;
    this.state = state;
    this.updated = this.table.ns.kernel.now();
    this.timer?.cancel();
    this.timer = null;
    if (state === NUD_REACHABLE) this.confirmed = this.updated;
    if (state === NUD_DELAY) this.after(this.conf.delay_first_probe_time * SECOND);
    if (state === NUD_PROBE) {
      this.probes = 0;
      this.after(0);
    }
    if (state === NUD_REACHABLE || state === NUD_FAILED) this.table.ns.neighbourChanged(this, false);
  }

  private after(ns: number): void {
    const { kernel } = this.table.ns;
    this.timer = kernel.addTimer(kernel.now() + ns, () => {
      this.timer = null;
      this.expired();
    });
  }

  private expired(): void {
    if (this.state === NUD_DELAY && this.probesAllowed(NUD_PROBE) > 0) {
      this.enter(NUD_PROBE);
      this.table.ns.neighbourChanged(this, false);
      return;
    }
    if ((this.state & (NUD_DELAY | NUD_PROBE | NUD_INCOMPLETE)) === 0) return;
    if (this.probes < this.probesAllowed(this.state)) this.probe();
    else this.giveUp();
  }
  private probesAllowed(state: number): number {
    const { conf } = this;
    if (state === NUD_INCOMPLETE) return conf.mcast_solicit;
    return state === NUD_PROBE ? conf.ucast_solicit + conf.mcast_resolicit : 0;
  }
  /** Where the current probe goes: to the address we know, or null for everybody. */
  get direct(): Uint8Array | null {
    return this.state === NUD_PROBE && this.probes <= this.conf.ucast_solicit ? this.mac : null;
  }

  probe(): void {
    this.probes++;
    this.after(this.conf.retrans_time_ms * MS);
    this.table.solicit(this);
  }

  private giveUp(): void {
    this.enter(NUD_FAILED);
    const { waiting } = this;
    this.waiting = [];
    for (const p of waiting) this.table.unreachable(p);
  }

  /** News about the address of this neighbour. */
  learn(mac: Uint8Array, state: number, override = true): void {
    const known = this.mac !== null && (this.current() & NUD_VALID) !== 0;
    const same = known && this.mac!.every((b, i) => b === mac[i]);
    if (known && !same && !override) {
      if (this.state === NUD_REACHABLE) this.enter(NUD_STALE);
      return;
    }
    if (known && same && state === NUD_STALE && (this.state & (NUD_REACHABLE | NUD_DELAY | NUD_PROBE)) !== 0) return;
    this.mac = mac.slice();
    if (this.state === state) {
      this.updated = this.table.ns.kernel.now();
      if (state === NUD_REACHABLE) this.confirmed = this.updated;
    } else this.enter(state);
    this.table.ns.routes.changed();
    const { waiting } = this;
    this.waiting = [];
    for (const p of waiting) this.emit(p);
  }

  emit(p: Packet): void {
    this.dev.frame(p, p.protocol, this.mac!);
    this.dev.send(p);
  }

  /** Send a packet to this neighbour, or keep it until the address is known. */
  output(p: Packet): void {
    const now = this.table.ns.kernel.now();
    this.used = now;
    const state = this.current();
    if (state & NUD_VALID) {
      if (state === NUD_STALE) this.enter(NUD_DELAY);
      this.emit(p);
      return;
    }
    if (this.probesAllowed(NUD_INCOMPLETE) === 0) {
      // Nobody may ask, so the packet is lost without a word.
      this.state = NUD_FAILED;
      this.updated = now;
      return;
    }
    if (this.waiting.length * QUEUED_PACKET >= this.conf.unres_qlen_bytes) this.waiting.shift();
    this.waiting.push(p);
    if (state === NUD_INCOMPLETE) return;
    this.state = NUD_INCOMPLETE;
    this.updated = now;
    this.probes = 0;
    this.probe();
  }

  forget(): void {
    this.timer?.cancel();
    this.timer = null;
    this.waiting = [];
    this.state = NUD_FAILED;
  }
}

/** The neighbours of one family in one namespace. */
export interface Proxy {
  dev: NetDevice | null;
  ip: Ip;
  flags: number;
}

export class NeighbourTable {
  readonly ns: NetNamespace;
  readonly family: number;
  /** The defaults, which hold the limits. Each device has its own times. */
  readonly conf: NeighbourConf;
  /** Asks the network who has the address. */
  readonly solicit: (n: Neighbour) => void;
  /** Tells the sender of a packet that nobody answered. */
  readonly unreachable: (p: Packet) => void;
  private readonly byDevice = new Map<NetDevice, Map<Ip, Neighbour>>();
  /** Addresses that we answer for on behalf of others (`ip neigh add proxy`), on one device or on all. */
  readonly proxies: Proxy[] = [];

  constructor(ns: NetNamespace, family: number, solicit: (n: Neighbour) => void, unreachable: (p: Packet) => void) {
    this.ns = ns;
    this.family = family;
    this.conf = family === AF_INET ? ns.stack.neigh4 : ns.stack.neigh6;
    this.solicit = solicit;
    this.unreachable = unreachable;
  }

  find(dev: NetDevice, ip: Ip): Neighbour | undefined {
    return this.byDevice.get(dev)?.get(ip);
  }
  get(dev: NetDevice, ip: Ip): Neighbour {
    let map = this.byDevice.get(dev);
    if (!map) this.byDevice.set(dev, (map = new Map()));
    let n = map.get(ip);
    if (!n) {
      if (map.size >= this.conf.gc_thresh3) this.collect(map);
      map.set(ip, (n = new Neighbour(this, dev, ip)));
    }
    return n;
  }
  /** The hardware address follows from the network address or does not matter. */
  fixed(dev: NetDevice, ip: Ip): boolean {
    return !dev.resolves || isMulticast(ip) || (dev.flags & IFF_POINTOPOINT) !== 0;
  }

  /** Send a packet to the next hop. */
  output(p: Packet, dev: NetDevice, hop: Ip): void {
    if (this.fixed(dev, hop)) {
      let mac = dev.address;
      if (isMulticast(hop) && dev.framed && (dev.flags & IFF_NOARP) === 0 && dev.resolves) mac = multicastMac(hop);
      dev.frame(p, p.protocol, mac);
      dev.send(p);
      return;
    }
    let n = this.find(dev, hop);
    if (!n) {
      if (typeof hop === 'number' && this.ns.routes.addressType(hop) === RTN_BROADCAST) {
        dev.frame(p, p.protocol, dev.broadcast);
        dev.send(p);
        return;
      }
      n = this.get(dev, hop);
    }
    n.output(p);
  }

  remove(n: Neighbour): void {
    n.forget();
    this.lose(n);
    this.ns.neighbourChanged(n, true);
  }
  private lose(n: Neighbour): void {
    this.byDevice.get(n.dev)?.delete(n.ip);
    this.ns.routes.changed();
  }
  /**
   * The device lost its carrier (`learned`), has another address (`all`), or is
   * of no more use, so that even the addresses we answered for go (`everything`).
   */
  flush(dev: NetDevice, what: 'learned' | 'all' | 'everything'): void {
    for (const n of [...(this.byDevice.get(dev)?.values() ?? [])]) {
      if (what === 'learned' && n.state & NUD_PERMANENT) continue;
      // Listeners hear what was known until now.
      this.lose(n);
      this.ns.neighbourChanged(n, true);
      n.forget();
    }
    if (what === 'everything') {
      this.byDevice.delete(dev);
      for (let i = this.proxies.length - 1; i >= 0; i--) if (this.proxies[i]!.dev === dev) this.proxies.splice(i, 1);
    }
  }
  *all(): Generator<Neighbour> {
    for (const map of [...this.byDevice.values()]) yield* [...map.values()];
  }
  /** Drop what was not used for a while. */
  private collect(map: Map<Ip, Neighbour>): void {
    const now = this.ns.kernel.now();
    for (const n of [...map.values()]) if (!(n.current() & (NUD_FIXED | NUD_INCOMPLETE)) && n.used < now - n.conf.gc_stale_time * SECOND) this.remove(n);
  }
  clear(): void {
    for (const map of this.byDevice.values()) for (const n of map.values()) n.forget();
    this.byDevice.clear();
  }
}
