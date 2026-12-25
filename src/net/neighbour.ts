/** Finding the hardware address of a neighbour: the states of RFC 4861 7.3, for ARP and IPv6 alike. */
import type { Timer } from '../kernel/services.ts';
import { isMulticast, multicastMac } from './addr.ts';
import type { Ip } from './addr.ts';
import { QUEUED_PACKET } from './conf.ts';
import type { NeighbourConf } from './conf.ts';
import { AF_INET, IFF_LOOPBACK, IFF_POINTOPOINT } from './constants.ts';
import type { NetDevice } from './device.ts';
import { RTN_BROADCAST, RTN_LOCAL, RTN_UNICAST } from './fib.ts';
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
/** States in which nobody doubts it. */
const CONNECTED = NUD_PERMANENT | NUD_NOARP | NUD_REACHABLE;

/** In `flags`: it said that it is a router. */
export const NTF_ROUTER = 0x80;

const MS = 1e6;
const SECOND = 1e9;
/** What `locktime` counts in. */
const TICK = 10 * MS;

export class Neighbour {
  readonly table: NeighbourTable;
  readonly dev: NetDevice;
  readonly ip: Ip;
  /** RTN_*, what the address was when this entry came into being. */
  readonly type: number;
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

  constructor(table: NeighbourTable, dev: NetDevice, ip: Ip, type: number) {
    this.table = table;
    this.dev = dev;
    this.ip = ip;
    this.type = type;
    this.updated = this.used = table.ns.kernel.now();
    // Nobody has heard of it so far.
    this.confirmed = this.updated - this.conf.base_reachable_time_ms * MS * 2;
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

  /** Someone heard from the neighbour, for instance TCP got an acknowledgement of new data. While we wait to ask it, that saves the question. */
  confirm(): void {
    this.confirmed = this.table.ns.kernel.now();
    if (this.state === NUD_PROBE) this.enter(NUD_REACHABLE);
  }

  enter(state: number): void {
    if (state === this.state) return;
    const fresh = this.state === NUD_NONE;
    this.state = state;
    this.updated = this.table.ns.kernel.now();
    this.timer?.cancel();
    this.timer = null;
    if (state & CONNECTED) this.confirmed = this.updated;
    if (state === NUD_DELAY) this.after(this.conf.delay_first_probe_time * SECOND);
    if (state === NUD_PROBE) {
      this.probes = 0;
      this.after(0);
    }
    if (state === NUD_REACHABLE || (state === NUD_FAILED && !fresh)) this.table.ns.neighbourChanged(this, false);
  }

  private after(ns: number): void {
    const { kernel } = this.table.ns;
    this.timer = kernel.addTimer(kernel.now() + ns, () => {
      this.timer = null;
      this.expired();
    });
  }

  private expired(): void {
    if (this.state === NUD_DELAY) {
      if (this.table.ns.kernel.now() <= this.confirmed + this.conf.delay_first_probe_time * SECOND) return this.enter(NUD_REACHABLE);
      if (this.probesAllowed(NUD_PROBE) > 0) {
        this.enter(NUD_PROBE);
        this.table.ns.neighbourChanged(this, false);
        return;
      }
    }
    if ((this.state & (NUD_DELAY | NUD_PROBE | NUD_INCOMPLETE)) === 0) return;
    if (this.probes < this.probesAllowed(this.state)) this.probe();
    else this.giveUp();
  }
  private probesAllowed(state: number): number {
    const { conf } = this;
    if (state === NUD_INCOMPLETE) return conf.ucast_solicit + conf.mcast_solicit;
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
    // Another router may do.
    if (this.flags & NTF_ROUTER) this.table.ns.routes.changed();
    const { waiting } = this;
    this.waiting = [];
    for (const p of waiting) this.table.unreachable(p);
  }

  /** Whether one more address would only make the entry flip, because it changed a moment ago. */
  settled(mac: Uint8Array): boolean {
    if ((this.current() & NUD_VALID) === 0 || this.mac === null || this.mac.every((b, i) => b === mac[i])) return false;
    return this.table.ns.kernel.now() <= this.updated + this.conf.locktime * TICK;
  }
  /** A packet tells the address of this neighbour, and maybe whether it is a router. What somebody wrote down stays. */
  hear(mac: Uint8Array, state: number, override = true, router: boolean | null = null): void {
    if (this.state & (NUD_PERMANENT | NUD_NOARP)) return;
    const { flags } = this;
    if (router !== null) this.flags = router ? flags | NTF_ROUTER : flags & ~NTF_ROUTER;
    const news = this.flags !== flags;
    const same = this.mac?.every((b, i) => b === mac[i]) ?? false;
    if (!same || state !== NUD_STALE || (this.current() & (NUD_REACHABLE | NUD_DELAY | NUD_PROBE)) === 0) this.learn(mac, state, override, news ? 'yes' : 'maybe');
    else if (news) this.table.ns.neighbourChanged(this, false);
  }
  /** Somebody writes the entry down. Others hear of it when that changes something. */
  assign(mac: Uint8Array | null, state: number, flags: number): void {
    const { state: old, mac: known } = this;
    const other = flags !== this.flags || (mac !== null && (known === null || mac.some((b, i) => b !== known[i])));
    this.flags = flags;
    if (state & NUD_VALID) {
      this.learn(mac ?? known ?? new Uint8Array(this.dev.address.length), state);
      // We were not asked to wait, but to find out.
      if (state === NUD_DELAY && old !== state) {
        this.timer?.cancel();
        this.after(0);
      }
      // Reaching the neighbour is told by the state change itself.
      if (state === old ? other : state !== NUD_REACHABLE) this.table.ns.neighbourChanged(this, false);
      return;
    }
    this.timer?.cancel();
    this.timer = null;
    if (state === old) return;
    this.state = state;
    this.table.ns.routes.changed();
    if (old & NUD_VALID) this.table.ns.neighbourChanged(this, false);
  }
  /** `news`: whether others have to hear of it. Maybe means that they do when it changes something. */
  learn(mac: Uint8Array, state: number, override = true, news: 'no' | 'maybe' | 'yes' = 'no'): void {
    const known = this.mac !== null && (this.current() & NUD_VALID) !== 0;
    const same = known && this.mac!.every((b, i) => b === mac[i]);
    const before = this.state;
    const tell = (): void => {
      if (news === 'no' || (news === 'maybe' && same && this.state === before)) return;
      // Reaching the neighbour was told already.
      if (this.state !== NUD_REACHABLE || this.state === before) this.table.ns.neighbourChanged(this, false);
    };
    if (known && !same && !override) {
      if (this.state === NUD_REACHABLE) this.enter(NUD_STALE);
      if (this.state !== before || news === 'yes') tell();
      return;
    }
    this.mac = mac.slice();
    // Nobody confirmed this one yet.
    if (!same && !(state & CONNECTED)) this.confirmed = this.table.ns.kernel.now() - this.conf.base_reachable_time_ms * MS * 2;
    if (this.state === state) {
      this.updated = this.table.ns.kernel.now();
      if (state & CONNECTED) this.confirmed = this.updated;
    } else this.enter(state);
    this.table.ns.routes.changed();
    tell();
    const { waiting } = this;
    this.waiting = [];
    for (const p of waiting) this.output(p);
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
    if (this.conf.mcast_solicit === 0) {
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
    // As if we had asked it directly before.
    this.probes = this.conf.ucast_solicit;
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
  private size = 0;
  /** Addresses that we answer for on behalf of others (`ip neigh add proxy`), on one device or on all. */
  readonly proxies: Proxy[] = [];
  /** Hears of the devices on which we begin and stop to answer for an address. */
  readonly proxied: (dev: NetDevice, ip: Ip, gone: boolean) => void;

  constructor(ns: NetNamespace, family: number, solicit: (n: Neighbour) => void, unreachable: (p: Packet) => void, proxied: (dev: NetDevice, ip: Ip, gone: boolean) => void = () => {}) {
    this.ns = ns;
    this.family = family;
    this.conf = family === AF_INET ? ns.stack.neigh4 : ns.stack.neigh6;
    this.solicit = solicit;
    this.unreachable = unreachable;
    this.proxied = proxied;
  }

  /** Behind the loopback device and at the end of a line there is just one IPv4 neighbour, whatever its address. */
  private key(dev: NetDevice, ip: Ip): Ip {
    return typeof ip === 'number' && (dev.flags & (IFF_LOOPBACK | IFF_POINTOPOINT)) !== 0 ? 0 : ip;
  }
  find(dev: NetDevice, ip: Ip): Neighbour | undefined {
    return this.byDevice.get(dev)?.get(this.key(dev, ip));
  }
  /** The same for programs, who have to name what is in the table. On some links all hosts share one entry. */
  named(dev: NetDevice, ip: Ip): Neighbour | undefined {
    return this.byDevice.get(dev)?.get(ip);
  }
  get(dev: NetDevice, ip: Ip): Neighbour {
    let map = this.byDevice.get(dev);
    if (!map) this.byDevice.set(dev, (map = new Map()));
    ip = this.key(dev, ip);
    let n = map.get(ip);
    if (!n) {
      if (this.size >= this.conf.gc_thresh3) this.collect();
      const { routes } = this.ns;
      let type = routes.addressType(ip);
      if (type !== RTN_LOCAL && typeof ip === 'string' && !isMulticast(ip)) type = RTN_UNICAST;
      map.set(ip, (n = new Neighbour(this, dev, ip, type)));
      this.size++;
      const mac = this.given(dev, ip, type);
      if (mac) {
        n.mac = mac.slice();
        n.state = NUD_NOARP;
      }
    }
    return n;
  }
  /** The hardware address where nobody has to be asked: it follows from the network address or does not matter. */
  private given(dev: NetDevice, ip: Ip, type: number): Uint8Array | null {
    const line = (dev.flags & IFF_POINTOPOINT) !== 0;
    if (isMulticast(ip) && dev.framed && !line) return multicastMac(ip);
    if (!dev.resolves || line) return dev.address;
    return type === RTN_BROADCAST ? dev.broadcast : null;
  }

  /** Send a packet to the next hop. */
  output(p: Packet, dev: NetDevice, hop: Ip): void {
    const n = this.find(dev, hop) ?? this.get(dev, hop);
    if (n.state === NUD_NOARP) n.emit(p);
    else n.output(p);
  }

  /** Somebody wants the entry to go. Others hear first that it is of no use. */
  delete(n: Neighbour): void {
    const { updated } = n;
    n.enter(NUD_FAILED);
    n.updated = updated;
    this.remove(n);
  }
  remove(n: Neighbour): void {
    n.forget();
    this.lose(n);
    this.ns.neighbourChanged(n, true);
  }
  private lose(n: Neighbour): void {
    if (this.byDevice.get(n.dev)?.delete(n.ip)) this.size--;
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
      for (const p of this.proxies.filter((o) => o.dev === dev)) this.dropProxy(p);
    }
  }
  addProxy(p: Proxy): void {
    this.proxies.unshift(p);
    if (p.dev) this.proxied(p.dev, p.ip, false);
  }
  dropProxy(p: Proxy): void {
    this.proxies.splice(this.proxies.indexOf(p), 1);
    if (p.dev) this.proxied(p.dev, p.ip, true);
  }
  *all(): Generator<Neighbour> {
    for (const map of [...this.byDevice.values()]) yield* [...map.values()];
  }
  /** The table is full: drop what was not used for 5 seconds, or else the oldest quarter. */
  private collect(): void {
    const loose = [...this.all()].filter((n) => (n.state & (NUD_PERMANENT | NUD_INCOMPLETE)) === 0);
    const old = this.ns.kernel.now() - 5 * SECOND;
    for (const n of loose) if (n.used < old) this.remove(n);
    if (this.size >= this.conf.gc_thresh3) for (const n of loose.slice(0, this.conf.gc_thresh3 >> 2)) if (this.find(n.dev, n.ip) === n) this.remove(n);
  }
  clear(): void {
    for (const map of this.byDevice.values()) for (const n of map.values()) n.forget();
    this.byDevice.clear();
    this.size = 0;
  }
}
