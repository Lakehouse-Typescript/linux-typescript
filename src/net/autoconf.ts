/** Addresses that a host makes itself from what routers say: RFC 4862 5.5, and the temporary ones of RFC 8981. */
import { ANY6, interfaceId } from './addr.ts';
import type { Ip6 } from './addr.ts';
import { FROM_ROUTER, makeAddress } from './addresses.ts';
import { get16, get32 } from './checksum.ts';
import { fromBytes } from '../lib/bytes.ts';
import type { ByteString } from '../lib/bytes.ts';
import { IFA_F_DEPRECATED, IFA_F_MANAGETEMPADDR, IFA_F_STABLE_PRIVACY, IFA_F_TEMPORARY, IFA_F_TENTATIVE } from './device.ts';
import type { Address, NetDevice } from './device.ts';
import type { NetNamespace } from './namespace.ts';
import { LazyTimer } from './timer.ts';

const FOREVER = 0xffffffff;
const SECOND = 1e9;
/** Nobody can take away an address at once by claiming that it ends, RFC 4862 5.5.3 (e). */
const TWO_HOURS = 7200 * SECOND;

/** A temporary address. */
interface Temporary {
  address: Address;
  /** How many before it turned out to be taken. */
  attempt: number;
  /** When the next one has to be made. Null when it is there. */
  next: LazyTimer | null;
}

export class Autoconf {
  private readonly ns: NetNamespace;
  private readonly temporary = new WeakMap<Address, Temporary[]>();
  private readonly parents = new WeakMap<Address, Address>();
  /** Addresses whose second half somebody chose. */
  private readonly fromToken = new WeakSet<Address>();
  /** How much earlier each device changes its temporary addresses than others do, in whole seconds. */
  private readonly shift = new WeakMap<NetDevice, number>();

  constructor(ns: NetNamespace) {
    this.ns = ns;
  }
  private after(seconds: number): number {
    return seconds === FOREVER ? Infinity : this.ns.kernel.now() + seconds * SECOND;
  }

  /** The second half of our addresses in a network. */
  private ownPart(dev: NetDevice, net: Ip6): ByteString | null {
    if (dev.token6 !== ANY6) return dev.token6.slice(8);
    return stable(dev) ? this.ns.addresses.interfacePart(dev, net) : interfaceId(dev.address);
  }

  /** A router says that hosts may have addresses in a network. */
  choose(dev: NetDevice, net: Ip6, valid: number, preferred: number): void {
    const { addresses } = this.ns;
    const own = this.ownPart(dev, net.slice(0, 8));
    if (own === null) return;
    const ip = net.slice(0, 8) + own;
    const old = dev.address6(ip);
    if (old) return this.renew(dev, old, valid, preferred);
    const most = dev.conf6.max_addresses;
    if (valid === 0 || (most > 0 && dev.addresses6.length >= most)) return;
    const flags = IFA_F_MANAGETEMPADDR | (dev.token6 === ANY6 && stable(dev) ? IFA_F_STABLE_PRIVACY : 0);
    const a = makeAddress(this.ns, ip, 64, { origin: FROM_ROUTER, flags, validUntil: this.after(valid), preferredUntil: this.after(preferred) });
    if (dev.token6 !== ANY6) this.fromToken.add(a);
    addresses.add6(dev, a, { quiet: true, routed: false });
    if (a.flags & IFA_F_DEPRECATED) this.ns.announcer?.address(dev, a, false);
  }

  private renew(dev: NetDevice, a: Address, valid: number, preferred: number): void {
    const { addresses, kernel, announcer } = this.ns;
    const now = kernel.now();
    const left = a.validUntil - now;
    let until = this.after(valid);
    if (!dev.conf6.ra_honor_pio_life && until - now <= TWO_HOURS && until - now <= left) until = now + Math.min(left, TWO_HOURS);
    a.validUntil = until;
    a.preferredUntil = Math.min(this.after(preferred), until);
    a.updated = now;
    a.flags &= ~IFA_F_DEPRECATED;
    if (!(a.flags & IFA_F_TENTATIVE)) announcer?.address(dev, a, false);
    this.follow(dev, a);
    addresses.expire(dev, a);
  }

  /** The device gets another token, so the addresses that were made with the old one go. */
  renumber(dev: NetDevice): void {
    for (const a of dev.addresses6) {
      if (!this.fromToken.has(a)) continue;
      a.validUntil = a.preferredUntil = this.ns.kernel.now();
      this.ns.addresses.expire(dev, a);
    }
  }

  // ---- temporary addresses

  /** Bring the temporary addresses that belong to another one up to date, and make the first one. */
  follow(dev: NetDevice, parent: Address): void {
    if (!(parent.flags & IFA_F_MANAGETEMPADDR)) return this.end(dev, parent);
    const { addresses, announcer, kernel } = this.ns;
    const list = this.temporary.get(parent) ?? [];
    for (const { address: a } of list) {
      Object.assign(a, this.life(dev, parent, a.created), { updated: kernel.now() });
      a.flags &= ~IFA_F_DEPRECATED;
      if (!(a.flags & IFA_F_TENTATIVE)) announcer?.address(dev, a, false);
      addresses.expire(dev, a);
    }
    for (const t of list.slice()) this.succeed(dev, t);
    if (list.length === 0) this.make(dev, parent, 0);
  }
  /** The address is gone, and so are those that belong to it. */
  end(dev: NetDevice, parent: Address): void {
    for (const { address } of [...(this.temporary.get(parent) ?? [])]) if (dev.addresses6.includes(address)) this.ns.addresses.remove6(dev, address);
    this.temporary.delete(parent);
  }
  /** One of them is gone. */
  ended(a: Address): void {
    const parent = this.parents.get(a);
    const list = parent && this.temporary.get(parent);
    const at = list ? list.findIndex((t) => t.address === a) : -1;
    if (at >= 0) list!.splice(at, 1)[0]!.next?.stop();
  }

  /** Seconds that a new address needs before it can take over. */
  private advance(dev: NetDevice): number {
    const { conf6: conf, neigh6 } = dev;
    return conf.regen_min_advance + conf.regen_max_retry * conf.dad_transmits * (neigh6.retrans_time_ms / 1000);
  }
  /** Until when a temporary address that began at some time is good, RFC 8981 3.4. */
  private life(dev: NetDevice, parent: Address, since: number): { validUntil: number; preferredUntil: number } {
    const { conf6: conf } = dev;
    const advance = this.advance(dev);
    const preferred = Math.max(conf.temp_prefered_lft, advance + 1);
    const room = Math.min(conf.max_desync_factor, preferred - advance);
    let shift = this.shift.get(dev);
    if (shift === undefined || shift > room) this.shift.set(dev, (shift = Math.floor(Math.max(0, room) * (get16(this.ns.kernel.random(2), 0) / 65536))));
    const validUntil = Math.min(parent.validUntil, since + conf.temp_valid_lft * SECOND);
    return { validUntil, preferredUntil: Math.min(parent.preferredUntil, since + (preferred - shift) * SECOND, validUntil) };
  }

  /** Returns whether there is a new one. */
  private make(dev: NetDevice, parent: Address, attempt: number): boolean {
    const { kernel, addresses } = this.ns;
    const { conf6: conf } = dev;
    if (conf.use_tempaddr <= 0) return false;
    if (attempt >= conf.regen_max_retry) {
      conf.use_tempaddr = -1;
      kernel.log(6, 'IPv6: ipv6_create_tempaddr: regeneration time exceeded - disabled temporary address support');
      return false;
    }
    const now = kernel.now();
    const life = this.life(dev, parent, now);
    // It would end before the next one is ready.
    if (life.preferredUntil - now <= this.advance(dev) * SECOND) return false;
    let ip: Ip6;
    do ip = (parent.ip as Ip6).slice(0, 8) + fromBytes(kernel.random(8));
    while (reserved(ip) || dev.address6(ip));
    const a = makeAddress(this.ns, ip, 64, { flags: IFA_F_TEMPORARY, ...life });
    const t: Temporary = { address: a, attempt, next: null };
    t.next = new LazyTimer(kernel, () => {
      // Not before this one turned out to be free.
      if (!(a.flags & IFA_F_TENTATIVE) && dev.addresses6.includes(a) && this.make(dev, parent, 0)) t.next = null;
    });
    this.parents.set(a, parent);
    this.temporary.set(parent, [t, ...(this.temporary.get(parent) ?? [])]);
    addresses.add6(dev, a, { quiet: true, routed: false });
    this.succeed(dev, t);
    return true;
  }
  /** Nobody else has the address. */
  ready(dev: NetDevice, a: Address): void {
    const parent = this.parents.get(a);
    const t = parent && this.temporary.get(parent)?.find((o) => o.address === a);
    if (t) this.succeed(dev, t);
  }
  /** Have the next one ready before this one gets old. */
  private succeed(dev: NetDevice, t: Temporary): void {
    if (t.address.preferredUntil !== Infinity) t.next?.set(t.address.preferredUntil - this.advance(dev) * SECOND);
  }
  /** Somebody else has the address. Returns false when it is none of the temporary ones. */
  taken(dev: NetDevice, a: Address): boolean {
    const parent = this.parents.get(a);
    if (!parent) return false;
    const attempt = this.temporary.get(parent)?.find((t) => t.address === a)?.attempt ?? 0;
    this.ns.addresses.remove6(dev, a);
    this.make(dev, parent, attempt + 1);
    return true;
  }
}

/** Addresses that say nothing about the device, RFC 7217. */
const stable = (dev: NetDevice): boolean => dev.conf6.addr_gen_mode >= 2;

/** Second halves with a meaning of their own, RFC 5453. */
function reserved(ip: Ip6): boolean {
  const b = Uint8Array.from(ip.slice(8), (c) => c.charCodeAt(0));
  const [high, low] = [get32(b, 0), get32(b, 4)];
  return (high === 0 && low === 0) || (high === 0x02005eff && low >>> 24 === 0xfe) || (high === 0xfdffffff && low >= 0xffffff80);
}
