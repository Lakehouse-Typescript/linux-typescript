/**
 * Which multicast groups this machine wants on which link, and telling routers and switches about it. This is what
 * IGMPv3 (RFC 3376) and MLDv2 (RFC 3810) have in common, with the older versions of both as far as a router needs them.
 */
import { multicastMac } from './addr.ts';
import type { Ip } from './addr.ts';
import { get16 } from './checksum.ts';
import { ARPHRD_ETHER, IFF_LOOPBACK } from './constants.ts';
import type { NetDevice } from './device.ts';
import type { NetNamespace } from './namespace.ts';
import { LazyTimer } from './timer.ts';

/** What one member wants to hear: everyone except `sources`, or only `sources`. */
export interface Wish {
  exclude: boolean;
  sources: ReadonlySet<Ip>;
}
/** A member that takes everything. */
const ANYTHING: Wish = { exclude: true, sources: new Set() };
const NOTHING: Wish = { exclude: false, sources: new Set() };

// Record types.
const IS_INCLUDE = 1;
const IS_EXCLUDE = 2;
const TO_INCLUDE = 3;
const TO_EXCLUDE = 4;
const ALLOW = 5;
const BLOCK = 6;

export interface GroupRecord {
  type: number;
  group: Ip;
  sources: Ip[];
}

/** Something that routers have not heard often enough yet. */
interface Change {
  /** From some to all but some, or back. Otherwise only the lists differ. */
  turned: boolean;
  allow: Set<Ip>;
  block: Set<Ip>;
  left: number;
}

interface Link {
  members: Map<Ip, Wish[]>;
  /** When the first member of a group came. */
  since: Map<Ip, number>;
  /** The wishes of all members of a group put together. */
  wanted: Map<Ip, Wish>;
  changes: Map<Ip, Change>;
  timer: LazyTimer;
  /** Until when an old router sets the version, by version. */
  old: [first: number, second: number];
  /** What the last query of the newest version said about its router. */
  router: Router;
  /** Answers to a query for a group that wait for their random moment. */
  answers: Map<Ip, LazyTimer>;
  answerAll: LazyTimer | null;
}

/** How a router works: how often it says things, the time between its queries, and how long it waits for answers. */
export interface Router {
  robustness: number;
  interval: number;
  patience: number;
}
export interface Query {
  version: number;
  /** Null for all groups. */
  group: Ip | null;
  /** Time to answer, in nanoseconds. */
  time: number;
  /** It only wants to know about these. */
  sources: Ip[];
  /** Null in the older versions, which do not say. */
  router: Router | null;
}

/** Changes that happen together travel together. */
const GATHER = 10e6;
/** Usual time between two queries of a router. */
export const QUERY_INTERVAL = 125e9;

function together(members: Wish[]): Wish {
  const all = members.filter((m) => m.exclude);
  const some = members.filter((m) => !m.exclude);
  const listed = new Set(some.flatMap((m) => [...m.sources]));
  if (all.length === 0) return { exclude: false, sources: listed };
  // Only who bothers everybody can be left out.
  const [first, ...rest] = all;
  return { exclude: true, sources: new Set([...first!.sources].filter((ip) => !listed.has(ip) && rest.every((m) => m.sources.has(ip)))) };
}
const minus = (a: ReadonlySet<Ip>, b: ReadonlySet<Ip>): Ip[] => [...a].filter((ip) => !b.has(ip));

export abstract class Groups {
  protected readonly ns: NetNamespace;
  private readonly links = new Map<NetDevice, Link>();

  constructor(ns: NetNamespace) {
    this.ns = ns;
  }

  /** Groups that nobody outside of this machine has to know about. */
  protected abstract quiet(group: Ip): boolean;
  /** Groups that a device is in as long as it exists. */
  protected inherent(_group: Ip): boolean {
    return false;
  }
  since(dev: NetDevice, group: Ip): number {
    return this.links.get(dev)?.since.get(group) ?? 0;
  }
  /** A report of the current version. */
  protected abstract report(dev: NetDevice, records: GroupRecord[]): void;
  protected abstract oldReport(dev: NetDevice, group: Ip, version: number): void;
  protected abstract oldLeave(dev: NetDevice, group: Ip): void;
  /** Milliseconds within which a change is repeated. */
  protected abstract interval(dev: NetDevice, version: number): number;
  /** How often news are told, in case a packet gets lost. */
  protected abstract get robustness(): number;
  protected abstract forced(dev: NetDevice): number;
  /** What a router waits for answers, added to the time that an old one is remembered. */
  protected abstract readonly patience: number;
  /** The version that groups with lists of sources came with. */
  protected abstract readonly newest: number;

  // ---- members

  join(dev: NetDevice, group: Ip, wish: Wish = ANYTHING): void {
    const { members, since } = this.link(dev);
    const list = members.get(group);
    dev.groups.set(group, (dev.groups.get(group) ?? 0) + 1);
    if (list) list.push(wish);
    else {
      members.set(group, [wish]);
      since.set(group, this.ns.kernel.now());
      if (dev.type === ARPHRD_ETHER) dev.joinMac(multicastMac(group));
    }
    this.changed(dev, group);
    if (!list) this.ns.announcer?.group(dev, group, false);
  }
  leave(dev: NetDevice, group: Ip, wish: Wish = ANYTHING): void {
    const members = this.links.get(dev)?.members;
    const list = members?.get(group);
    const i = list ? list.indexOf(wish) : -1;
    if (!members || !list || i < 0) return;
    list.splice(i, 1);
    if (list.length > 0) dev.groups.set(group, list.length);
    else {
      members.delete(group);
      dev.groups.delete(group);
      if (dev.type === ARPHRD_ETHER) dev.leaveMac(multicastMac(group));
      if (!this.inherent(group)) this.ns.announcer?.group(dev, group, true);
      this.links.get(dev)!.since.delete(group);
    }
    this.changed(dev, group);
  }
  /** The members of a group, or what one of them wants, are not the same as before. */
  changed(dev: NetDevice, group: Ip): void {
    const link = this.link(dev);
    const before = link.wanted.get(group) ?? NOTHING;
    const now = together(link.members.get(group) ?? []);
    if (link.members.has(group)) link.wanted.set(group, now);
    else link.wanted.delete(group);
    if (this.quiet(group) || !this.speaks(dev)) return;
    const allow = now.exclude ? minus(before.sources, now.sources) : minus(now.sources, before.sources);
    const block = now.exclude ? minus(now.sources, before.sources) : minus(before.sources, now.sources);
    const turned = before.exclude !== now.exclude;
    if (!turned && allow.length === 0 && block.length === 0) return;
    const c = link.changes.get(group) ?? { turned: false, allow: new Set(), block: new Set(), left: 0 };
    c.turned ||= turned;
    for (const ip of allow) if (!c.block.delete(ip)) c.allow.add(ip);
    for (const ip of block) if (!c.allow.delete(ip)) c.block.add(ip);
    this.announce(dev, link, group, c);
  }
  private announce(dev: NetDevice, link: Link, group: Ip, c: Change): void {
    c.left = link.router.robustness;
    // The latest news come first.
    link.changes.delete(group);
    link.changes.set(group, c);
    link.timer.set(this.ns.kernel.now() + GATHER);
  }

  // ---- links

  private speaks(dev: NetDevice): boolean {
    return !dev.dead && dev.running && !(dev.flags & IFF_LOOPBACK);
  }
  private link(dev: NetDevice): Link {
    let link = this.links.get(dev);
    if (!link) {
      const timer = new LazyTimer(this.ns.kernel, () => this.tell(dev));
      link = { members: new Map(), since: new Map(), wanted: new Map(), changes: new Map(), timer, old: [0, 0], router: this.usual(), answers: new Map(), answerAll: null };
      this.links.set(dev, link);
    }
    return link;
  }
  /** What to expect of a router before it asked. */
  private usual(): Router {
    return { robustness: this.robustness, interval: QUERY_INTERVAL, patience: this.patience };
  }
  /** Somebody new may be at the other end. */
  linkReady(dev: NetDevice): void {
    const link = this.links.get(dev);
    if (!link || !this.speaks(dev)) return;
    link.router = this.usual();
    link.changes.clear();
    for (const group of [...link.wanted.keys()]) {
      if (!this.quiet(group)) this.announce(dev, link, group, { turned: true, allow: new Set(), block: new Set(), left: 0 });
    }
  }
  /** The device leaves this namespace. */
  forget(dev: NetDevice): void {
    const link = this.links.get(dev);
    if (!link) return;
    link.timer.stop();
    link.answerAll?.stop();
    for (const t of link.answers.values()) t.stop();
    this.links.delete(dev);
  }
  /** The members of every group with sources, for /proc. */
  *filters(): Generator<[dev: NetDevice, group: Ip, members: Wish[]]> {
    for (const [dev, link] of this.links) for (const [group, members] of [...link.members].reverse()) yield [dev, group, members];
  }

  /** Which version to speak on a link. */
  version(dev: NetDevice): number {
    const forced = this.forced(dev);
    if (forced > 0) return forced;
    const now = this.ns.kernel.now();
    const old = this.links.get(dev)?.old.findIndex((until) => until > now) ?? -1;
    return old >= 0 && old + 1 < this.newest ? old + 1 : this.newest;
  }

  // ---- reports

  private tell(dev: NetDevice): void {
    const link = this.links.get(dev);
    if (!link) return;
    if (!this.speaks(dev)) return link.changes.clear();
    const version = this.version(dev);
    const records: GroupRecord[] = [];
    for (const [group, c] of [...link.changes].reverse()) {
      const wanted = link.wanted.get(group);
      if (version < this.newest) {
        if (wanted) this.oldReport(dev, group, version);
        else {
          this.oldLeave(dev, group);
          c.left = 0;
        }
      } else if (c.turned) records.push({ type: wanted?.exclude ? TO_EXCLUDE : TO_INCLUDE, group, sources: [...(wanted?.sources ?? [])] });
      else {
        if (c.allow.size > 0) records.push({ type: ALLOW, group, sources: [...c.allow] });
        if (c.block.size > 0) records.push({ type: BLOCK, group, sources: [...c.block] });
      }
      if (--c.left <= 0) link.changes.delete(group);
    }
    if (records.length > 0) this.report(dev, records);
    if (link.changes.size > 0) link.timer.set(this.soon(this.interval(dev, version) * 1e6));
  }
  /** A random moment within the next `ns` nanoseconds, so that many hosts do not talk at once. */
  private soon(ns: number): number {
    const { kernel } = this.ns;
    return kernel.now() + (get16(kernel.random(2), 0) / 65536) * ns;
  }

  // ---- queries

  /** What the last router that spoke the newest version is like. */
  protected routerOn(dev: NetDevice): Router {
    return this.links.get(dev)?.router ?? this.usual();
  }
  protected asked(dev: NetDevice, { version, group, time: ns, sources, router }: Query): void {
    const link = this.links.get(dev);
    if (!link || !this.speaks(dev)) return;
    if (router !== null) link.router = router;
    else {
      const r = link.router;
      link.old[version - 1] = this.ns.kernel.now() + r.robustness * r.interval + r.patience;
    }
    const speak = this.version(dev);
    if (group === null && speak === this.newest) {
      link.answerAll ??= new LazyTimer(this.ns.kernel, () => this.answer(dev, [...link.wanted.keys()].reverse(), []));
      const at = this.soon(ns);
      if (at < link.answerAll.deadline) link.answerAll.set(at);
      return;
    }
    for (const g of group === null ? link.wanted.keys() : [group]) {
      if (!link.wanted.has(g) || this.quiet(g)) continue;
      const at = this.soon(ns);
      const waiting = link.answers.get(g);
      if (waiting && waiting.deadline <= at) continue;
      waiting?.stop();
      const timer = new LazyTimer(this.ns.kernel, () => {
        link.answers.delete(g);
        this.answer(dev, [g], sources);
      });
      link.answers.set(g, timer);
      timer.set(at);
    }
  }
  private answer(dev: NetDevice, groups: Ip[], asked: Ip[]): void {
    const link = this.links.get(dev);
    if (!link || !this.speaks(dev)) return;
    const version = this.version(dev);
    const records: GroupRecord[] = [];
    for (const group of groups) {
      const wanted = link.wanted.get(group);
      if (!wanted || this.quiet(group)) continue;
      if (version < this.newest) {
        this.oldReport(dev, group, version);
        continue;
      }
      let sources = [...wanted.sources];
      if (!wanted.exclude && asked.length > 0) {
        sources = sources.filter((ip) => asked.includes(ip));
        if (sources.length === 0) continue;
      }
      records.push({ type: wanted.exclude ? IS_EXCLUDE : IS_INCLUDE, group, sources });
    }
    if (records.length > 0) this.report(dev, records);
  }
  /** Another host said that it wants a group. With the old versions one voice is enough. */
  protected overheard(dev: NetDevice, group: Ip): void {
    const link = this.links.get(dev);
    if (!link || this.version(dev) === this.newest) return;
    link.answers.get(group)?.stop();
    link.answers.delete(group);
  }
}
