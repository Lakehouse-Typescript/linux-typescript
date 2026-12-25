/** What routers told us about the way to single destinations: path MTUs, RFC 1191 and RFC 8201, and better gateways, RFC 1122 3.2.2.2. */
import type { Ip } from './addr.ts';
import type { NetDevice } from './device.ts';
import { SWEEP } from './fib.ts';
import type { Route } from './fib.ts';
import type { NetNamespace } from './namespace.ts';
import type { Path } from './routing.ts';
import { LazyTimer } from './timer.ts';

export interface Lesson {
  dst: Ip;
  /** It is about the way along this route. With another one it means nothing. */
  route: Route | null;
  dev: NetDevice;
  /** 0 when we do not know. */
  mtu: number;
  /** The router wanted less than we are ready to use, so it has to be allowed to fragment. */
  locked: boolean;
  gateway: Ip | null;
  until: number;
}

/** The least that every IPv6 link can carry. */
export const PATH_MTU_MIN6 = 1280;
const REDIRECT_LIFE = 300e9;
const MOST = 2048;

export class Lessons {
  private readonly ns: NetNamespace;
  private readonly known = new Map<Ip, Lesson>();
  private readonly timer: LazyTimer;

  constructor(ns: NetNamespace) {
    this.ns = ns;
    this.timer = new LazyTimer(ns.kernel, () => this.expire());
  }

  about(dst: Ip, route: Route | null): Lesson | null {
    if (this.known.size === 0) return null;
    const l = this.known.get(dst);
    return l && l.route === route && l.until > this.ns.kernel.now() ? l : null;
  }
  all(): IterableIterator<Lesson> {
    return this.known.values();
  }

  /** A router could not send a packet of ours on, because it only has room for `mtu`. 0 when it did not say. */
  tooBig(path: Path, mtu: number): void {
    const { sysctl } = this.ns;
    const v4 = typeof path.dst === 'number';
    const least = v4 ? sysctl.min_pmtu : PATH_MTU_MIN6;
    // It never grows before it is forgotten.
    const before = this.about(path.dst, path.route);
    if (path.mayFragment || path.mtu < mtu) return;
    const l = this.note(path, before);
    l.locked = v4 && mtu < least;
    l.mtu = Math.max(mtu, least);
    if (mtu < least) l.mtu = Math.min(l.mtu, path.mtu);
    this.remember(l, sysctl.mtu_expires * 1e9);
  }
  redirect(path: Path, gateway: Ip): void {
    const l = this.note(path, this.about(path.dst, path.route));
    l.gateway = gateway;
    if (typeof path.dst === 'number') return this.remember(l, REDIRECT_LIFE);
    // It goes when old routes are cleared away, though not the first time.
    const now = this.ns.kernel.now();
    this.remember(l, Math.max(l.until, Math.ceil(now / SWEEP + 1) * SWEEP) - now);
  }
  private note(path: Path, before: Lesson | null): Lesson {
    return before ?? { dst: path.dst, route: path.route, dev: path.dev, mtu: 0, locked: false, gateway: null, until: 0 };
  }
  private remember(l: Lesson, time: number): void {
    // Anybody can make us talk to many destinations.
    if (this.known.size >= MOST) for (const dst of [...this.known.keys()].slice(0, MOST / 4)) this.known.delete(dst);
    l.until = this.ns.kernel.now() + time;
    this.known.set(l.dst, l);
    this.timer.set(Math.min(this.timer.deadline, l.until));
    this.ns.routes.changed();
  }

  /** Returns whether there was something to forget. */
  forget(dst: Ip): boolean {
    if (!this.known.delete(dst)) return false;
    this.ns.routes.changed();
    return true;
  }
  forgetAll(): void {
    this.known.clear();
    this.ns.routes.changed();
  }
  stop(): void {
    this.known.clear();
    this.timer.stop();
  }
  private expire(): void {
    const now = this.ns.kernel.now();
    let next = Infinity;
    for (const l of this.known.values()) {
      if (l.until <= now) this.known.delete(l.dst);
      else next = Math.min(next, l.until);
    }
    if (next !== Infinity) this.timer.set(next);
    this.ns.routes.changed();
  }
}
