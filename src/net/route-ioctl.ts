import type { TaskContext } from '../kernel/context.ts';
import { CAP_NET_ADMIN } from '../kernel/cred.ts';
import { EAFNOSUPPORT, EINVAL, ENODEV, EPERM, ESRCH, fail } from '../kernel/errno.ts';
import type { ByteString } from '../lib/bytes.ts';
import { network, readIp4 } from './addr.ts';
import type { Ip, Ip4 } from './addr.ts';
import { AF_INET } from './constants.ts';
import type { NetDevice } from './device.ts';
import {
  makeRoute, RT_SCOPE_HOST, RT_SCOPE_LINK, RT_SCOPE_UNIVERSE, RT_TABLE_MAIN, RTN_LOCAL, RTN_UNICAST, RTN_UNREACHABLE, RTPROT_BOOT,
} from './fib.ts';
import type { Hop, Route } from './fib.ts';
import type { NetNamespace } from './namespace.ts';
import { prepare } from './netlink/route/routes.ts';

/** struct ifreq: a name and a union. */
export const IFNAMSIZ = 16;

export function admin(task: TaskContext, ns: NetNamespace): void {
  if (!task.capable(CAP_NET_ADMIN, ns.owner)) fail(EPERM);
}

/** "eth0:1" is a label of an address of eth0. */
export const plain = (name: ByteString): ByteString => (name.includes(':') ? name.slice(0, name.indexOf(':')) : name);

export const maskOf = (prefix: number): Ip4 => (prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0);

export function prefixOf(mask: Ip4): number {
  const n = Math.clz32(~mask);
  return maskOf(n) === mask ? n : fail(EINVAL);
}

export const RTF_GATEWAY = 2;

const RTF_HOST = 4;

const RTF_MSS = 0x40;

const RTF_WINDOW = 0x80;

const RTF_IRTT = 0x100;

export const RTF_REJECT = 0x200;

/** struct rtentry, see linux/route.h. */
export function editRoute(task: TaskContext, ns: NetNamespace, add: boolean, arg: number): number {
  admin(task, ns);
  const { mem } = task;
  const b = mem.read(arg, 120).slice();
  const dv = new DataView(b.buffer);
  const flags = dv.getUint16(56, true);
  const metric = dv.getInt16(80, true);
  const name = dv.getBigUint64(88, true);
  const familyAt = (at: number): number => dv.getUint16(at, true);
  if (familyAt(8) !== AF_INET) fail(EAFNOSUPPORT);
  const dst = readIp4(b, 12);
  const gateway = familyAt(24) === AF_INET ? readIp4(b, 28) : 0;
  const mask = flags & RTF_HOST ? 0xffffffff : readIp4(b, 44);
  if (!(flags & RTF_HOST) && familyAt(40) !== AF_INET && (familyAt(40) !== 0 || mask !== 0)) fail(EAFNOSUPPORT);
  const prefix = prefixOf(mask);
  if (network(dst, prefix) !== dst) fail(EINVAL);
  const metrics = new Map<number, number>();
  if (flags & RTF_MSS) metrics.set(8, Math.max(1, dv.getUint32(96, true) - 40));
  if (flags & RTF_WINDOW) metrics.set(3, dv.getUint32(104, true));
  if (flags & RTF_IRTT) metrics.set(4, dv.getUint16(112, true) << 3);
  let dev: NetDevice | null = null;
  let prefsrc: Ip | null = null;
  if (name !== 0n) {
    const label = mem.readString(Number(name), IFNAMSIZ);
    dev = ns.byName(plain(label)) ?? fail(ENODEV);
    if (label.includes(':')) prefsrc = (dev.addresses4.find((a) => a.label === label) ?? fail(ENODEV)).ip;
  }
  if (add && flags & RTF_GATEWAY && gateway === 0) fail(EINVAL);
  const reject = (flags & RTF_REJECT) !== 0;
  const hops: Hop[] | null = reject || (!(flags & RTF_GATEWAY) && !dev) ? null : [{ dev, gateway: flags & RTF_GATEWAY ? gateway : null, weight: 1, flags: 0 }];
  let type = reject ? RTN_UNREACHABLE : RTN_UNICAST;
  let scope = reject ? RT_SCOPE_HOST : flags & RTF_GATEWAY ? RT_SCOPE_UNIVERSE : RT_SCOPE_LINK;
  if (!reject && flags & RTF_GATEWAY && ns.routes.isLocal(gateway)) scope = RT_SCOPE_LINK;
  if (type === RTN_UNICAST && dev === ns.lo && add && flags & RTF_HOST && ns.routes.isLocal(dst)) [type, scope] = [RTN_LOCAL, RT_SCOPE_HOST];
  const r = makeRoute(dst, prefix, RT_TABLE_MAIN, type, {
    protocol: RTPROT_BOOT, scope, priority: metric > 0 ? metric - 1 : 0, prefsrc, metrics: metrics.size > 0 ? metrics : null, hops: hops ?? [],
  });
  const fib = ns.routes.fib(AF_INET);
  if (add) {
    if (!reject && !hops) fail(ENODEV);
    prepare(ns, r, hops);
    fib.add(r, { create: true, exclusive: true, replace: false, append: false });
    ns.routes.changed();
    ns.announcer?.route(r, false);
    return 0;
  }
  dropRoute(ns, (o) => o.prefix === prefix && (metric <= 0 || o.priority === metric - 1) && (reject || o.type !== RTN_UNREACHABLE || !hops)
    && (!(flags & RTF_GATEWAY) || o.hops[0]?.gateway === gateway) && (!dev || o.hops[0]?.dev === dev), dst, prefix);
  return 0;
}

function dropRoute(ns: NetNamespace, fits: (r: Route) => boolean, dst: Ip4, prefix: number): void {
  const table = ns.routes.fib4.table(RT_TABLE_MAIN);
  const r = table.same(dst, prefix).find(fits) ?? fail(ESRCH);
  table.remove(r);
  ns.routes.changed();
  ns.announcer?.route(r, true);
}
