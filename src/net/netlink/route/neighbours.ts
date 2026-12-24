/** RTM_NEWNEIGH and friends, see ip-neighbour(8) and, for the addresses that a bridge learned, bridge(8). */
import { EAFNOSUPPORT, EEXIST, EINVAL, ENODEV, ENOENT, EOPNOTSUPP } from '../../../kernel/errno.ts';
import { fromBytes, toBytes } from '../../../lib/bytes.ts';
import { ipBits, macKey } from '../../addr.ts';
import type { Ip } from '../../addr.ts';
import { Bridge } from '../../bridge.ts';
import type { FdbEntry } from '../../bridge.ts';
import { AF_BRIDGE, AF_INET, AF_INET6, AF_UNSPEC } from '../../constants.ts';
import type { NetDevice } from '../../device.ts';
import { NUD_FAILED, NUD_NOARP, NUD_NONE, NUD_PERMANENT, NUD_REACHABLE, NUD_VALID } from '../../neighbour.ts';
import type { Neighbour } from '../../neighbour.ts';
import { refuse, Writer } from '../attributes.ts';
import type { Answer, Reply } from '../socket.ts';
import { NLM_F_CREATE, NLM_F_EXCL, NLM_F_REPLACE } from '../socket.ts';
import { RTM_DELNEIGH, RTM_NEWNEIGH, ticks } from './message.ts';
import type { Handler, Query } from './message.ts';

const NDA = { DST: 1, LLADDR: 2, CACHEINFO: 3, PROBES: 4, VLAN: 5, IFINDEX: 8, MASTER: 9, PROTOCOL: 12, FLAGS_EXT: 15 } as const;
const NTF_USE = 1;
const NTF_SELF = 2;
const NTF_MASTER = 4;
const NTF_PROXY = 8;

function header(w: Writer, family: number, index: number, state: number, flags: number, type: number): void {
  w.b(family).b(0).h(0).w(index).h(state).b(flags).b(type);
}

export function neighbourMessage(n: Neighbour, gone = false): Reply {
  const w = new Writer();
  const state = n.current();
  const now = n.dev.ns.kernel.now();
  header(w, typeof n.ip === 'number' ? AF_INET : AF_INET6, n.dev.index, state, n.flags, 1);
  w.ip(NDA.DST, n.ip);
  if (n.mac !== null && state & NUD_VALID) w.bytes(NDA.LLADDR, n.mac);
  w.u32(NDA.PROBES, n.probes);
  w.nest(NDA.CACHEINFO, () => w.w(ticks(now - n.confirmed)).w(ticks(now - n.used)).w(ticks(now - n.updated)).w(gone ? 0 : 1));
  if (n.origin !== 0) w.u8(NDA.PROTOCOL, n.origin);
  return { type: gone ? RTM_DELNEIGH : RTM_NEWNEIGH, body: w.finish() };
}
function proxyMessage(p: { dev: NetDevice; ip: Ip; flags: number }): Reply {
  const w = new Writer();
  header(w, typeof p.ip === 'number' ? AF_INET : AF_INET6, p.dev.index, NUD_NONE, p.flags | NTF_PROXY, 1);
  w.ip(NDA.DST, p.ip);
  return { type: RTM_NEWNEIGH, body: w.finish() };
}

function table(q: Query): NonNullable<ReturnType<Query['ns']['neighbours']>> {
  return q.family === AF_INET || q.family === AF_INET6 ? q.ns.neighbours(q.family) : refuse(EAFNOSUPPORT);
}
function destination(q: Query): Ip {
  const { ip } = q.attributes.get(NDA.DST) ?? refuse(EINVAL, 'Network address not specified');
  return ipBits(ip) === (q.family === AF_INET6 ? 128 : 32) ? ip : refuse(EINVAL, 'Invalid network address');
}

export const newNeighbour: Handler = {
  header: 12,
  run(q): Answer {
    q.needHeader();
    q.admin();
    if (q.family === AF_BRIDGE) return newFdb(q);
    const all = table(q);
    const ip = destination(q);
    const { head, attributes: a } = q;
    const flags = head.getUint8(10);
    const index = head.getInt32(4, true);
    const dev = index === 0 ? refuse(EINVAL, 'Device not specified') : q.device(index);
    if (flags & NTF_PROXY) {
      if (!all.proxies.some((p) => p.dev === dev && p.ip === ip)) all.proxies.push({ dev, ip, flags: flags & ~NTF_PROXY });
      return;
    }
    const mac = a.get(NDA.LLADDR)?.bytes;
    if (mac && mac.length < dev.address.length) refuse(EINVAL, 'Invalid link address');
    let n = all.find(dev, ip);
    if (!n) {
      if (!q.has(NLM_F_CREATE)) refuse(ENOENT);
    } else if (q.has(NLM_F_EXCL)) refuse(EEXIST);
    if (flags & NTF_USE) {
      n ??= all.get(dev, ip);
      if (!(n.current() & NUD_VALID)) n.probe();
      return;
    }
    const state = head.getUint16(8, true) || NUD_PERMANENT;
    // The entry stays even when the rest of the request is refused.
    n ??= all.get(dev, ip);
    if (state & NUD_VALID && !(state & NUD_NOARP) && !mac && !n.mac) refuse(EINVAL, 'No link layer address given');
    if (mac && n.mac && !q.has(NLM_F_REPLACE) && fromBytes(mac) !== fromBytes(n.mac)) return;
    n.origin = a.get(NDA.PROTOCOL)?.u8 ?? n.origin;
    n.flags = flags & ~(NTF_USE | NTF_PROXY);
    const said = n.state;
    if (state & NUD_VALID) n.learn(mac?.slice(0, dev.address.length) ?? n.mac ?? new Uint8Array(6), state);
    else n.enter(state);
    // Those two are told by the state change itself.
    if (n.state !== NUD_REACHABLE || said === NUD_REACHABLE) q.ns.neighbourChanged(n, false);
  },
};

export const delNeighbour: Handler = {
  header: 12,
  run(q): Answer {
    q.needHeader('');
    q.admin();
    if (q.family === AF_BRIDGE) return delFdb(q);
    const all = table(q);
    const ip = destination(q);
    const dev = q.device(q.head.getInt32(4, true));
    if (q.head.getUint8(10) & NTF_PROXY) {
      const at = all.proxies.findIndex((p) => p.dev === dev && p.ip === ip);
      if (at < 0) refuse(ENOENT);
      all.proxies.splice(at, 1);
      return;
    }
    const n = all.find(dev, ip) ?? refuse(ENOENT);
    n.enter(NUD_FAILED);
    all.remove(n);
  },
};

export const getNeighbour: Handler = {
  header: 12,
  filtered: (q) => (q.family !== AF_BRIDGE && (q.attributes.has(NDA.IFINDEX) || q.attributes.has(NDA.MASTER)) ? 'entries' : false),
  *dump(q) {
    if (q.family === AF_BRIDGE) {
      yield* dumpFdb(q);
      return;
    }
    const proxies = (q.head.getUint8(10) & NTF_PROXY) !== 0;
    const index = q.attributes.get(NDA.IFINDEX)?.u32 ?? 0;
    const master = q.attributes.get(NDA.MASTER)?.u32 ?? 0;
    const wanted = (d: NetDevice): boolean => (index === 0 || d.index === index) && (master === 0 || d.master?.index === master);
    for (const f of [AF_INET, AF_INET6]) {
      if (q.family !== AF_UNSPEC && q.family !== f) continue;
      const all = q.ns.neighbours(f);
      if (proxies) {
        for (const p of all.proxies) if (wanted(p.dev)) yield proxyMessage(p);
      } else for (const n of all.all()) if (wanted(n.dev)) yield neighbourMessage(n);
    }
  },
  run(q): Answer {
    q.needHeader('Invalid header for neighbor get request');
    if (q.family === AF_BRIDGE) return getFdb(q);
    const all = table(q);
    const ip = destination(q);
    const dev = q.device(q.head.getInt32(4, true));
    if (q.head.getUint8(10) & NTF_PROXY) {
      const p = all.proxies.find((o) => o.dev === dev && o.ip === ip) ?? refuse(ENOENT, 'Proxy neighbour entry not found');
      return [proxyMessage(p)];
    }
    return [neighbourMessage(all.find(dev, ip) ?? refuse(ENOENT, 'Neighbour entry not found'))];
  },
};

// ---- what bridges know

export function fdbMessage(b: Bridge, e: FdbEntry, gone = false): Reply {
  const w = new Writer();
  const now = b.ns.kernel.now();
  const state = e.local ? NUD_PERMANENT : e.fixed ? NUD_NOARP : NUD_REACHABLE;
  header(w, AF_BRIDGE, (e.port?.dev ?? b).index, state, 0, 0);
  w.bytes(NDA.LLADDR, toBytes(e.mac)).u32(NDA.MASTER, b.index).u32(NDA.FLAGS_EXT, 0);
  w.nest(NDA.CACHEINFO, () => w.w(ticks(now - e.used)).w(0).w(ticks(now - e.updated)).w(0));
  if (e.vlan !== 0) w.u16(NDA.VLAN, e.vlan);
  return { type: gone ? RTM_DELNEIGH : RTM_NEWNEIGH, body: w.finish() };
}

/** Multicast addresses that a device listens to on its own account. */
function* ownAddresses(dev: NetDevice): Generator<Reply> {
  for (const mac of [...dev.extraMacs, ...dev.macGroups.keys()]) {
    const w = new Writer();
    header(w, AF_BRIDGE, dev.index, NUD_PERMANENT, NTF_SELF, 0);
    yield { type: RTM_NEWNEIGH, body: w.bytes(NDA.LLADDR, toBytes(mac)).finish() };
  }
}

function* dumpFdb(q: Query): Generator<Reply> {
  const port = q.head.getInt32(4, true);
  const master = q.attributes.get(NDA.MASTER)?.u32 ?? 0;
  const devices = [...q.ns.devices.values()].sort((x, y) => x.index - y.index);
  for (const dev of devices) {
    if (!(dev instanceof Bridge) || (master !== 0 && dev.index !== master)) continue;
    for (const e of [...dev.fdb.values()].reverse()) {
      if (port !== 0 && (e.port?.dev ?? dev).index !== port) continue;
      if (dev.entry(e.mac, e.vlan)) yield fdbMessage(dev, e);
    }
  }
  for (const dev of devices) {
    if ((port === 0 || dev.index === port) && (master === 0 || dev.index === master || dev.master?.index === master)) yield* ownAddresses(dev);
  }
}

interface FdbTarget {
  bridge: Bridge;
  dev: NetDevice;
  mac: string;
  vlan: number;
}
function fdbTarget(q: Query): FdbTarget {
  const dev = q.device(q.head.getInt32(4, true));
  const mac = q.attributes.get(NDA.LLADDR)?.bytes;
  if (!mac || mac.length !== 6) refuse(EINVAL, 'invalid address');
  const flags = q.head.getUint8(10);
  const bridge = dev.master instanceof Bridge && !(flags & NTF_SELF && !(flags & NTF_MASTER)) ? dev.master : dev instanceof Bridge ? dev : null;
  return { bridge: bridge ?? refuse(EOPNOTSUPP), dev, mac: macKey(mac), vlan: q.attributes.get(NDA.VLAN)?.u16 ?? 0 };
}
/** Only for the device itself, not for a bridge. */
function own(q: Query): { dev: NetDevice; mac: string } | null {
  const mac = q.attributes.get(NDA.LLADDR)?.bytes;
  if (!(q.head.getUint8(10) & NTF_SELF) || !mac || mac.length !== 6) return null;
  const dev = q.device(q.head.getInt32(4, true));
  return dev instanceof Bridge ? null : { dev, mac: macKey(mac) };
}
function newFdb(q: Query): Answer {
  const self = own(q);
  if (self) {
    if (self.dev.extraMacs.has(self.mac) && q.has(NLM_F_EXCL)) refuse(EEXIST);
    self.dev.extraMacs.add(self.mac);
    return;
  }
  const { bridge, dev, mac, vlan } = fdbTarget(q);
  const state = q.head.getUint16(8, true);
  const old = bridge.entry(mac, vlan);
  if (old && q.has(NLM_F_EXCL)) refuse(EEXIST);
  if (!old && !q.has(NLM_F_CREATE)) refuse(ENOENT);
  bridge.setEntry(mac, vlan, bridge.ports.get(dev) ?? null, (state & NUD_PERMANENT) !== 0, (state & (NUD_PERMANENT | NUD_NOARP)) !== 0);
}
function delFdb(q: Query): Answer {
  const self = own(q);
  if (self) return self.dev.extraMacs.delete(self.mac) ? undefined : refuse(ENOENT);
  const { bridge, mac, vlan } = fdbTarget(q);
  if (!bridge.forgetEntry(mac, vlan)) refuse(ENOENT);
}
function getFdb(q: Query): Answer {
  const mac = q.attributes.get(NDA.LLADDR)?.bytes ?? refuse(EINVAL, 'Missing lookup address for fdb get request');
  const at = q.head.getInt32(4, true) || (q.attributes.get(NDA.MASTER)?.u32 ?? 0);
  const dev = q.ns.devices.get(at) ?? refuse(ENODEV);
  const bridge = dev instanceof Bridge ? dev : dev.master instanceof Bridge ? dev.master : refuse(EINVAL);
  return [fdbMessage(bridge, bridge.entry(macKey(mac), q.attributes.get(NDA.VLAN)?.u16 ?? 0) ?? refuse(ENOENT, 'Fdb entry not found'))];
}
