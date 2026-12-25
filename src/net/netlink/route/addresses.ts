/** RTM_NEWADDR and friends, see rtnetlink(7) and ip-address(8). */
import { EACCES, EADDRNOTAVAIL, EAFNOSUPPORT, EEXIST, EINVAL, ENODEV, EOPNOTSUPP, ERANGE, Errno } from '../../../kernel/errno.ts';
import { ANY6, inNetwork, isMulticast6 } from '../../addr.ts';
import type { Ip, Ip6 } from '../../addr.ts';
import { makeAddress } from '../../addresses.ts';
import { AF_INET, AF_INET6, AF_UNSPEC } from '../../constants.ts';
import {
  IFA_F_DEPRECATED, IFA_F_HOMEADDRESS, IFA_F_MANAGETEMPADDR, IFA_F_MCAUTOJOIN, IFA_F_NODAD, IFA_F_NOPREFIXROUTE, IFA_F_OPTIMISTIC, IFA_F_PERMANENT, IFA_F_SECONDARY,
  IFA_F_TENTATIVE,
} from '../../device.ts';
import type { Address, NetDevice } from '../../device.ts';
import { refuse, Writer } from '../attributes.ts';
import type { Attributes } from '../attributes.ts';
import type { Answer, Reply } from '../socket.ts';
import { NLM_F_EXCL, NLM_F_REPLACE } from '../socket.ts';
import { RTM_DELADDR, RTM_NEWADDR, ticks } from './message.ts';
import type { Handler, Query } from './message.ts';

const IFA = { ADDRESS: 1, LOCAL: 2, LABEL: 3, BROADCAST: 4, CACHEINFO: 6, FLAGS: 8, RT_PRIORITY: 9, PROTO: 11 } as const;
const FOREVER = 0xffffffff;
/** Flags that are ours to decide. */
const OWN_FLAGS = IFA_F_SECONDARY | IFA_F_TENTATIVE | IFA_F_PERMANENT | IFA_F_DEPRECATED;
/** What a program can ask for with an IPv6 address. */
const WISHES6 = IFA_F_NODAD | IFA_F_HOMEADDRESS | IFA_F_MANAGETEMPADDR | IFA_F_NOPREFIXROUTE | IFA_F_MCAUTOJOIN;

export function addressMessage(dev: NetDevice, a: Address, gone = false, type = gone ? RTM_DELADDR : RTM_NEWADDR): Reply {
  const w = new Writer();
  const now = dev.ns.kernel.now();
  const v4 = typeof a.ip === 'number';
  const left = (until: number): number => (until === Infinity ? FOREVER : Math.max(0, Math.round((until - now) / 1e9)));
  const times = (): void => void w.nest(IFA.CACHEINFO, () => w.w(left(a.preferredUntil)).w(left(a.validUntil)).w(ticks(a.created)).w(ticks(a.updated)));
  w.b(v4 ? AF_INET : AF_INET6).b(a.prefix).b(a.flags & 0xff).b(a.scope).w(dev.index);
  if (v4) {
    w.ip(IFA.ADDRESS, a.peer).ip(IFA.LOCAL, a.ip);
    if (a.broadcast !== null) w.ip(IFA.BROADCAST, a.broadcast);
    w.text(IFA.LABEL, a.label);
    if (a.origin !== 0) w.u8(IFA.PROTO, a.origin);
    w.u32(IFA.FLAGS, a.flags);
    if (a.metric !== 0) w.u32(IFA.RT_PRIORITY, a.metric);
    times();
  } else {
    if (a.peer !== a.ip) w.ip(IFA.LOCAL, a.ip);
    w.ip(IFA.ADDRESS, a.peer);
    if (a.metric !== 0) w.u32(IFA.RT_PRIORITY, a.metric);
    times();
    w.u32(IFA.FLAGS, a.flags);
    if (a.origin !== 0) w.u8(IFA.PROTO, a.origin);
  }
  return { type, body: w.finish() };
}

/** How long an address is good for, in seconds. */
function lifetime(a: Attributes, text: string): { preferred: number; valid: number } {
  const life = a.get(IFA.CACHEINFO)?.bytes;
  if (!life || life.length < 8) return { preferred: FOREVER, valid: FOREVER };
  const dv = new DataView(life.buffer, life.byteOffset);
  const [preferred, valid] = [dv.getUint32(0, true), dv.getUint32(4, true)];
  return valid === 0 || preferred > valid ? refuse(EINVAL, text) : { preferred, valid };
}
function build(q: Query, ip: Ip, peer: Ip, life: { preferred: number; valid: number }, flags: number, fields: Partial<Address>): Address {
  const now = q.ns.kernel.now();
  const a = q.attributes;
  const { preferred, valid } = life;
  return makeAddress(q.ns, ip, q.head.getUint8(1), {
    peer, flags: valid === FOREVER ? flags | IFA_F_PERMANENT : flags, validUntil: valid === FOREVER ? Infinity : now + valid * 1e9,
    preferredUntil: preferred === FOREVER ? Infinity : now + preferred * 1e9, metric: a.get(IFA.RT_PRIORITY)?.u32 ?? 0, origin: a.get(IFA.PROTO)?.u8 ?? 0, ...fields,
  });
}

function read4(q: Query): { dev: NetDevice; address: Address } {
  q.needHeader();
  const a = q.attributes;
  if (q.head.getUint8(1) > 32) refuse(EINVAL, 'ipv4: Invalid prefix length');
  const { ip } = a.get(IFA.LOCAL) ?? refuse(EINVAL, 'ipv4: Local address is not supplied');
  const peer = a.get(IFA.ADDRESS)?.ip ?? ip;
  if (typeof ip !== 'number' || typeof peer !== 'number') refuse(EINVAL);
  const dev = q.ns.devices.get(q.head.getUint32(4, true)) ?? refuse(ENODEV, 'ipv4: Device not found');
  const life = lifetime(a, 'ipv4: Invalid address lifetime');
  const flags = (a.get(IFA.FLAGS)?.u32 ?? q.head.getUint8(2)) & ~OWN_FLAGS;
  const broadcast = a.get(IFA.BROADCAST)?.ip;
  const address = build(q, ip, peer, life, flags, {
    scope: q.head.getUint8(3), label: a.get(IFA.LABEL)?.text ?? '', broadcast: typeof broadcast === 'number' ? broadcast : null,
  });
  return { dev, address };
}

/** The address that a request is about, and the other end of the link if it names one. */
function names6(q: Query): { ip: Ip6; peer: Ip6 } {
  q.needHeader();
  const a = q.attributes;
  for (const [type, least] of [[IFA.ADDRESS, 16], [IFA.LOCAL, 16], [IFA.FLAGS, 4]] as const) {
    const x = a.get(type);
    if (x && x.bytes.length < least) refuse(ERANGE, 'Attribute failed policy validation', x.offset);
  }
  const ip = (a.get(IFA.LOCAL) ?? a.get(IFA.ADDRESS) ?? refuse(EINVAL)).ip as Ip6;
  return { ip, peer: (a.get(IFA.ADDRESS)?.ip ?? ip) as Ip6 };
}
const device6 = (q: Query): NetDevice => q.ns.devices.get(q.head.getUint32(4, true)) ?? refuse(ENODEV, 'ipv6: Unable to find the interface');

function newAddress6(q: Query): void {
  const { ip, peer } = names6(q);
  const life = lifetime(q.attributes, 'ipv6: address lifetime invalid');
  const dev = device6(q);
  const { addresses } = q.ns;
  const flags = (q.attributes.get(IFA.FLAGS)?.u32 ?? q.head.getUint8(2)) & (WISHES6 | (addresses.optimistic(dev) ? IFA_F_OPTIMISTIC : 0));
  const a = build(q, ip, peer, life, flags, {});
  const old = dev.address6(ip);
  if (old) {
    if (q.has(NLM_F_EXCL) || !q.has(NLM_F_REPLACE)) refuse(EEXIST, 'ipv6: address already assigned');
    return addresses.refresh6(dev, old, a);
  }
  if (a.prefix > 128) refuse(EINVAL, 'ipv6: Invalid prefix length');
  if (flags & IFA_F_MANAGETEMPADDR && a.prefix !== 64) refuse(EINVAL, 'ipv6: address with "mngtmpaddr" flag must have a prefix length of 64');
  if (!dev.inet6) refuse(EINVAL);
  if (!addresses.enabled6(dev)) refuse(EACCES, 'ipv6: IPv6 is disabled on this device');
  if (ip === ANY6) refuse(EADDRNOTAVAIL, 'ipv6: Invalid address');
  const multicast = isMulticast6(ip);
  if (multicast && !(flags & IFA_F_MCAUTOJOIN)) refuse(EADDRNOTAVAIL, 'ipv6: Cannot assign multicast address without "IFA_F_MCAUTOJOIN" flag');
  if (multicast) q.ns.ip6.mld.join(dev, ip);
  try {
    addresses.add6(dev, a);
  } catch (e) {
    if (multicast) q.ns.ip6.mld.leave(dev, ip);
    if (e instanceof Errno && e.errno === EADDRNOTAVAIL) refuse(EADDRNOTAVAIL, 'ipv6: Cannot assign loopback address on this device');
    throw e;
  }
}

function family(q: Query): boolean {
  if (q.family === AF_INET6) return true;
  return q.family === AF_INET ? false : refuse(q.family === AF_UNSPEC ? EAFNOSUPPORT : EOPNOTSUPP);
}

/** New lifetimes and flags for an address that exists. */
function refresh4(dev: NetDevice, old: Address, a: Address): void {
  old.validUntil = a.validUntil;
  old.preferredUntil = a.preferredUntil;
  old.flags = (old.flags & (IFA_F_SECONDARY | IFA_F_TENTATIVE)) | a.flags;
  old.metric = a.metric;
  old.updated = dev.ns.kernel.now();
  old.origin = a.origin;
  dev.ns.addresses.expire(dev, old);
  dev.ns.announcer?.address(dev, old, false);
}

export const newAddress: Handler = {
  header: 8,
  run(q): Answer {
    q.admin();
    if (family(q)) return newAddress6(q);
    const { dev, address: a } = read4(q);
    const old = dev.addresses4.find((o) => o.ip === a.ip && o.prefix === a.prefix && inNetwork(o.peer, a.peer, a.prefix));
    if (old) {
      if (q.has(NLM_F_EXCL) || !q.has(NLM_F_REPLACE)) refuse(EEXIST, 'ipv4: Address already assigned');
      refresh4(dev, old, a);
      return;
    }
    const primary = dev.addresses4.find((o) => !(o.flags & IFA_F_SECONDARY) && o.prefix === a.prefix && inNetwork(a.peer, o.peer, o.prefix));
    if (primary && primary.scope !== a.scope) refuse(EINVAL, 'ipv4: Invalid scope value');
    dev.ns.addresses.add4(dev, a);
  },
};

export const delAddress: Handler = {
  header: 8,
  run(q): Answer {
    q.admin();
    const prefix = q.head.getUint8(1);
    if (family(q)) {
      const { ip } = names6(q);
      const dev = device6(q);
      const found = dev.addresses6.find((o) => o.ip === ip && o.prefix === prefix) ?? refuse(EADDRNOTAVAIL, 'ipv6: address not found');
      return q.ns.addresses.remove(dev, found);
    }
    q.needHeader();
    const a = q.attributes;
    const dev = q.ns.devices.get(q.head.getUint32(4, true)) ?? refuse(ENODEV, 'ipv4: Device not found');
    const local = a.get(IFA.LOCAL)?.ip;
    const peer = a.get(IFA.ADDRESS)?.ip;
    const label = a.get(IFA.LABEL)?.text;
    const fits = (o: Address): boolean =>
      (local === undefined || o.ip === local) && (label === undefined || o.label === label)
      && (peer === undefined || (o.prefix === prefix && inNetwork(peer, o.peer, o.prefix)));
    q.ns.addresses.remove(dev, dev.addresses4.find(fits) ?? refuse(EADDRNOTAVAIL, 'ipv4: Address not found'));
  },
};

export const getAddress: Handler = {
  header: 8,
  filtered: (q) => q.r.sock.strict && q.head.getUint32(4, true) !== 0,
  joined: (q) => q.family === AF_INET6,
  *dump(q) {
    const { strict } = q.r.sock;
    const only = strict ? q.head.getUint32(4, true) : 0;
    if (only !== 0 && !q.ns.devices.has(only)) refuse(ENODEV);
    for (const v6 of [false, true]) {
      if (!q.wants(v6 ? AF_INET6 : AF_INET)) continue;
      for (const dev of [...q.ns.devices.values()].sort((x, y) => x.index - y.index)) {
        if (only !== 0 && dev.index !== only) continue;
        for (const a of (v6 ? dev.addresses6 : dev.addresses4).slice()) yield addressMessage(dev, a);
      }
    }
  },
  run(q): Answer {
    q.needHeader();
    if (q.family !== AF_INET6) refuse(EOPNOTSUPP);
    if (q.r.sock.strict && (q.head.getUint32(0, true) >>> 8) !== 0) refuse(EINVAL, 'ipv6: Invalid values in header for get address request');
    const ip: Ip = (q.attributes.get(IFA.ADDRESS) ?? q.attributes.get(IFA.LOCAL) ?? refuse(EINVAL)).ip;
    const index = q.head.getUint32(4, true);
    for (const dev of q.ns.devices.values()) {
      if (index !== 0 && dev.index !== index) continue;
      const a = dev.addresses6.find((o) => o.ip === ip);
      if (a) return [addressMessage(dev, a)];
    }
    return refuse(EADDRNOTAVAIL);
  },
};
