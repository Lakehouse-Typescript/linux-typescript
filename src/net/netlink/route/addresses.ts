/** RTM_NEWADDR and friends, see rtnetlink(7) and ip-address(8). */
import { EACCES, EADDRNOTAVAIL, EAFNOSUPPORT, EEXIST, EINVAL, ENODEV, EOPNOTSUPP } from '../../../kernel/errno.ts';
import { inNetwork, ipBits } from '../../addr.ts';
import type { Ip } from '../../addr.ts';
import { makeAddress } from '../../addresses.ts';
import { AF_INET, AF_INET6, AF_UNSPEC } from '../../constants.ts';
import { IFA_F_DEPRECATED, IFA_F_PERMANENT, IFA_F_SECONDARY, IFA_F_TENTATIVE } from '../../device.ts';
import type { Address, NetDevice } from '../../device.ts';
import { refuse, Writer } from '../attributes.ts';
import type { Answer, Reply } from '../socket.ts';
import { NLM_F_EXCL, NLM_F_REPLACE } from '../socket.ts';
import { RTM_DELADDR, RTM_NEWADDR, ticks } from './message.ts';
import type { Handler, Query } from './message.ts';

const IFA = { ADDRESS: 1, LOCAL: 2, LABEL: 3, BROADCAST: 4, CACHEINFO: 6, FLAGS: 8, RT_PRIORITY: 9, PROTO: 11 } as const;
const FOREVER = 0xffffffff;
/** Flags that are ours to decide. */
const OWN_FLAGS = IFA_F_SECONDARY | IFA_F_TENTATIVE | IFA_F_PERMANENT | IFA_F_DEPRECATED;

export function addressMessage(dev: NetDevice, a: Address, gone = false): Reply {
  const w = new Writer();
  const now = dev.ns.kernel.now();
  const v4 = typeof a.ip === 'number';
  const flags = a.preferredUntil <= now ? a.flags | IFA_F_DEPRECATED : a.flags;
  w.b(v4 ? AF_INET : AF_INET6).b(a.prefix).b(flags & 0xff).b(a.scope).w(dev.index);
  if (v4 || a.peer !== a.ip) {
    w.ip(IFA.ADDRESS, a.peer).ip(IFA.LOCAL, a.ip);
  } else w.ip(IFA.ADDRESS, a.ip);
  if (a.broadcast !== null) w.ip(IFA.BROADCAST, a.broadcast);
  if (v4) w.text(IFA.LABEL, a.label);
  if (a.origin !== 0) w.u8(IFA.PROTO, a.origin);
  w.u32(IFA.FLAGS, flags);
  if (a.metric !== 0) w.u32(IFA.RT_PRIORITY, a.metric);
  const left = (until: number): number => (until === Infinity ? FOREVER : Math.max(0, Math.round((until - now) / 1e9)));
  w.nest(IFA.CACHEINFO, () => w.w(left(a.preferredUntil)).w(left(a.validUntil)).w(ticks(a.created)).w(ticks(a.updated)));
  return { type: gone ? RTM_DELADDR : RTM_NEWADDR, body: w.finish() };
}

interface Wanted {
  dev: NetDevice;
  address: Address;
}

function read(q: Query, v6: boolean): Wanted {
  q.needHeader();
  const a = q.attributes;
  const prefix = q.head.getUint8(1);
  const text = v6 ? '' : 'ipv4: ';
  if (prefix > (v6 ? 128 : 32)) refuse(EINVAL, v6 ? 'Invalid prefix length' : 'ipv4: Invalid prefix length');
  const local = a.get(IFA.LOCAL) ?? (v6 ? a.get(IFA.ADDRESS) : undefined) ?? refuse(EINVAL, `${text}Local address is not supplied`);
  const ip = local.ip;
  const peer = a.get(IFA.ADDRESS)?.ip ?? ip;
  if (ipBits(ip) !== (v6 ? 128 : 32) || typeof peer !== typeof ip) refuse(EINVAL);
  const dev = q.ns.devices.get(q.head.getUint32(4, true)) ?? refuse(ENODEV, v6 ? '' : 'ipv4: Device not found');
  const now = q.ns.kernel.now();
  const life = a.get(IFA.CACHEINFO)?.bytes;
  let preferred = FOREVER;
  let valid = FOREVER;
  if (life && life.length >= 8) {
    const dv = new DataView(life.buffer, life.byteOffset);
    preferred = dv.getUint32(0, true);
    valid = dv.getUint32(4, true);
    if (valid === 0 || preferred > valid) refuse(EINVAL, v6 ? 'address lifetime invalid' : 'ipv4: Invalid address lifetime');
  }
  const flags = (a.get(IFA.FLAGS)?.u32 ?? q.head.getUint8(2)) & ~OWN_FLAGS;
  const broadcast = a.get(IFA.BROADCAST)?.ip;
  const address = makeAddress(q.ns, ip, prefix, {
    peer, scope: q.head.getUint8(3), label: a.get(IFA.LABEL)?.text ?? '', broadcast: typeof broadcast === 'number' ? broadcast : null,
    flags: valid === FOREVER ? flags | IFA_F_PERMANENT : flags, validUntil: valid === FOREVER ? Infinity : now + valid * 1e9,
    preferredUntil: preferred === FOREVER ? Infinity : now + preferred * 1e9, metric: a.get(IFA.RT_PRIORITY)?.u32 ?? 0, origin: a.get(IFA.PROTO)?.u8 ?? 0,
  });
  return { dev, address };
}

function family(q: Query): boolean {
  if (q.family === AF_INET6) return true;
  return q.family === AF_INET ? false : refuse(q.family === AF_UNSPEC ? EAFNOSUPPORT : EOPNOTSUPP);
}

/** New lifetimes and flags for an address that exists. */
function refresh(dev: NetDevice, old: Address, a: Address): void {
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
    const v6 = family(q);
    const { dev, address: a } = read(q, v6);
    if (v6) {
      if (!dev.ns.addresses.enabled6(dev)) refuse(EACCES, 'IPv6 is disabled on this device');
      const old = dev.address6(a.ip as string);
      if (old) {
        if (q.has(NLM_F_EXCL) || !q.has(NLM_F_REPLACE)) refuse(EEXIST, 'address already assigned');
        refresh(dev, old, a);
      } else dev.ns.addresses.add6(dev, a);
      return;
    }
    const old = dev.addresses4.find((o) => o.ip === a.ip && o.prefix === a.prefix && inNetwork(o.peer, a.peer, a.prefix));
    if (old) {
      if (q.has(NLM_F_EXCL) || !q.has(NLM_F_REPLACE)) refuse(EEXIST, 'ipv4: Address already assigned');
      refresh(dev, old, a);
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
    const v6 = family(q);
    q.needHeader();
    const a = q.attributes;
    const dev = q.ns.devices.get(q.head.getUint32(4, true)) ?? refuse(ENODEV, v6 ? 'Unable to find the interface' : 'ipv4: Device not found');
    const prefix = q.head.getUint8(1);
    const local = (a.get(IFA.LOCAL) ?? (v6 ? a.get(IFA.ADDRESS) : undefined))?.ip;
    const peer = a.get(IFA.ADDRESS)?.ip;
    const label = a.get(IFA.LABEL)?.text;
    const fits = (o: Address): boolean => {
      if (local !== undefined && o.ip !== local) return false;
      if (v6) return prefix === 0 || o.prefix === prefix;
      if (label !== undefined && o.label !== label) return false;
      return peer === undefined || (o.prefix === prefix && inNetwork(peer, o.peer, o.prefix));
    };
    const found = (v6 ? dev.addresses6 : dev.addresses4).find(fits);
    if (!found) refuse(EADDRNOTAVAIL, v6 ? 'address not found' : 'ipv4: Address not found');
    dev.ns.addresses.remove(dev, found);
  },
};

export const getAddress: Handler = {
  header: 8,
  filtered: (q) => q.r.sock.strict && q.head.getUint32(4, true) !== 0,
  *dump(q) {
    const { strict } = q.r.sock;
    if (strict && !q.complete) refuse(EINVAL, `${q.family === AF_INET6 ? '' : 'ipv4: '}Invalid header for address dump request`);
    const only = strict ? q.head.getUint32(4, true) : 0;
    if (only !== 0 && !q.ns.devices.has(only)) refuse(ENODEV);
    for (const v6 of [false, true]) {
      if (q.family !== AF_UNSPEC && q.family !== (v6 ? AF_INET6 : AF_INET)) continue;
      for (const dev of [...q.ns.devices.values()].sort((x, y) => x.index - y.index)) {
        if (only !== 0 && dev.index !== only) continue;
        for (const a of (v6 ? dev.addresses6 : dev.addresses4).slice()) yield addressMessage(dev, a);
      }
    }
  },
  run(q): Answer {
    q.needHeader();
    if (q.family !== AF_INET6) refuse(EOPNOTSUPP);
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
