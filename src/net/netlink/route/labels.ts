/** RTM_NEWADDRLABEL and friends: the policy table for choosing source addresses, see ip-addrlabel(8). */
import { EEXIST, EINVAL, ESRCH } from '../../../kernel/errno.ts';
import { isMapped, network } from '../../addr.ts';
import type { Ip6 } from '../../addr.ts';
import { AF_INET6 } from '../../constants.ts';
import type { AddressLabels, LabelEntry } from '../../labels.ts';
import { refuse, Writer } from '../attributes.ts';
import type { Answer, Reply } from '../socket.ts';
import { NLM_F_REPLACE } from '../socket.ts';
import { RTM_NEWADDRLABEL } from './message.ts';
import type { Handler, Query } from './message.ts';

const HEADER = 12;
const IFAL = { ADDRESS: 1, LABEL: 2 } as const;
const NONE = 0xffffffff;

function message(e: LabelEntry, version: number): Reply {
  const w = new Writer();
  w.b(AF_INET6).b(0).b(e.prefix).b(0).w(e.ifindex).w(version).ip(IFAL.ADDRESS, e.ip).u32(IFAL.LABEL, e.label);
  return { type: RTM_NEWADDRLABEL, body: w.finish() };
}

function read(q: Query): { ip: Ip6; prefix: number; ifindex: number; label: number } {
  q.needHeader();
  const { head, attributes: a } = q;
  const prefix = head.getUint8(2);
  const ip = a.need(IFAL.ADDRESS).ip;
  const label = a.need(IFAL.LABEL).u32;
  if (q.family !== AF_INET6 || prefix > 128 || typeof ip !== 'string' || label === NONE) return refuse(EINVAL);
  return { ip: network(ip, prefix) as Ip6, prefix, ifindex: head.getUint32(4, true), label };
}
const table = (q: Query): AddressLabels => q.ns.routes.labels;

export const newLabel: Handler = {
  header: HEADER,
  run(q): Answer {
    q.admin();
    const e = read(q);
    // Those are IPv4 addresses, which have one label together.
    if (isMapped(e.ip) && e.prefix > 96) refuse(EINVAL);
    if (e.ifindex !== 0 && !q.ns.devices.has(e.ifindex)) refuse(EINVAL);
    if (table(q).find(e.ip, e.prefix, e.ifindex) && !q.has(NLM_F_REPLACE)) refuse(EEXIST);
    table(q).add(e);
    q.ns.routes.changed();
  },
};
export const delLabel: Handler = {
  header: HEADER,
  run(q): Answer {
    q.admin();
    const e = read(q);
    table(q).remove(table(q).find(e.ip, e.prefix, e.ifindex) ?? refuse(ESRCH));
    q.ns.routes.changed();
  },
};
export const getLabel: Handler = {
  only: [AF_INET6],
  header: HEADER,
  joined: () => true,
  *dump(q) {
    const t = table(q);
    for (const e of t.entries.slice()) yield message(e, t.version);
  },
  run(q): Answer {
    q.needHeader();
    const index = q.head.getUint32(4, true);
    const { ip } = q.attributes.need(IFAL.ADDRESS);
    if (q.head.getUint8(2) !== 128 || typeof ip !== 'string' || (index !== 0 && !q.ns.devices.has(index))) return refuse(EINVAL);
    return [message(table(q).about(ip, index) ?? refuse(ESRCH), table(q).version)];
  },
};
