/** NETLINK_ROUTE: who handles which message, and telling listeners about changes. */
import { EOPNOTSUPP } from '../../../kernel/errno.ts';
import { Bridge } from '../../bridge.ts';
import { AF_INET, AF_INET6 } from '../../constants.ts';
import type { NetDevice } from '../../device.ts';
import type { Announcer, NetNamespace } from '../../namespace.ts';
import { refuse } from '../attributes.ts';
import { NetlinkHub, NLM_F_APPEND, NLM_F_BULK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_EXCL, NLM_F_REPLACE } from '../socket.ts';
import type { Answer, Protocol, Reply, Request } from '../socket.ts';
import { addressMessage, delAddress, getAddress, newAddress } from './addresses.ts';
import { delLink, linkProperty, newLink, setLink } from './link-edit.ts';
import { bridgeMessage, getLink, linkMessage } from './links.ts';
import * as M from './message.ts';
import type { Handler } from './message.ts';
import {
  getMdb, getMulticast, getNeighbourTable, getNetconf, getNsid, getQdisc, getStats, netconfMessage, newNsid, nothing, unsupported,
} from './misc.ts';
import { delNeighbour, fdbMessage, getNeighbour, neighbourMessage, newNeighbour } from './neighbours.ts';
import { delRoute, getRoute, newRoute, routeMessage } from './routes.ts';
import { checkDump } from './strict.ts';
import { delRule, getRule, newRule, ruleMessage } from './rules.ts';

export const NETLINK_ROUTE = 0;

const handlers = new Map<number, Handler>([
  [M.RTM_NEWLINK, newLink], [M.RTM_DELLINK, delLink], [M.RTM_GETLINK, getLink], [M.RTM_SETLINK, setLink],
  [M.RTM_NEWADDR, newAddress], [M.RTM_DELADDR, delAddress], [M.RTM_GETADDR, getAddress],
  [M.RTM_NEWROUTE, newRoute], [M.RTM_DELROUTE, delRoute], [M.RTM_GETROUTE, getRoute],
  [M.RTM_NEWNEIGH, newNeighbour], [M.RTM_DELNEIGH, delNeighbour], [M.RTM_GETNEIGH, getNeighbour],
  [M.RTM_NEWRULE, newRule], [M.RTM_DELRULE, delRule], [M.RTM_GETRULE, getRule],
  [M.RTM_NEWQDISC, unsupported('Specified qdisc kind is unknown')], [M.RTM_GETQDISC, getQdisc],
  [M.RTM_GETTCLASS, nothing(20)], [M.RTM_GETTFILTER, nothing(20)], [M.RTM_GETADDRLABEL, nothing(12)], [M.RTM_GETNEXTHOP, nothing(8)],
  [M.RTM_GETVLAN, nothing(8)], [M.RTM_GETMULTICAST, getMulticast],
  [M.RTM_GETNEIGHTBL, getNeighbourTable], [M.RTM_GETNETCONF, getNetconf], [M.RTM_GETMDB, getMdb],
  [M.RTM_NEWNSID, newNsid], [M.RTM_GETNSID, getNsid], [M.RTM_GETSTATS, getStats],
  [M.RTM_NEWLINKPROP, linkProperty(false)], [M.RTM_DELLINKPROP, linkProperty(true)],
]);

function* failing(e: unknown): Generator<Reply> {
  throw e;
}

/** The third of each four message types asks for something. */
const isGet = (type: number): boolean => (type & 3) === 2;
const isDelete = (type: number): boolean => (type & 3) === 1;

export const routeProtocol: Protocol = {
  groups: M.GROUPS,
  open: true,
  chat: true,
  request(r: Request): Answer {
    if (r.body.length === 0) return;
    const h = handlers.get(r.type) ?? refuse(EOPNOTSUPP);
    const dumping = isGet(r.type) && (r.flags & NLM_F_DUMP) !== 0;
    const q = new M.Query(r, h.header);
    if (dumping) {
      if (!h.dump) return refuse(EOPNOTSUPP);
      try {
        if (r.sock.strict) checkDump(q);
      } catch (e) {
        // Even the refusal arrives as the end of a dump.
        return { dump: failing(e) };
      }
      return { dump: h.dump(q), filtered: h.filtered?.(q) ?? false };
    }
    if (!h.run) return refuse(EOPNOTSUPP);
    if (isDelete(r.type) && r.flags & NLM_F_BULK) return refuse(EOPNOTSUPP, 'Bulk delete is not supported');
    const hub = NetlinkHub.of(r.sock.ns);
    hub.cause = r;
    try {
      return h.run(q);
    } finally {
      hub.cause = null;
    }
  },
  membership(ns) {
    const hub = NetlinkHub.of(ns);
    let listening = false;
    for (let g = 1; g <= M.GROUPS && !listening; g++) listening = hub.listening(NETLINK_ROUTE, g);
    ns.announcer = listening ? new RouteAnnouncer(ns, hub) : null;
  },
};

class RouteAnnouncer implements Announcer {
  private readonly ns: NetNamespace;
  private readonly hub: NetlinkHub;
  constructor(ns: NetNamespace, hub: NetlinkHub) {
    this.ns = ns;
    this.hub = hub;
  }
  private tell(group: number, make: () => Reply | null): void {
    if (!this.hub.listening(NETLINK_ROUTE, group)) return;
    const r = make();
    if (r) this.hub.publishReply(NETLINK_ROUTE, group, r);
  }

  link(...[dev, gone, changed, views = 'both']: Parameters<Announcer['link']>): void {
    const fresh = !gone && changed === 0xffffffff;
    if (fresh || gone) this.tell(M.GROUP_IPV4_NETCONF, () => netconfMessage(dev, AF_INET, gone));
    if (fresh || gone) this.tell(M.GROUP_IPV6_NETCONF, () => netconfMessage(dev, AF_INET6, gone));
    if (views !== 'port') this.tell(M.GROUP_LINK, () => linkMessage(dev, { gone, changed }));
    if (views !== 'device' && dev.master instanceof Bridge) this.tell(M.GROUP_LINK, () => bridgeMessage(dev, 0, gone));
  }
  settled(dev: NetDevice): void {
    if (!dev.up) return;
    this.link(dev, false, 0, 'port');
    this.link(dev, false, 0, 'device');
  }
  address(...[dev, a, gone]: Parameters<Announcer['address']>): void {
    this.tell(typeof a.ip === 'number' ? M.GROUP_IPV4_IFADDR : M.GROUP_IPV6_IFADDR, () => addressMessage(dev, a, gone));
  }
  settings(dev: NetDevice): void {
    for (const family of [AF_INET, AF_INET6]) {
      const group = family === AF_INET ? M.GROUP_IPV4_NETCONF : M.GROUP_IPV6_NETCONF;
      this.tell(group, () => netconfMessage(dev, family, true));
      this.tell(group, () => netconfMessage(dev, family));
    }
  }
  route(...[r, gone, how]: Parameters<Announcer['route']>): void {
    const flags = gone ? 0 : how === 'replace' ? NLM_F_REPLACE : how === 'append' ? NLM_F_CREATE | NLM_F_APPEND : NLM_F_CREATE | NLM_F_EXCL;
    this.tell(typeof r.dst === 'number' ? M.GROUP_IPV4_ROUTE : M.GROUP_IPV6_ROUTE, () => routeMessage(this.ns, r, gone, flags));
  }
  neighbour(...[n, gone]: Parameters<Announcer['neighbour']>): void {
    this.tell(M.GROUP_NEIGH, () => neighbourMessage(n, gone));
  }
  learned(...[b, e, gone]: Parameters<Announcer['learned']>): void {
    this.tell(M.GROUP_NEIGH, () => fdbMessage(b, e, gone));
  }
  leaving(port: NetDevice): void {
    this.tell(M.GROUP_LINK, () => bridgeMessage(port, 0, true));
  }
  rule(...[r, family, gone]: Parameters<Announcer['rule']>): void {
    this.tell(family === AF_INET ? M.GROUP_IPV4_RULE : M.GROUP_IPV6_RULE, () => ruleMessage(this.ns, r, family, gone));
  }
}
