/** Telling multicast routers which groups we want: IGMPv3, RFC 3376, and answers to older queries. */
import { isMulticast4, multicastMac, readIp4, writeIp } from './addr.ts';
import type { Ip, Ip4 } from './addr.ts';
import { checksum, get16, put16 } from './checksum.ts';
import { ARPHRD_ETHER, IFF_LOOPBACK, IPPROTO_IGMP } from './constants.ts';
import type { NetDevice } from './device.ts';
import { RT_SCOPE_LINK, RTN_MULTICAST } from './fib.ts';
import type { NetNamespace } from './namespace.ts';
import { Packet } from './packet.ts';
import type { Path } from './routing.ts';

const ALL_HOSTS = 0xe0000001;
const V3_ROUTERS = 0xe0000016;
const QUERY = 0x11;
const V2_REPORT = 0x16;
const V2_LEAVE = 0x17;
const V3_REPORT = 0x22;
const ROUTER_ALERT = new Uint8Array([0x94, 4, 0, 0]);

// Record types of a version 3 report.
const IS_EXCLUDE = 2;
const TO_INCLUDE = 3;
const TO_EXCLUDE = 4;

export class Igmp {
  private readonly ns: NetNamespace;
  /** Devices on which an old router was heard, and until when. */
  private readonly oldRouters = new Map<NetDevice, number>();

  constructor(ns: NetNamespace) {
    this.ns = ns;
  }

  join(dev: NetDevice, group: Ip): void {
    const n = dev.groups.get(group) ?? 0;
    dev.groups.set(group, n + 1);
    if (n > 0) return;
    if (dev.type === ARPHRD_ETHER) dev.joinMac(multicastMac(group));
    if (typeof group === 'number') this.changed(dev, group, true);
  }
  leave(dev: NetDevice, group: Ip): void {
    const n = dev.groups.get(group) ?? 0;
    if (n > 1) {
      dev.groups.set(group, n - 1);
      return;
    }
    if (!dev.groups.delete(group)) return;
    if (dev.type === ARPHRD_ETHER) dev.leaveMac(multicastMac(group));
    if (typeof group === 'number') this.changed(dev, group, false);
  }

  private changed(dev: NetDevice, group: Ip4, joined: boolean): void {
    if (group === ALL_HOSTS || !dev.running || dev.flags & IFF_LOOPBACK) return;
    // Said twice, because the first one can get lost.
    this.report(dev, [[joined ? TO_EXCLUDE : TO_INCLUDE, group]]);
    const { kernel, sysctl } = this.ns;
    kernel.addTimer(kernel.now() + sysctl.default4.igmpv3_unsolicited_report_interval * 1e6 * 0.5, () => {
      if (!dev.dead && dev.running && dev.groups.has(group) === joined) this.report(dev, [[joined ? TO_EXCLUDE : TO_INCLUDE, group]]);
    });
  }

  private report(dev: NetDevice, records: [type: number, group: Ip4][]): void {
    if ((this.oldRouters.get(dev) ?? 0) > this.ns.kernel.now()) {
      for (const [type, group] of records) this.send(dev, type === TO_INCLUDE ? 0xe0000002 : group, type === TO_INCLUDE ? V2_LEAVE : V2_REPORT, group);
      return;
    }
    const p = Packet.make(8 + records.length * 8);
    p.buf[p.off] = V3_REPORT;
    put16(p.buf, p.off + 6, records.length);
    records.forEach(([type, group], i) => {
      p.buf[p.off + 8 + i * 8] = type;
      writeIp(p.buf, p.off + 12 + i * 8, group);
    });
    this.transmit(dev, p, V3_ROUTERS);
  }
  private send(dev: NetDevice, to: Ip4, type: number, group: Ip4): void {
    const p = Packet.make(8);
    p.buf[p.off] = type;
    writeIp(p.buf, p.off + 4, group);
    this.transmit(dev, p, to);
  }
  private transmit(dev: NetDevice, p: Packet, to: Ip4): void {
    put16(p.buf, p.off + 2, checksum(p.buf, p.off, p.end));
    const { routes, ip4 } = this.ns;
    const src = routes.sourceFor(dev, to, RT_SCOPE_LINK) ?? 0;
    const path: Path = {
      generation: routes.generation, dst: to, src, dev, hop: to, gateway: null, type: RTN_MULTICAST, route: null, mtu: dev.mtu, localDev: null,
    };
    ip4.send(p, path, { protocol: IPPROTO_IGMP, ttl: 1, tos: 0xc0, dontFragment: true, options: ROUTER_ALERT, noLoop: true });
  }

  receive(p: Packet, dev: NetDevice): void {
    p.flatten();
    const at = p.transport;
    if (p.end - at < 8 || p.buf[at] !== QUERY || dev.flags & IFF_LOOPBACK) return;
    if (!p.unsummed && checksum(p.buf, at, p.end) !== 0) return;
    const asked = readIp4(p.buf, at + 4);
    const version3 = p.end - at >= 12;
    const { kernel } = this.ns;
    if (!version3) this.oldRouters.set(dev, kernel.now() + 400e9);
    const code = p.buf[at + 1]! || 100;
    // Spread the answers of all hosts over the time the router allows.
    const wait = ((get16(kernel.random(2), 0) / 65536) * code) / 10;
    kernel.addTimer(kernel.now() + wait * 1e9, () => {
      if (dev.dead || !dev.running) return;
      const groups = [...dev.groups.keys()].filter((g): g is Ip4 => typeof g === 'number' && isMulticast4(g) && g !== ALL_HOSTS && (asked === 0 || g === asked));
      if (groups.length > 0) this.report(dev, groups.map((g) => [IS_EXCLUDE, g]));
    });
  }
}
