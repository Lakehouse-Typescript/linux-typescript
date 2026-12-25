/** Telling multicast routers which IPv4 groups we want: IGMPv3, RFC 3376, and what older routers understand, RFC 2236. */
import { isMulticast4, readIp4, writeIp } from './addr.ts';
import type { Ip, Ip4 } from './addr.ts';
import { checksum, put16 } from './checksum.ts';
import { IPPROTO_IGMP } from './constants.ts';
import type { NetDevice } from './device.ts';
import { RT_SCOPE_LINK, RTN_MULTICAST } from './fib.ts';
import { Groups, QUERY_INTERVAL } from './groups.ts';
import type { GroupRecord, Router } from './groups.ts';
import { Packet } from './packet.ts';
import type { Path } from './routing.ts';

/** Every interface that is up is a member. */
export const ALL_HOSTS = 0xe0000001;
const ALL_ROUTERS = 0xe0000002;
const V3_ROUTERS = 0xe0000016;
const QUERY = 0x11;
const V1_REPORT = 0x12;
const V2_REPORT = 0x16;
const V2_LEAVE = 0x17;
const V3_REPORT = 0x22;
const ROUTER_ALERT = new Uint8Array([0x94, 4, 0, 0]);

/** Times of 128 and more are a small floating point number, RFC 3376 4.1.1. */
const readTime = (code: number): number => (code < 128 ? code : ((code & 15) | 16) << (((code >> 4) & 7) + 3));

export class Igmp extends Groups {
  protected override readonly newest = 3;
  protected override readonly patience = 0;

  protected override quiet(group: Ip): boolean {
    return group === ALL_HOSTS || (!this.ns.sysctl.igmp_link_local_mcast_reports && (group as Ip4) >>> 8 === ALL_HOSTS >>> 8);
  }
  protected override get robustness(): number {
    return this.ns.sysctl.igmp_qrv;
  }
  protected override forced(dev: NetDevice): number {
    return Math.min(dev.conf4.force_igmp_version || this.ns.sysctl.all4.force_igmp_version, 3);
  }
  protected override interval(dev: NetDevice, version: number): number {
    return version === 3 ? dev.conf4.igmpv3_unsolicited_report_interval : dev.conf4.igmpv2_unsolicited_report_interval;
  }

  protected override report(dev: NetDevice, records: GroupRecord[]): void {
    const p = Packet.make(8 + records.reduce((n, r) => n + 8 + r.sources.length * 4, 0));
    const b = p.buf;
    b[p.off] = V3_REPORT;
    put16(b, p.off + 6, records.length);
    let at = p.off + 8;
    for (const r of records) {
      b[at] = r.type;
      put16(b, at + 2, r.sources.length);
      writeIp(b, at + 4, r.group);
      at += 8;
      for (const ip of r.sources) {
        writeIp(b, at, ip);
        at += 4;
      }
    }
    this.transmit(dev, p, V3_ROUTERS);
  }
  protected override oldReport(dev: NetDevice, group: Ip, version: number): void {
    this.short(dev, group as Ip4, version === 1 ? V1_REPORT : V2_REPORT, group as Ip4);
  }
  protected override oldLeave(dev: NetDevice, group: Ip): void {
    if (this.version(dev) === 2) this.short(dev, ALL_ROUTERS, V2_LEAVE, group as Ip4);
  }
  private short(dev: NetDevice, to: Ip4, type: number, group: Ip4): void {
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
    const b = p.buf;
    const at = p.transport;
    if (p.end - at < 8 || (!p.unsummed && checksum(b, at, p.end) !== 0)) return;
    const group = readIp4(b, at + 4);
    const type = b[at]!;
    if (type === V1_REPORT || type === V2_REPORT) return this.overheard(dev, group);
    if (type !== QUERY || (group !== 0 && !isMulticast4(group))) return;
    const code = b[at + 1]!;
    const sources: Ip[] = [];
    let router: Router | null = null;
    if (p.end - at >= 12) {
      const n = (b[at + 10]! << 8) | b[at + 11]!;
      if (p.end - at < 12 + n * 4) return;
      for (let i = 0; i < n; i++) sources.push(readIp4(b, at + 12 + i * 4));
      const interval = readTime(b[at + 9]!) * 1e9;
      router = { robustness: b[at + 8]! & 7 || this.robustness, interval: interval || QUERY_INTERVAL, patience: 0 };
    }
    // The oldest version has no time in its queries. It means ten seconds, also for the others while it is around.
    const version = p.end - at >= 12 ? 3 : code === 0 ? 1 : 2;
    const time = (version === 1 || this.version(dev) === 1 ? 100 : readTime(code)) * 1e8;
    this.asked(dev, { version, group: group || null, time, sources, router });
  }
}
