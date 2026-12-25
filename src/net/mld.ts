/** Telling multicast routers which IPv6 groups we want: MLDv2, RFC 3810, and the first version, RFC 2710. */
import { ALL_NODES, ALL_NODES_HOST, ALL_ROUTERS, ANY6, isLinkLocal6, isMulticast6, readIp6, writeIp } from './addr.ts';
import type { Ip, Ip6 } from './addr.ts';
import { checksum, get16, put16 } from './checksum.ts';
import { IPPROTO_HOPOPTS, IPPROTO_ICMPV6 } from './constants.ts';
import type { NetDevice } from './device.ts';
import { RTN_MULTICAST } from './fib.ts';
import { Groups } from './groups.ts';
import type { GroupRecord, Router } from './groups.ts';
import { count } from './mib.ts';
import { Packet } from './packet.ts';
import type { Path } from './routing.ts';

export const MLD_QUERY = 130;
export const MLD_REPORT = 131;
const MLD_DONE = 132;
const MLD2_REPORT = 143;

const V2_ROUTERS: Ip6 = `\xff\x02${'\0'.repeat(13)}\x16`;

/** Hop-by-hop header with the router alert option, RFC 2711. */
const ALERT = [IPPROTO_ICMPV6, 0, 5, 2, 0, 0, 1, 0];

/** Long times are a small floating point number, RFC 3810 5.1.3 and 5.1.9. */
const readTime = (code: number): number => (code < 32768 ? code : ((code & 0xfff) | 0x1000) << (((code >> 12) & 7) + 3));
const readInterval = (code: number): number => (code < 128 ? code : ((code & 15) | 16) << (((code >> 4) & 7) + 3));

export class Mld extends Groups {
  protected override readonly newest = 2;
  protected override readonly patience = 10e9;

  protected override quiet(group: Ip): boolean {
    // Scopes 0 and 1 do not leave the machine.
    return group === ALL_NODES || ((group as Ip6).charCodeAt(1) & 15) < 2;
  }
  protected override inherent(group: Ip): boolean {
    return group === ALL_NODES_HOST;
  }
  protected override get robustness(): number {
    return this.ns.sysctl.mld_qrv;
  }
  protected override forced(dev: NetDevice): number {
    return Math.min(dev.conf6.force_mld_version || this.ns.sysctl.all6.force_mld_version, 2);
  }
  protected override interval(dev: NetDevice, version: number): number {
    return version === 2 ? dev.conf6.mldv2_unsolicited_report_interval : dev.conf6.mldv1_unsolicited_report_interval;
  }

  protected override report(dev: NetDevice, records: GroupRecord[]): void {
    const p = Packet.make(8 + records.reduce((n, r) => n + 20 + r.sources.length * 16, 0));
    const b = p.buf;
    b[p.off] = MLD2_REPORT;
    put16(b, p.off + 6, records.length);
    let at = p.off + 8;
    for (const r of records) {
      b[at] = r.type;
      put16(b, at + 2, r.sources.length);
      writeIp(b, at + 4, r.group);
      at += 20;
      for (const ip of r.sources) {
        writeIp(b, at, ip);
        at += 16;
      }
    }
    this.transmit(dev, p, V2_ROUTERS);
  }
  protected override oldReport(dev: NetDevice, group: Ip): void {
    this.short(dev, group as Ip6, MLD_REPORT, group as Ip6);
  }
  protected override oldLeave(dev: NetDevice, group: Ip): void {
    this.short(dev, ALL_ROUTERS, MLD_DONE, group as Ip6);
  }
  private short(dev: NetDevice, to: Ip6, type: number, group: Ip6): void {
    const p = Packet.make(24);
    p.buf[p.off] = type;
    writeIp(p.buf, p.off + 8, group);
    this.transmit(dev, p, to);
  }
  private transmit(dev: NetDevice, p: Packet, to: Ip6): void {
    const { routes, ip6, mib } = this.ns;
    // An address that may still turn out to belong to somebody else must not be used, RFC 3590.
    const own = dev.addresses6.find((a) => isLinkLocal6(a.ip as Ip6) && !(a.flags & 0x40));
    const src = own ? (own.ip as Ip6) : ANY6;
    mib.icmp6.OutMsgs++;
    count(mib.icmp6Out, p.buf[p.off]!);
    // The checksum covers the addresses. The header that holds them is not there yet.
    const covered = new Uint8Array(40 + p.length);
    writeIp(covered, 0, src);
    writeIp(covered, 16, to);
    put16(covered, 34, p.length);
    covered[39] = IPPROTO_ICMPV6;
    covered.set(p.view(), 40);
    put16(p.buf, p.off + 2, checksum(covered, 0, covered.length));
    p.push(8);
    p.buf.set(ALERT, p.off);
    const path: Path = {
      generation: routes.generation, dst: to, src, dev, hop: to, gateway: null, type: RTN_MULTICAST, route: null, mtu: dev.mtu, localDev: null,
    };
    ip6.send(p, path, { protocol: IPPROTO_HOPOPTS, ttl: 1, tos: 0, dontFragment: false, noLoop: true });
  }

  /** `p.transport` is the ICMPv6 header, whose checksum was good. */
  receive(p: Packet, dev: NetDevice): void {
    const b = p.buf;
    const at = p.transport;
    if (p.end - at < 24) return;
    const src = p.src as Ip6;
    const group = readIp6(b, at + 8);
    if (b[at] === MLD_REPORT) {
      if (isMulticast6(p.dst as Ip6) && (src === ANY6 || isLinkLocal6(src))) this.overheard(dev, group);
      return;
    }
    // What a router of this link asks looks like this, RFC 3810 5.1.14 and 6.2.
    if (!isLinkLocal6(src) || p.ttl !== 1 || p.alert !== 0) return;
    if (group !== ANY6 && !isMulticast6(group)) return;
    const sources: Ip[] = [];
    const version = p.end - at >= 28 ? 2 : 1;
    const code = get16(b, at + 4);
    const time = (version === 1 ? code : readTime(code)) * 1e6;
    let router: Router | null = null;
    if (version === 2) {
      const n = get16(b, at + 26);
      if (p.end - at < 28 + n * 16) return;
      for (let i = 0; i < n; i++) sources.push(readIp6(b, at + 28 + i * 16));
      // Saying things only once is not enough, unless the administrator thinks so.
      const says = b[at + 24]! & 7;
      const robustness = says === 0 ? this.routerOn(dev).robustness : Math.max(says, Math.min(this.robustness, 2));
      router = { robustness, interval: readInterval(b[at + 25]!) * 1e9, patience: time };
    }
    this.asked(dev, { version, group: group === ANY6 ? null : group, time, sources, router });
  }
}
