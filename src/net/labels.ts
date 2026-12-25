/** The policy table of RFC 6724, 2.1: addresses with the same label belong together. See ip-addrlabel(8). */
import { inNetwork, network, parseIp6 } from './addr.ts';
import type { Ip6 } from './addr.ts';

export interface LabelEntry {
  ip: Ip6;
  prefix: number;
  /** Only on this device, or 0. */
  ifindex: number;
  label: number;
}

const DEFAULTS: [text: string, prefix: number, label: number][] = [
  ['::1', 128, 0], ['::ffff:0:0', 96, 4], ['::', 96, 3], ['2001:10::', 28, 7], ['2001::', 32, 6], ['2002::', 16, 2], ['3ffe::', 16, 12],
  ['fec0::', 10, 11], ['fc00::', 7, 5], ['::', 0, 1],
];

export class AddressLabels {
  /** The longest prefix first. */
  readonly entries: LabelEntry[] = [];
  /** Moves with every change. */
  version = 0;

  constructor() {
    for (const [text, prefix, label] of DEFAULTS) this.add({ ip: parseIp6(text)!, prefix, ifindex: 0, label });
  }
  find(ip: Ip6, prefix: number, ifindex: number): LabelEntry | undefined {
    const net = network(ip, prefix);
    return this.entries.find((e) => e.prefix === prefix && e.ifindex === ifindex && e.ip === net);
  }
  add(e: LabelEntry): void {
    const { entries } = this;
    const old = this.find(e.ip, e.prefix, e.ifindex);
    this.version++;
    if (old) {
      entries.splice(entries.indexOf(old), 1, e);
      return;
    }
    // Newer ones come first among those of the same length.
    const at = entries.findIndex((o) => o.prefix <= e.prefix);
    entries.splice(at < 0 ? entries.length : at, 0, e);
  }
  remove(e: LabelEntry): void {
    this.entries.splice(this.entries.indexOf(e), 1);
    this.version++;
  }
  deviceGone(ifindex: number): void {
    for (const e of this.entries.filter((o) => o.ifindex === ifindex)) this.remove(e);
  }
  /** The entry that fits an address best. */
  about(ip: Ip6, ifindex: number): LabelEntry | undefined {
    return this.entries.find((e) => (e.ifindex === 0 || e.ifindex === ifindex) && inNetwork(ip, e.ip, e.prefix));
  }
}
