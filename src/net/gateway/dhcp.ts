/** The DHCP server of the gateway, RFC 2131 and 2132. It hands out the addresses from 10.0.2.15 on. */
import { get32, put32 } from '../checksum.ts';
import type { Ip4 } from '../addr.ts';

export interface DhcpSettings {
  /** The gateway, which is also the server. */
  router: Ip4;
  mask: Ip4;
  dns: Ip4;
  first: Ip4;
  last: Ip4;
  mtu: number;
  /** Seconds. */
  lease: number;
  hostname?: string;
  domain?: string;
}

const FIXED = 236;
const MAGIC = 0x63825363;
const BOOTREQUEST = 1;
const BOOTREPLY = 2;

const DISCOVER = 1;
const OFFER = 2;
const REQUEST = 3;
const DECLINE = 4;
const ACK = 5;
const NAK = 6;
const RELEASE = 7;
const INFORM = 8;

const OPTION = { MASK: 1, ROUTER: 3, DNS: 6, HOSTNAME: 12, DOMAIN: 15, MTU: 26, BROADCAST: 28, REQUESTED: 50, LEASE: 51, TYPE: 53, SERVER: 54, RENEW: 58, REBIND: 59, END: 255 } as const;

export class DhcpServer {
  readonly settings: DhcpSettings;
  /** Hardware address (as text) to address. Never forgotten, so that a guest keeps its address. */
  private readonly leases = new Map<string, Ip4>();

  constructor(settings: DhcpSettings) {
    this.settings = settings;
  }

  /** The answer to one message, and whether it has to go to the broadcast address. */
  handle(b: Uint8Array): { reply: Uint8Array; to: Ip4 | null } | null {
    if (b.length < FIXED + 4 || b[0] !== BOOTREQUEST || get32(b, FIXED) !== MAGIC) return null;
    const options = readOptions(b.subarray(FIXED + 4));
    const type = options.get(OPTION.TYPE)?.[0];
    const { router } = this.settings;
    const server = options.get(OPTION.SERVER);
    if (server?.length === 4 && get32(server, 0) !== router) return null;
    const who = [...b.subarray(28, 28 + 16)].join();
    const current = get32(b, 12);
    switch (type) {
      case DISCOVER: {
        const ip = this.addressFor(who, options);
        return ip === null ? null : this.answer(b, OFFER, ip, current);
      }
      case REQUEST: {
        const requested = options.get(OPTION.REQUESTED);
        const wanted = requested?.length === 4 ? get32(requested, 0) : current;
        const ip = this.addressFor(who, options);
        return this.answer(b, ip !== null && wanted === ip ? ACK : NAK, ip ?? 0, current);
      }
      case INFORM: return this.answer(b, ACK, 0, current);
      case DECLINE:
      case RELEASE: return null;
      default: return null;
    }
  }

  private addressFor(who: string, options: Map<number, Uint8Array>): Ip4 | null {
    const known = this.leases.get(who);
    if (known !== undefined) return known;
    const { first, last } = this.settings;
    const taken = new Set(this.leases.values());
    const requested = options.get(OPTION.REQUESTED);
    let ip = requested?.length === 4 ? get32(requested, 0) : 0;
    if (ip < first || ip > last || taken.has(ip)) for (ip = first; ip <= last && taken.has(ip); ) ip++;
    if (ip > last) return null;
    this.leases.set(who, ip);
    return ip;
  }

  private answer(request: Uint8Array, type: number, ip: Ip4, current: Ip4): { reply: Uint8Array; to: Ip4 | null } {
    const { router, mask, dns, lease, mtu, hostname, domain } = this.settings;
    const b = new Uint8Array(FIXED + 4 + 312);
    b[0] = BOOTREPLY;
    b.set(request.subarray(1, 3), 1);
    b.set(request.subarray(4, 8), 4);
    b.set(request.subarray(10, 12), 10);
    if (type === ACK) put32(b, 12, current);
    if (type !== NAK) {
      put32(b, 16, ip);
      put32(b, 20, router);
    }
    b.set(request.subarray(24, 44), 24);
    put32(b, FIXED, MAGIC);
    let at = FIXED + 4;
    const add = (code: number, ...bytes: number[]): void => {
      b.set([code, bytes.length, ...bytes], at);
      at += 2 + bytes.length;
    };
    const word = (v: number): number[] => [v >>> 24, (v >>> 16) & 255, (v >>> 8) & 255, v & 255];
    const text = (s: string): number[] => [...s.slice(0, 60)].map((c) => c.charCodeAt(0) & 255);
    add(OPTION.TYPE, type);
    add(OPTION.SERVER, ...word(router));
    if (type !== NAK) {
      if (ip !== 0) {
        add(OPTION.LEASE, ...word(lease));
        add(OPTION.RENEW, ...word(lease >>> 1));
        add(OPTION.REBIND, ...word(Math.floor((lease * 7) / 8)));
      }
      add(OPTION.MASK, ...word(mask));
      add(OPTION.ROUTER, ...word(router));
      add(OPTION.DNS, ...word(dns));
      add(OPTION.BROADCAST, ...word((router | ~mask) >>> 0));
      add(OPTION.MTU, mtu >> 8, mtu & 255);
      if (hostname) add(OPTION.HOSTNAME, ...text(hostname));
      if (domain) add(OPTION.DOMAIN, ...text(domain));
    }
    b[at++] = OPTION.END;
    // Old clients want at least 300 bytes.
    return { reply: b.slice(0, Math.max(at, 300)), to: current !== 0 && type !== NAK ? current : null };
  }
}

function readOptions(b: Uint8Array): Map<number, Uint8Array> {
  const out = new Map<number, Uint8Array>();
  for (let at = 0; at < b.length && b[at] !== OPTION.END; ) {
    if (b[at] === 0) {
      at++;
      continue;
    }
    const n = b[at + 1] ?? 0;
    out.set(b[at]!, b.subarray(at + 2, at + 2 + n));
    at += 2 + n;
  }
  return out;
}
