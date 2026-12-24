/**
 * What the DNS server of the gateway knows itself. The names of our own small
 * network mean nothing outside, and neither do addresses like 127.0.0.1 and
 * 0.0.0.0: RFC 6303 asks every name server to answer for those itself. That
 * also spares programs, which often look them up when they start, a long wait
 * where the host has no working DNS.
 *
 * Reverse zones of other private networks go to the host: people do run them.
 */
import type { KernelServices } from '../../kernel/services.ts';
import { formatIp, ipBytes, parseIp } from '../addr.ts';
import type { Ip } from '../addr.ts';
import type { HostNetwork, HostRecord } from './host.ts';

/** Programs wait 5 seconds for an answer before they ask again. */
const PATIENCE = 3e9;
const TTL = 60;

/** The name under which an address, or a network given by its first bytes, is found in reverse. */
function reverse(bytes: Uint8Array, v6: boolean): string {
  if (!v6) return `${[...bytes].reverse().join('.')}.in-addr.arpa`;
  const digits = [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
  return `${[...digits].reverse().join('.')}.ip6.arpa`;
}
const reverseOf = (ip: Ip, bytes = 16): string => reverse(ipBytes(ip).subarray(0, bytes), typeof ip === 'string');

/** Zones without anything in them, RFC 6303 sections 4.2, 4.3, 4.5 and 4.6. */
const EMPTY = [
  '0.in-addr.arpa', '127.in-addr.arpa', '254.169.in-addr.arpa', '2.0.192.in-addr.arpa', '100.51.198.in-addr.arpa', '113.0.203.in-addr.arpa',
  '255.255.255.255.in-addr.arpa', reverseOf(parseIp('::')!), reverseOf(parseIp('::1')!), '8.e.f.ip6.arpa', '9.e.f.ip6.arpa', 'a.e.f.ip6.arpa',
  'b.e.f.ip6.arpa', '8.b.d.0.1.0.0.2.ip6.arpa',
];

export class Names implements Pick<HostNetwork, 'resolve'> {
  private readonly host: Pick<HostNetwork, 'resolve'>;
  private readonly kernel: KernelServices;
  /** Addresses by name, and names by the reverse name of an address. */
  private readonly addresses = new Map<string, Ip[]>([['localhost', [0x7f000001, parseIp('::1')!]]]);
  private readonly names = new Map<string, string>();
  private readonly zones: string[];

  /** `networks`: an address of each network of our own, and how many bytes of it name the network. */
  constructor(host: Pick<HostNetwork, 'resolve'>, kernel: KernelServices, networks: [Ip, number][]) {
    this.host = host;
    this.kernel = kernel;
    this.zones = [...EMPTY, ...networks.map(([ip, bytes]) => reverseOf(ip, bytes))];
  }

  add(name: string, addresses: Ip[]): void {
    this.addresses.set(name.toLowerCase(), addresses);
    for (const ip of addresses) if (!this.names.has(reverseOf(ip))) this.names.set(reverseOf(ip), name);
  }

  async resolve(name: string, type: string): Promise<HostRecord[]> {
    const wanted = name.toLowerCase();
    const addresses = this.addresses.get(wanted.endsWith('.localhost') ? 'localhost' : wanted);
    if (addresses) {
      const family = type === 'A' ? 'number' : type === 'AAAA' ? 'string' : '';
      return addresses.filter((ip) => typeof ip === family).map((ip) => ({ type, ttl: TTL, value: formatIp(ip) }));
    }
    const known = this.names.get(wanted);
    if (known !== undefined) return type === 'PTR' ? [{ type, ttl: TTL, value: known }] : [];
    // The zones exist, although there is nothing in them.
    if (this.zones.includes(wanted)) return [];
    if (this.zones.some((zone) => wanted.endsWith(`.${zone}`))) throw Object.assign(new Error(`nobody is called ${name}`), { code: 'ENOTFOUND' });
    return this.ask(name, type);
  }

  /** Better a bad answer than none, because then programs ask again and again. */
  private ask(name: string, type: string): Promise<HostRecord[]> {
    return new Promise((done, failed) => {
      const timer = this.kernel.addTimer(this.kernel.now() + PATIENCE, () => failed(Object.assign(new Error('no answer'), { code: 'ETIMEOUT' })));
      this.host.resolve(name, type).then(done, failed).finally(() => timer.cancel());
    });
  }
}
