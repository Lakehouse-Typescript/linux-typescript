/**
 * Internet addresses. An IPv4 address is a number, an IPv6 address a string of
 * 16 characters, one per byte. Both compare with === and work as Map keys, so
 * most of the code does not care which one it has.
 */
import { fromBytes } from '../lib/bytes.ts';
import type { ByteString } from '../lib/bytes.ts';
import { AF_INET, AF_INET6 } from './constants.ts';

export type Ip4 = number;
export type Ip6 = ByteString;
export type Ip = Ip4 | Ip6;

export const ANY4: Ip4 = 0;
export const LOOPBACK4: Ip4 = 0x7f000001;
export const BROADCAST4: Ip4 = 0xffffffff;
export const ANY6: Ip6 = '\0'.repeat(16);
export const LOOPBACK6: Ip6 = '\0'.repeat(15) + '\x01';

/** The groups of all nodes, of the link and of the machine itself. */
export const ALL_NODES: Ip6 = `\xff\x02${'\0'.repeat(13)}\x01`;
export const ALL_NODES_HOST: Ip6 = `\xff\x01${'\0'.repeat(13)}\x01`;

export const isV4 = (ip: Ip): ip is Ip4 => typeof ip === 'number';
export const isAny = (ip: Ip): boolean => ip === 0 || ip === ANY6;
export const anyOf = (ip: Ip): Ip => (typeof ip === 'number' ? 0 : ANY6);
export const familyOf = (ip: Ip): number => (typeof ip === 'number' ? AF_INET : AF_INET6);
export const ipBits = (ip: Ip): number => (typeof ip === 'number' ? 32 : 128);

export const isMulticast4 = (ip: Ip4): boolean => ip >>> 28 === 14;
export const isLoopback4 = (ip: Ip4): boolean => ip >>> 24 === 127;
export const isMulticast6 = (ip: Ip6): boolean => ip.charCodeAt(0) === 0xff;
export const isLinkLocal6 = (ip: Ip6): boolean => ip.charCodeAt(0) === 0xfe && (ip.charCodeAt(1) & 0xc0) === 0x80;
/** fec0::/10, which RFC 3879 gave up. */
export const isSiteLocal6 = (ip: Ip6): boolean => ip.charCodeAt(0) === 0xfe && ip.charCodeAt(1) >= 0xc0;
export const isMulticast = (ip: Ip): boolean => (typeof ip === 'number' ? isMulticast4(ip) : isMulticast6(ip));
/** The address only means something together with an interface. */
export const needsScope = (ip: Ip): boolean =>
  typeof ip === 'string' && (isLinkLocal6(ip) || (isMulticast6(ip) && [1, 2].includes(ip.charCodeAt(1) & 15)));

export function readIp4(b: Uint8Array, at: number): Ip4 {
  return ((b[at]! << 24) | (b[at + 1]! << 16) | (b[at + 2]! << 8) | b[at + 3]!) >>> 0;
}

export function readIp6(b: Uint8Array, at: number): Ip6 {
  return String.fromCharCode(
    b[at]!, b[at + 1]!, b[at + 2]!, b[at + 3]!, b[at + 4]!, b[at + 5]!, b[at + 6]!, b[at + 7]!,
    b[at + 8]!, b[at + 9]!, b[at + 10]!, b[at + 11]!, b[at + 12]!, b[at + 13]!, b[at + 14]!, b[at + 15]!,
  );
}

export function writeIp(b: Uint8Array, at: number, ip: Ip): void {
  if (typeof ip === 'number') {
    b[at] = ip >>> 24;
    b[at + 1] = ip >>> 16;
    b[at + 2] = ip >>> 8;
    b[at + 3] = ip;
  } else {
    for (let i = 0; i < 16; i++) b[at + i] = ip.charCodeAt(i);
  }
}

export function ipBytes(ip: Ip): Uint8Array {
  const out = new Uint8Array(typeof ip === 'number' ? 4 : 16);
  writeIp(out, 0, ip);
  return out;
}

/** An address from 4 or 16 bytes. */
export function ipFrom(b: Uint8Array): Ip {
  return b.length === 4 ? readIp4(b, 0) : readIp6(b, 0);
}

const MAPPED = '\0\0\0\0\0\0\0\0\0\0\xff\xff';

/** ::ffff:a.b.c.d, how an IPv6 socket shows an IPv4 peer. */
export function toMapped(ip: Ip4): Ip6 {
  return MAPPED + String.fromCharCode(ip >>> 24, (ip >>> 16) & 255, (ip >>> 8) & 255, ip & 255);
}
export const isMapped = (ip: Ip6): boolean => ip.startsWith(MAPPED);
export function fromMapped(ip: Ip6): Ip4 {
  return ((ip.charCodeAt(12) << 24) | (ip.charCodeAt(13) << 16) | (ip.charCodeAt(14) << 8) | ip.charCodeAt(15)) >>> 0;
}

export const mask4 = (prefix: number): number => (prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0);

/** The address with everything behind the prefix set to zero. */
export function network(ip: Ip, prefix: number): Ip {
  if (typeof ip === 'number') return (ip & mask4(prefix)) >>> 0;
  if (prefix >= 128) return ip;
  const whole = prefix >> 3;
  const rest = prefix & 7;
  if (rest === 0) return ip.slice(0, whole) + ANY6.slice(whole);
  const edge = String.fromCharCode(ip.charCodeAt(whole) & (0xff00 >> rest) & 0xff);
  return ip.slice(0, whole) + edge + ANY6.slice(whole + 1);
}

export const inNetwork = (ip: Ip, net: Ip, prefix: number): boolean =>
  typeof ip === typeof net && network(ip, prefix) === network(net, prefix);

export function formatIp(ip: Ip): string {
  if (typeof ip === 'number') return `${ip >>> 24}.${(ip >>> 16) & 255}.${(ip >>> 8) & 255}.${ip & 255}`;
  if (isMapped(ip)) return `::ffff:${formatIp(fromMapped(ip))}`;
  const words: number[] = [];
  for (let i = 0; i < 16; i += 2) words.push((ip.charCodeAt(i) << 8) | ip.charCodeAt(i + 1));
  // RFC 5952: the longest run of at least two zero words is left out, the first one on a tie.
  let best = -1;
  let bestLength = 1;
  for (let i = 0; i < 8; i++) {
    let n = 0;
    while (i + n < 8 && words[i + n] === 0) n++;
    if (n > bestLength) {
      best = i;
      bestLength = n;
    }
    i += n;
  }
  const hex = (w: number[]): string => w.map((x) => x.toString(16)).join(':');
  if (best < 0) return hex(words);
  return `${hex(words.slice(0, best))}::${hex(words.slice(best + bestLength))}`;
}

/** Reads the usual text forms. Returns null when the text is no address. */
export function parseIp(text: string): Ip | null {
  if (!text.includes(':')) {
    const parts = text.split('.');
    if (parts.length !== 4 || !parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) < 256)) return null;
    return parts.reduce((a, p) => a * 256 + Number(p), 0);
  }
  const halves = text.split('::');
  if (halves.length > 2) return null;
  const words = (s: string): number[] | null => {
    const out: number[] = [];
    if (s === '') return out;
    const parts = s.split(':');
    for (const [i, p] of parts.entries()) {
      if (i === parts.length - 1 && p.includes('.')) {
        const v4 = parseIp(p);
        if (typeof v4 !== 'number') return null;
        out.push(v4 >>> 16, v4 & 0xffff);
      } else if (/^[0-9a-f]{1,4}$/i.test(p)) out.push(parseInt(p, 16));
      else return null;
    }
    return out;
  };
  const left = words(halves[0]!);
  const right = halves.length === 2 ? words(halves[1]!) : [];
  if (!left || !right) return null;
  const missing = 8 - left.length - right.length;
  if (halves.length === 2 ? missing < 0 : missing !== 0) return null;
  const all = [...left, ...new Array<number>(missing).fill(0), ...right];
  return all.map((w) => String.fromCharCode(w >> 8, w & 255)).join('');
}

/** The same for the text of an IPv6 address. */
export function parseIp6(text: string): Ip6 | null {
  const v = text.includes(':') ? parseIp(text) : null;
  return typeof v === 'string' ? v : null;
}
/** All eight groups with all their digits. */
export const fullIp6 = (ip: Ip6): string =>
  Array.from({ length: 8 }, (_, i) => ((ip.charCodeAt(i * 2) << 8) | ip.charCodeAt(i * 2 + 1)).toString(16).padStart(4, '0')).join(':');

/** For addresses written in the source. */
export function ip(text: string): Ip {
  const v = parseIp(text);
  if (v === null) throw new Error(`bad address ${text}`);
  return v;
}

export const formatMac = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join(':');

/** The part of a link-local address that RFC 4291 derives from an Ethernet address. */
export function interfaceId(mac: Uint8Array): ByteString {
  return String.fromCharCode(mac[0]! ^ 2, mac[1]!, mac[2]!, 0xff, 0xfe, mac[3]!, mac[4]!, mac[5]!);
}
export const linkLocalFor = (mac: Uint8Array): Ip6 => `\xfe\x80\0\0\0\0\0\0${interfaceId(mac)}`;
/** Every router of a link listens to it. */
export const ALL_ROUTERS: Ip6 = `\xff\x02${'\0'.repeat(13)}\x02`;
/** The group in which the owner of an address listens for neighbour solicitations, RFC 4291 2.7.1. */
export const solicitedNode = (ip: Ip6): Ip6 => `\xff\x02\0\0\0\0\0\0\0\0\0\x01\xff${ip.slice(13)}`;

/** Ethernet address of a multicast group, RFC 1112 and RFC 2464. */
export function multicastMac(ip: Ip): Uint8Array {
  const out = new Uint8Array(6);
  if (typeof ip === 'number') out.set([1, 0, 0x5e, (ip >>> 16) & 0x7f, (ip >>> 8) & 255, ip & 255]);
  else out.set([0x33, 0x33, ip.charCodeAt(12), ip.charCodeAt(13), ip.charCodeAt(14), ip.charCodeAt(15)]);
  return out;
}

export const macKey = (b: Uint8Array, at = 0): ByteString => fromBytes(b, at, at + 6);
