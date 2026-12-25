/** Socket addresses in the layout of the system call interface. */
import { EAFNOSUPPORT, EINVAL, fail } from '../kernel/errno.ts';
import { StructWriter } from '../lib/struct.ts';
import { fromMapped, isMapped, readIp4, readIp6, toMapped, writeIp } from './addr.ts';
import type { Ip } from './addr.ts';
import { get16, get32, put16 } from './checksum.ts';
import { AF_INET, AF_INET6, AF_PACKET, AF_UNSPEC } from './constants.ts';

export interface Endpoint {
  ip: Ip;
  port: number;
  /** Interface of a link-local address, 0 when it does not matter. */
  scope: number;
  /** Flow label. */
  flow?: number;
}

export function addressFamily(b: Uint8Array): number {
  return b.length >= 2 ? b[0]! | (b[1]! << 8) : fail(EINVAL);
}

/** struct sockaddr_in or sockaddr_in6. An IPv4 peer of an IPv6 socket gets the mapped form. */
export function inetAddress(family: number, e: Endpoint, flowinfo = 0): Uint8Array {
  if (family === AF_INET) {
    const b = new Uint8Array(16);
    b[0] = AF_INET;
    put16(b, 2, e.port);
    writeIp(b, 4, e.ip);
    return b;
  }
  const b = new StructWriter(28).u16(AF_INET6).bytes;
  put16(b, 2, e.port);
  if (flowinfo) writeIp(b, 4, flowinfo);
  writeIp(b, 8, typeof e.ip === 'number' ? toMapped(e.ip) : e.ip);
  b[24] = e.scope;
  b[25] = e.scope >>> 8;
  b[26] = e.scope >>> 16;
  b[27] = e.scope >>> 24;
  return b;
}

/** Reads an address for a socket of `family`. AF_UNSPEC is up to the caller. */
export function readInet(b: Uint8Array, family: number): Endpoint {
  const given = addressFamily(b);
  if (family === AF_INET && b.length < 16) fail(EINVAL);
  if (family === AF_INET6 && given === AF_INET6) {
    if (b.length < 24) fail(EINVAL);
    const ip = readIp6(b, 8);
    const scope = b.length >= 28 ? (b[24]! | (b[25]! << 8) | (b[26]! << 16) | (b[27]! << 24)) >>> 0 : 0;
    return { ip: isMapped(ip) ? fromMapped(ip) : ip, port: get16(b, 2), scope, flow: get32(b, 4) & 0xfffff };
  }
  if (given !== AF_INET && !(given === AF_UNSPEC && family === AF_INET)) fail(EAFNOSUPPORT);
  if (b.length < 16) fail(EINVAL);
  return { ip: readIp4(b, 4), port: get16(b, 2), scope: 0 };
}

/** struct sockaddr_ll, see packet(7). */
export function linkAddress(protocol: number, ifindex: number, hatype: number, kind: number, mac: Uint8Array): Uint8Array {
  const w = new StructWriter(Math.max(20, 12 + mac.length));
  w.u16(AF_PACKET).skip(2).u32(ifindex).u16(hatype).u8(kind).u8(mac.length).raw(mac);
  put16(w.bytes, 2, protocol);
  return w.bytes;
}
