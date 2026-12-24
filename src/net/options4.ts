/**
 * The options of an IPv4 header, RFC 791 3.1 and RFC 1122 3.2.1.8: record route, time stamp, source routes, router alert.
 *
 * Options that travel are changed on the way: every station writes itself into the next free place and moves the
 * pointer on. Options that wait to be sent (from a program, or for an answer) still have that place empty. Their
 * source route starts with the first stop, which only becomes the destination of the packet when it leaves.
 */
import { EINVAL, ENETUNREACH, EPERM, fail } from '../kernel/errno.ts';
import { readIp4, writeIp } from './addr.ts';
import type { Ip4 } from './addr.ts';
import type { RouteQuery } from './fib.ts';
import type { Packet } from './packet.ts';
import type { Path, Routes } from './routing.ts';

const END = 0;
const NOTHING = 1;
const RECORD_ROUTE = 7;
const TIME_STAMP = 68;
const LOOSE_ROUTE = 131;
const SECURITY_LABEL = 134;
const STRICT_ROUTE = 137;
const ROUTER_ALERT = 148;

/** What a time stamp option collects, in the low half of its fourth byte. The high half counts who found no room. */
const TIME_ONLY = 0;
const TIME_AND_ADDRESS = 1;
const CHOSEN_ADDRESSES = 3;

/** Bytes before the options. */
const FIXED = 20;

/** Where things are, counted from the start of the IP header. 0 when they are missing. */
export interface Found {
  route: number;
  stamps: number;
  source: number;
  strict: boolean;
  label: number;
  alert: boolean;
  /** The byte that makes no sense. */
  bad: number;
  /** Something that only a privileged program may send. */
  special: boolean;
}

/** Who writes itself into the options of a packet. */
export interface Station {
  address: Ip4;
  /** Milliseconds since midnight, UTC. */
  time: number;
  /** An address that this station answers to, groups and broadcasts included. */
  isMeant(ip: Ip4): boolean;
}

type State = 'new' | 'arriving' | 'seen';

export const timeOfDay = (realtime: bigint): number => Number((realtime / 1000000n) % 86400000n);

/**
 * Look through the options in header `h`: they are `new` from a program that wants to send them, or `arriving` off the
 * wire, or were `seen` before. Whatever follows the end of the list is wiped, so that nobody gets to see leftovers.
 */
export function findOptions(h: Uint8Array, state: State): Found {
  const f: Found = { route: 0, stamps: 0, source: 0, strict: false, label: 0, alert: false, bad: 0, special: false };
  let at = FIXED;
  while (at < h.length) {
    const kind = h[at]!;
    if (kind === END) {
      h.fill(0, at);
      break;
    }
    if (kind === NOTHING) {
      at++;
      continue;
    }
    const length = at + 1 < h.length ? h[at + 1]! : 0;
    if (length < 2 || at + length > h.length) f.bad = at;
    else if (kind === RECORD_ROUTE) {
      f.bad = f.route ? at : checkRoute(h, at, length, state);
      if (!f.bad) f.route = at;
    } else if (kind === LOOSE_ROUTE || kind === STRICT_ROUTE) {
      f.bad = f.source ? at : checkSource(h, at, length, state === 'new');
      if (!f.bad) f.source = at;
      f.strict = kind === STRICT_ROUTE;
      f.special = true;
    } else if (kind === TIME_STAMP) {
      f.bad = f.stamps ? at : checkStamps(h, at, length, state);
      if (!f.bad) f.stamps = at;
      if (![TIME_ONLY, TIME_AND_ADDRESS, CHOSEN_ADDRESSES].includes(h[at + 3]! & 15) && h[at + 2]! <= length) f.special = true;
    } else if (kind === ROUTER_ALERT) {
      if (length < 4) f.bad = at + 1;
      else if (h[at + 2] === 0 && h[at + 3] === 0) f.alert = true;
    } else if (kind === SECURITY_LABEL) {
      // Nobody ever tells us what the labels mean.
      f.label = at;
      f.bad = length < 8 ? at + 1 : at + 2;
    } else f.special = true;
    if (f.bad) break;
    at += length;
  }
  return f;
}

/** A packet that was `seen` was fine when it came. By now there may be too little room for the next station. */
function checkRoute(h: Uint8Array, at: number, length: number, state: State): number {
  if (length < 3) return at + 1;
  const pointer = h[at + 2]!;
  return pointer < 4 || (state !== 'seen' && pointer <= length && pointer + 3 > length) ? at + 2 : 0;
}

function checkSource(h: Uint8Array, at: number, length: number, fresh: boolean): number {
  if (length < 3) return at + 1;
  if (h[at + 2]! < 4) return at + 2;
  return fresh && (h[at + 2] !== 4 || length < 7 || (length - 3) % 4 !== 0) ? at + 2 : 0;
}

function checkStamps(h: Uint8Array, at: number, length: number, state: State): number {
  if (length < 4) return at + 1;
  const pointer = h[at + 2]!;
  if (pointer < 5) return at + 2;
  const what = h[at + 3]! & 15;
  if (pointer > length) {
    if (state === 'seen' || what === CHOSEN_ADDRESSES) return 0;
    if (h[at + 3]! >> 4 === 15) return at + 3;
    if (state === 'arriving') h[at + 3]! += 16;
    return 0;
  }
  if (state === 'seen') return 0;
  const need = what === TIME_AND_ADDRESS || what === CHOSEN_ADDRESSES ? 8 : 4;
  return pointer + need - 1 > length ? at + 2 : 0;
}

/** Write a station into the next free places. */
export function record(h: Uint8Array, f: Found, who: Station): void {
  const { route, stamps } = f;
  if (route && h[route + 2]! + 3 <= h[route + 1]!) {
    writeIp(h, route + h[route + 2]! - 1, who.address);
    h[route + 2]! += 4;
  }
  if (!stamps) return;
  const what = h[stamps + 3]! & 15;
  const length = h[stamps + 1]!;
  const pointer = h[stamps + 2]!;
  const place = stamps + pointer - 1;
  if (what === TIME_ONLY) {
    if (pointer + 3 > length) return;
    writeIp(h, place, who.time);
    h[stamps + 2]! += 4;
  } else if (what === TIME_AND_ADDRESS || what === CHOSEN_ADDRESSES) {
    if (pointer + 7 > length) return;
    if (what === TIME_AND_ADDRESS) writeIp(h, place, who.address);
    else if (!who.isMeant(readIp4(h, place))) return;
    writeIp(h, place + 4, who.time);
    h[stamps + 2]! += 8;
  }
}

/** Empty the places that the next station writes into. */
export function clearPlaces(h: Uint8Array, f: Found): void {
  const { route, stamps } = f;
  if (route && h[route + 2]! <= h[route + 1]!) h.fill(0, route + h[route + 2]! - 1, route + h[route + 2]! + 3);
  if (!stamps || h[stamps + 2]! > h[stamps + 1]!) return;
  const what = h[stamps + 3]! & 15;
  const size = what === TIME_ONLY ? 4 : what === TIME_AND_ADDRESS ? 8 : 0;
  h.fill(0, stamps + h[stamps + 2]! - 1, stamps + h[stamps + 2]! - 1 + size);
}

/** Whether the next station finds room for what it has to write, if anything. */
function hasRoom(h: Uint8Array, f: Found): boolean {
  const { route, stamps } = f;
  if (route && checkRoute(h, route, h[route + 1]!, 'new')) return false;
  if (!stamps) return true;
  const pointer = h[stamps + 2]!;
  const length = h[stamps + 1]!;
  return pointer > length || pointer + ((h[stamps + 3]! & 15) === TIME_AND_ADDRESS ? 7 : 3) <= length;
}

/**
 * The options for an answer to the packet with header `h`: the records go on, a source route is walked backwards.
 * Null when there are none, undefined when there is no way to answer.
 */
export function optionsForAnswer(h: Uint8Array, f: Found): Uint8Array | null | undefined {
  if (!f.route && !f.stamps && !f.source && !f.label) return null;
  if (!hasRoom(h, f)) return undefined;
  const copy = h.slice();
  clearPlaces(copy, f);
  const parts: number[] = [];
  for (const at of [f.route, f.stamps]) if (at) parts.push(...copy.subarray(at, at + copy[at + 1]!));
  if (f.source) {
    const at = f.source;
    const back: number[] = [];
    for (let end = Math.min(h[at + 2]!, h[at + 1]! + 1) - 1; end >= 7; end -= 4) {
      // The sender may have named itself as the first stop. The answer ends there anyway.
      if (end > 10 || readIp4(h, at + end - 4) !== readIp4(h, 12)) back.push(...h.subarray(at + end - 4, at + end));
    }
    if (back.length > 0) parts.push(h[at]!, 3 + back.length, 4, ...back);
  }
  if (f.label) parts.push(...copy.subarray(f.label, f.label + copy[f.label + 1]!));
  while (parts.length % 4 !== 0) parts.push(0);
  return parts.length > 0 ? new Uint8Array(parts) : null;
}

/** The options for an answer to packet `p`. */
export function answerOptions(p: Packet): Uint8Array | null | undefined {
  if (typeof p.src === 'string' || p.transport - p.net <= FIXED) return null;
  const h = p.buf.slice(p.net, p.transport);
  return optionsForAnswer(h, findOptions(h, 'seen'));
}

/** Options for sending, as a header whose first 20 bytes mean nothing. */
function asHeader(options: Uint8Array): Uint8Array {
  const h = new Uint8Array(FIXED + options.length);
  h.set(options, FIXED);
  return h;
}

/** Check what a program wants to send, and pad it to words. */
export function programOptions(b: Uint8Array, privileged: boolean): Uint8Array | null {
  if (b.length === 0) return null;
  if (b.length > 40) fail(EINVAL);
  const h = new Uint8Array(FIXED + ((b.length + 3) & ~3));
  h.set(b, FIXED);
  const f = findOptions(h, 'new');
  if (f.bad) fail(EINVAL);
  if (f.special && !privileged) fail(f.source ? EPERM : EINVAL);
  clearPlaces(h, f);
  return h.slice(FIXED);
}

/** The first stop of a source route. */
function firstStop(options: Uint8Array): { ip: Ip4; strict: boolean } | null {
  const h = asHeader(options);
  const f = findOptions(h, 'seen');
  return f.source ? { ip: readIp4(h, f.source + 3), strict: f.strict } : null;
}

/** The way for a packet with options. A source route leads to its first stop, while the packet stays meant for `q.dst`. */
export function pathWith(routes: Routes, q: RouteQuery, options: Uint8Array | null): Path | number {
  const stop = options === null ? null : firstStop(options);
  if (!stop) return routes.output(q);
  const path = routes.output({ ...q, dst: stop.ip });
  if (typeof path === 'number') return path;
  if (stop.strict && path.gateway !== null) return -ENETUNREACH;
  return { ...path, dst: q.dst, via: stop.ip };
}

/** Options as they go out: we are the first station, and the packet's real destination ends the source route. */
export function departing(options: Uint8Array, final: Ip4, who: Station): Uint8Array {
  const h = asHeader(options);
  const f = findOptions(h, 'seen');
  record(h, f, who);
  if (f.source) {
    const end = f.source + h[f.source + 1]!;
    h.copyWithin(f.source + 3, f.source + 7, end);
    writeIp(h, end - 4, final);
  }
  return h.slice(FIXED);
}

/** The stop at `pointer` of a source route: undefined when there are no more, null when it is broken. */
export function stopAt(h: Uint8Array, f: Found, pointer: number): Ip4 | null | undefined {
  if (pointer > h[f.source + 1]!) return undefined;
  return pointer + 3 > h[f.source + 1]! ? null : readIp4(h, f.source + pointer - 1);
}

/** The packet goes on to the stop at `pointer`, whose place in the list is for our own address. */
export function takeStop(h: Uint8Array, f: Found, pointer: number, address: Ip4): void {
  writeIp(h, f.source + pointer - 1, address);
  h[f.source + 2] = pointer + 4;
}
