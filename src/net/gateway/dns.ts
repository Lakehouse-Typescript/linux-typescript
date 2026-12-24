/** A DNS server that asks the host, RFC 1035. Enough for stub resolvers: one question per query, no recursion of its own. */
import { get16, put16, put32 } from '../checksum.ts';
import { ipBytes, parseIp } from '../addr.ts';
import type { HostNetwork, HostRecord } from './host.ts';

const TYPES: Record<number, string> = {
  1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV', 35: 'NAPTR', 257: 'CAA',
};
const NUMBERS = new Map(Object.entries(TYPES).map(([n, name]) => [name, Number(n)]));
const CLASS_IN = 1;
const TYPE_OPT = 41;
const HEADER = 12;

// Response codes.
const FORMERR = 1;
const SERVFAIL = 2;
const NXDOMAIN = 3;
const NOTIMP = 4;

const QR = 0x8000;
const TC = 0x0200;
const RD = 0x0100;
const RA = 0x0080;
/** Without EDNS, an answer over UDP may have 512 bytes. */
const PLAIN_LIMIT = 512;
const EDNS_LIMIT = 1232;

export interface DnsQuery {
  id: number;
  flags: number;
  name: string;
  type: number;
  class: number;
  /** The question as it was sent, to be repeated in the answer. */
  question: Uint8Array;
  /** Largest answer that the client takes over UDP. */
  limit: number;
  edns: boolean;
}

/** Null when it is not a query at all, a number when it can only be answered with an error. */
export function readQuery(b: Uint8Array): DnsQuery | null {
  if (b.length < HEADER) return null;
  const flags = get16(b, 2);
  if (flags & QR) return null;
  const q: DnsQuery = { id: get16(b, 0), flags, name: '', type: 0, class: 0, question: new Uint8Array(0), limit: PLAIN_LIMIT, edns: false };
  if (get16(b, 4) !== 1) return q;
  const labels: string[] = [];
  let at = HEADER;
  for (;;) {
    const n = b[at];
    if (n === undefined || n > 63 || at + 1 + n > b.length) return q;
    at++;
    if (n === 0) break;
    labels.push(String.fromCharCode(...b.subarray(at, at + n)));
    at += n;
  }
  if (at + 4 > b.length) return q;
  q.type = get16(b, at);
  q.class = get16(b, at + 2);
  q.name = labels.join('.');
  q.question = b.slice(HEADER, at + 4);
  at += 4;
  // The only additional record that matters says how much fits into an answer.
  if (get16(b, 10) > 0 && b[at] === 0 && at + 11 <= b.length && get16(b, at + 1) === TYPE_OPT) {
    q.edns = true;
    q.limit = Math.min(EDNS_LIMIT, Math.max(PLAIN_LIMIT, get16(b, at + 3)));
  }
  return q;
}

/** Ask the host and build the answer. `limit` is how long it may be. */
export async function answer(host: Pick<HostNetwork, 'resolve'>, q: DnsQuery, limit: number): Promise<Uint8Array> {
  if (q.question.length === 0) return reply(q, FORMERR, [], limit);
  if ((q.flags >> 11) & 15) return reply(q, NOTIMP, [], limit);
  const type = TYPES[q.type];
  // An empty answer is what a server gives that knows the name but has no such record.
  if (!type || q.class !== CLASS_IN) return reply(q, 0, [], limit);
  try {
    const records = await host.resolve(q.name, type);
    return reply(q, 0, records.map(encodeRecord), limit);
  } catch (e) {
    const code = (e as { code?: string }).code;
    return reply(q, code === 'ENOTFOUND' ? NXDOMAIN : code === 'ENODATA' ? 0 : SERVFAIL, [], limit);
  }
}

/** Records are preceded by the name of the question, as a pointer to it. */
function reply(q: DnsQuery, code: number, records: Uint8Array[], limit: number): Uint8Array {
  const opt = q.edns ? 11 : 0;
  let size = HEADER + q.question.length + opt;
  let count = 0;
  for (const r of records) {
    if (size + r.length > limit) break;
    size += r.length;
    count++;
  }
  const b = new Uint8Array(size);
  put16(b, 0, q.id);
  put16(b, 2, QR | (q.flags & (0x7800 | RD)) | RA | (count < records.length ? TC : 0) | code);
  put16(b, 4, q.question.length > 0 ? 1 : 0);
  put16(b, 6, count);
  put16(b, 10, q.edns ? 1 : 0);
  b.set(q.question, HEADER);
  let at = HEADER + q.question.length;
  for (const r of records.slice(0, count)) {
    b.set(r, at);
    at += r.length;
  }
  if (q.edns) {
    put16(b, at + 1, TYPE_OPT);
    put16(b, at + 3, EDNS_LIMIT);
  }
  return b;
}

const name = (text: unknown): number[] => {
  const out: number[] = [];
  for (const label of String(text).split('.')) if (label !== '') out.push(Math.min(63, label.length), ...[...label.slice(0, 63)].map((c) => c.charCodeAt(0) & 255));
  return [...out, 0];
};
const n16 = (v: unknown): number[] => [(Number(v) >> 8) & 255, Number(v) & 255];
const n32 = (v: unknown): number[] => [...n16(Number(v) >>> 16), ...n16(v)];
const text = (v: unknown): number[] => {
  const s = [...String(v)].map((c) => c.charCodeAt(0) & 255);
  const out: number[] = [];
  do out.push(Math.min(s.length, 255), ...s.splice(0, 255));
  while (s.length > 0);
  return out;
};

/** The value of a record in the form that node:dns uses, as it goes over the wire. */
function encodeValue(r: HostRecord): number[] {
  const v = r.value as Record<string, unknown>;
  switch (r.type) {
    case 'A':
    case 'AAAA': return [...ipBytes(parseIp(String(r.value)) ?? 0)];
    case 'NS':
    case 'CNAME':
    case 'PTR': return name(r.value);
    case 'MX': return [...n16(v.priority), ...name(v.exchange)];
    case 'TXT': return (Array.isArray(r.value) ? r.value : [r.value]).flatMap(text);
    case 'SRV': return [...n16(v.priority), ...n16(v.weight), ...n16(v.port), ...name(v.name)];
    case 'SOA': return [...name(v.nsname), ...name(v.hostmaster), ...n32(v.serial), ...n32(v.refresh), ...n32(v.retry), ...n32(v.expire), ...n32(v.minttl)];
    case 'NAPTR': return [...n16(v.order), ...n16(v.preference), ...text(v.flags), ...text(v.service), ...text(v.regexp), ...name(v.replacement)];
    case 'CAA': {
      const tag = ['issue', 'issuewild', 'iodef', 'contactemail', 'contactphone'].find((t) => t in v) ?? 'issue';
      return [Number(v.critical) || 0, tag.length, ...[...tag].map((c) => c.charCodeAt(0)), ...[...String(v[tag] ?? '')].map((c) => c.charCodeAt(0) & 255)];
    }
    default: return [];
  }
}
function encodeRecord(r: HostRecord): Uint8Array {
  const value = encodeValue(r);
  const b = new Uint8Array(12 + value.length);
  put16(b, 0, 0xc000 | HEADER);
  put16(b, 2, NUMBERS.get(r.type) ?? 0);
  put16(b, 4, CLASS_IN);
  put32(b, 6, Math.max(0, Math.min(r.ttl, 0x7fffffff)));
  put16(b, 10, value.length);
  b.set(value, 12);
  return b;
}

/** Over TCP every message has its length in front, RFC 1035 4.2.2. Returns the messages that are complete and the rest. */
export function splitMessages(b: Uint8Array): { messages: Uint8Array[]; rest: Uint8Array } {
  const messages: Uint8Array[] = [];
  let at = 0;
  while (at + 2 <= b.length && at + 2 + get16(b, at) <= b.length) {
    const n = get16(b, at);
    messages.push(b.subarray(at + 2, at + 2 + n));
    at += 2 + n;
  }
  return { messages, rest: b.slice(at) };
}
export function withLength(b: Uint8Array): Uint8Array {
  const out = new Uint8Array(b.length + 2);
  put16(out, 0, b.length);
  out.set(b, 2);
  return out;
}
