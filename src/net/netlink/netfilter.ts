/** NETLINK_NETFILTER, which several parts of the packet filter share. */
import type { TaskContext } from '../../kernel/context.ts';
import { CAP_NET_ADMIN } from '../../kernel/cred.ts';
import { EBUSY, EINVAL, ENODEV, ENOENT, EOPNOTSUPP, EPERM, EPROTONOSUPPORT, ERANGE, fail } from '../../kernel/errno.ts';
import type { ByteString } from '../../lib/bytes.ts';
import type { NetNamespace } from '../namespace.ts';
import { hasExtension } from '../nf/compat.ts';
import { PacketFilter } from '../nf/filter.ts';
import { TABLE_OWNER, TABLE_PERSIST } from '../nf/ruleset.ts';
import { FULL_RANGE } from '../nf/watchers.ts';
import { Attributes, Refusal, Writer } from './attributes.ts';
import { announceFlows, answerConntrack, answerExpect, SUBSYS_CONNTRACK, SUBSYS_EXPECT } from './conntrack.ts';
import { answer, describeGeneration, SUBSYS_NFTABLES, Transaction } from './nftables.ts';
import type { Step } from './nftables.ts';
import { asRefusal, encode, NetlinkHub, NLM_F_ACK, NLM_F_DUMP, NLM_F_ECHO, NLM_F_REQUEST, NLM_F_MULTI } from './socket.ts';
import type { Answer, NetlinkSocket, Protocol, Request } from './socket.ts';
import { tracer } from './trace.ts';

const PROTOCOL = 12;
const GROUP_NFTABLES = 7;
const GROUP_TRACE = 9;

const SUBSYS_LOG = 4;
const SUBSYS_IPSET = 6;
const SUBSYS_ACCOUNT = 7;
const SUBSYS_TIMEOUT = 8;
const SUBSYS_COMPAT = 11;

const BATCH_BEGIN = 0x10;
const BATCH_END = 0x11;
/** What a batch gets that was made for other rules than there are now. */
const ERESTART = 85;
/** Both leave what is documented for programs, but this is what they see. */
const IPSET_ERR_PROTOCOL = 4097;
const ENOTSUPP = 524;

const HEADER = 16;
/** Family, version and a number whose meaning depends. */
const FAMILY_HEADER = 4;

const mayChange = (task: TaskContext, ns: NetNamespace): boolean => task.capable(CAP_NET_ADMIN, ns.owner);

// ---- batches

interface Result {
  message: Uint8Array;
  seq: number;
  flags: number;
  error: Refusal | null;
  /** Null when it is not about nf_tables. */
  step: Step | null;
}

function attempt(filter: PacketFilter, results: Result[], careful: boolean): Transaction {
  const t = new Transaction(filter, careful);
  for (const r of results) {
    r.error = null;
    try {
      t.apply(r.step ?? fail(EINVAL));
    } catch (e) {
      r.error = asRefusal(e);
    }
  }
  if (results.length > 0 && results.every((r) => r.error === null)) {
    try {
      t.check();
    } catch (e) {
      results.at(-1)!.error = asRefusal(e);
    }
  }
  return t;
}

function runBatch(sock: NetlinkSocket, task: TaskContext, data: Uint8Array): void {
  const { ns } = sock;
  const filter = PacketFilter.of(ns);
  const results: Result[] = [];
  let begun = false;
  let ended = false;
  const refuseAll = (message: Uint8Array, seq: number, errno: number): true => {
    sock.acknowledge(message, seq, new Refusal(errno));
    return true;
  };
  let refused = false;
  sock.each(data, (type, flags, seq, _pid, message) => {
    const body = message.subarray(HEADER);
    if (!begun) {
      begun = true;
      if (!mayChange(task, ns)) return (refused = refuseAll(message, seq, EPERM));
      if (body.length < FAMILY_HEADER || ((body[2]! << 8) | body[3]!) !== SUBSYS_NFTABLES) return (refused = refuseAll(message, seq, EINVAL));
      const wanted = new Attributes(body.subarray(FAMILY_HEADER)).get(1);
      if (wanted && wanted.be32 !== filter.generation) return (refused = refuseAll(message, seq, ERESTART));
      return false;
    }
    if (type === BATCH_END) return (ended = true);
    if (body.length < FAMILY_HEADER) return false;
    const known = flags & NLM_F_REQUEST && type >> 8 === SUBSYS_NFTABLES;
    const attributes = new Attributes(body.subarray(FAMILY_HEADER), HEADER + FAMILY_HEADER);
    results.push({ message, seq, flags, error: null, step: known ? { type: type & 255, flags, family: body[0]!, attributes, sock } : null });
    return false;
  });
  if (refused) return;
  let t = attempt(filter, results, false);
  // Only when something is wrong it is worth to find out which message did it.
  if (results.some((r) => r.error !== null)) {
    t.abort(true);
    t = attempt(filter, results, true);
  }
  if (!ended || results.some((r) => r.error !== null)) t.abort();
  else if (t.events.length > 0) {
    filter.rebuild();
    filter.generation = (filter.generation + 1) >>> 0 || 1;
    announce(filter, sock, task.comm ?? '', t, new Map(results.map((r) => [r.step!, r.seq])));
  }
  for (const r of results) if (r.error !== null || r.flags & NLM_F_ACK) sock.acknowledge(r.message, r.seq, r.error);
}

/** Tell everybody who joined the group, and the sender when it asked for that. */
function announce(filter: PacketFilter, sock: NetlinkSocket, comm: string, t: Transaction, numbers: Map<Step, number>): void {
  const hub = NetlinkHub.of(filter.ns);
  const listening = hub.listening(PROTOCOL, GROUP_NFTABLES);
  let echoed = false;
  let last = 0;
  for (const { step, reply } of t.events) {
    last = numbers.get(step) ?? last;
    const echo = (step.flags & NLM_F_ECHO) !== 0;
    if (!echo && !listening) continue;
    const bytes = encode(reply, last, sock.port);
    if (listening) hub.publish(PROTOCOL, GROUP_NFTABLES, bytes, 0, (s) => echo && s === sock);
    if (echo) sock.reply(bytes);
    echoed ||= echo;
  }
  if (!echoed && !listening) return;
  const bytes = encode(describeGeneration(filter, sock, comm), last, sock.port);
  if (listening) hub.publish(PROTOCOL, GROUP_NFTABLES, bytes, 0, (s) => echoed && s === sock);
  if (echoed) sock.reply(bytes);
}

// ---- the other parts

/** Programs that want to hear about logged packets, see libnetfilter_log. */
function configureLog(filter: PacketFilter, sock: NetlinkSocket, type: number, family: number, group: number, a: Attributes): void {
  if (type !== 1) fail(type === 0 ? ENOTSUPP : EINVAL);
  if (a.has(1) && a.get(1)!.bytes.length < 1) fail(ERANGE);
  if (a.has(2) && a.get(2)!.bytes.length < 6) fail(ERANGE);
  const command = a.get(1)?.u8;
  const { watchers } = filter;
  const { loggers } = filter.ns.sysctl;
  // Who logs what the kernel itself finds strange about a protocol.
  if (command === 3 || command === 4) {
    if (family < loggers.length) loggers[family] = command === 3 ? 'nfnetlink_log' : 'NONE';
    else if (command === 3) fail(EINVAL);
    return;
  }
  const known = watchers.get(group);
  if (known && known.sock !== sock) fail(EPERM);
  if (command === 1) {
    if (known) fail(EBUSY);
    watchers.bind(group, sock);
  } else if (command === 2) {
    if (!known) fail(ENODEV);
    watchers.unbind(group);
    return;
  } else if (command !== undefined) fail(ENOTSUPP);
  const w = watchers.get(group) ?? fail(ENODEV);
  const flags = a.get(6)?.be16 ?? w.flags;
  // Connections with each packet are not offered.
  if (flags & ~3) fail(EOPNOTSUPP);
  w.flags = flags;
  const mode = a.get(2);
  if (mode) {
    w.range = Math.min(mode.be32 || FULL_RANGE, FULL_RANGE);
    w.mode = mode.bytes[4]!;
  }
  w.bufferSize = a.get(3)?.be32 ?? w.bufferSize;
  w.patience = a.get(4)?.be32 ?? w.patience;
  w.threshold = a.get(5)?.be32 ?? w.threshold;
}

/** Does this kernel know that extension of iptables? */
function askExtension(family: number, a: Attributes): Answer {
  const name: ByteString = a.need(1).text;
  const [revision, target] = [a.need(2).be32, a.need(3).be32];
  if (!hasExtension(target === 1, name, revision)) return fail([0, 1, 2, 3, 4].some((r) => hasExtension(target === 1, name, r)) ? EPROTONOSUPPORT : ENOENT);
  const w = new Writer().b(family).b(0).n(0).text(1, name).be32(2, revision).be32(3, target);
  return [{ type: SUBSYS_COMPAT << 8, flags: NLM_F_MULTI, body: w.finish() }];
}

function dispatch(r: Request): Answer {
  const { sock, task, body } = r;
  if (!mayChange(task, sock.ns)) return fail(EPERM);
  if (body.length < FAMILY_HEADER) return;
  const [subsystem, type] = [r.type >> 8, r.type & 255];
  if (subsystem === 0) return;
  const family = body[0]!;
  const a = new Attributes(body.subarray(FAMILY_HEADER), HEADER + FAMILY_HEADER);
  const dumping = (r.flags & NLM_F_DUMP) === NLM_F_DUMP;
  const filter = PacketFilter.of(sock.ns);
  switch (subsystem) {
    case SUBSYS_NFTABLES: return answer(filter, sock, task.comm ?? '', type, family, a, dumping);
    case SUBSYS_CONNTRACK: return answerConntrack(filter, type, r.flags, family, a, dumping);
    case SUBSYS_EXPECT: return answerExpect(type, a, dumping);
    case SUBSYS_COMPAT: return type === 0 ? askExtension(family, a) : fail(EINVAL);
    case SUBSYS_LOG: return configureLog(filter, sock, type, body[0]!, (body[2]! << 8) | body[3]!, a);
    case SUBSYS_IPSET: return fail(IPSET_ERR_PROTOCOL);
    case SUBSYS_ACCOUNT: case SUBSYS_TIMEOUT: return dumping ? { dump: [] } : fail(type === 1 ? ENOENT : EOPNOTSUPP);
    default: return fail(EINVAL);
  }
}

export const netfilterProtocol: Protocol = {
  groups: 32,
  open: false,
  chat: false,
  request(r) {
    const hub = NetlinkHub.of(r.sock.ns);
    hub.cause = r;
    try {
      return dispatch(r);
    } finally {
      hub.cause = null;
    }
  },
  batch(sock, task, data) {
    if (data.length < HEADER || (data[4]! | (data[5]! << 8)) !== BATCH_BEGIN) return false;
    runBatch(sock, task, data);
    return true;
  },
  membership(ns) {
    const hub = NetlinkHub.of(ns);
    const listening = Array.from({ length: GROUP_TRACE }, (_, i) => hub.listening(PROTOCOL, i + 1));
    if (!ns.filter && !listening.includes(true)) return;
    const filter = PacketFilter.of(ns);
    announceFlows(filter);
    filter.tracer = listening[GROUP_TRACE - 1] ? tracer(filter, (bytes) => hub.publish(PROTOCOL, GROUP_TRACE, bytes)) : null;
  },
  closed(sock) {
    const filter = sock.ns.filter as PacketFilter | null;
    if (!filter || sock.port === 0) return;
    // Tables that belong to a program go with it.
    const t = new Transaction(filter, false);
    const step: Step = { type: 2, flags: 0, family: 0, attributes: new Attributes(new Uint8Array()), sock };
    for (const table of [...filter.tables]) {
      if (table.owner !== sock.port) continue;
      if (table.flags & TABLE_PERSIST) {
        table.owner = 0;
        table.flags &= ~TABLE_OWNER;
      } else t.dropTable(step, table);
    }
    if (t.events.length === 0) return;
    filter.rebuild();
    filter.generation++;
    announce(filter, sock, '', t, new Map());
  },
};
