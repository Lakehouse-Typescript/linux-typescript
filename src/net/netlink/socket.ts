/** Netlink sockets, see netlink(7). What the messages mean is up to the protocol. */
import type { TaskContext } from '../../kernel/context.ts';
import { CAP_NET_ADMIN } from '../../kernel/cred.ts';
import {
  EADDRINUSE, EAGAIN, EBUSY, ECONNREFUSED, EINVAL, EMSGSIZE, ENOBUFS, ENODATA, ENOPROTOOPT, EOPNOTSUPP, EPERM, Errno, fail,
} from '../../kernel/errno.ts';
import type { Maybe } from '../../kernel/wait.ts';
import { POLLERR, POLLIN, POLLOUT, POLLRDNORM, POLLWRBAND, POLLWRNORM } from '../../kernel/wait.ts';
import { StructReader, StructWriter } from '../../lib/struct.ts';
import { addTimestamp, control32, parseControl } from '../cmsg.ts';
import { AF_NETLINK, MSG_ERRQUEUE, MSG_OOB, SCM_CREDENTIALS, SOL_SOCKET } from '../constants.ts';
import { contextOfMessage } from '../filter.ts';
import { Inbox } from '../inbox.ts';
import type { NetNamespace } from '../namespace.ts';
import { addressFamily } from '../sockaddr.ts';
import type { OptionInput, OptionValue } from '../sockopt.ts';
import { chargeFor, Socket } from '../socket.ts';
import type { Message } from '../socket.ts';
import { Refusal, Writer } from './attributes.ts';

const SOL_NETLINK = 270;
const NETLINK_ADD_MEMBERSHIP = 1;
const NETLINK_DROP_MEMBERSHIP = 2;
const NETLINK_PKTINFO = 3;
const NETLINK_BROADCAST_ERROR = 4;
const NETLINK_NO_ENOBUFS = 5;
const NETLINK_LISTEN_ALL_NSID = 8;
const NETLINK_LIST_MEMBERSHIPS = 9;
const NETLINK_CAP_ACK = 10;
const NETLINK_EXT_ACK = 11;
const NETLINK_GET_STRICT_CHK = 12;

export const NLM_F_REQUEST = 0x1;
export const NLM_F_MULTI = 0x2;
export const NLM_F_ACK = 0x4;
export const NLM_F_ECHO = 0x8;
export const NLM_F_DUMP_FILTERED = 0x20;
export const NLM_F_ROOT = 0x100;
export const NLM_F_MATCH = 0x200;
export const NLM_F_DUMP = NLM_F_ROOT | NLM_F_MATCH;
export const NLM_F_REPLACE = 0x100;
export const NLM_F_EXCL = 0x200;
export const NLM_F_CREATE = 0x400;
export const NLM_F_APPEND = 0x800;
export const NLM_F_NONREC = 0x100;
export const NLM_F_BULK = 0x200;
const NLM_F_CAPPED = 0x100;
const NLM_F_ACK_TLVS = 0x200;

const NLMSG_ERROR = 2;
const NLMSG_DONE = 3;
/** Types below are for the transport itself. */
const NLMSG_MIN_TYPE = 16;
const HEADER = 16;

const NLMSGERR_ATTR_MSG = 1;
const NLMSGERR_ATTR_OFFS = 2;

/** First size of a datagram with the answer to a dump, and the biggest. */
const SMALL_DUMP = 3776;
const BIG_DUMP = 32768;

/** A message without its header. */
export interface Reply {
  type: number;
  flags?: number;
  body: Uint8Array;
}
export interface Request {
  task: TaskContext;
  sock: NetlinkSocket;
  type: number;
  flags: number;
  seq: number;
  /** Port that the program put into the header. */
  pid: number;
  /** Everything behind the header. */
  body: Uint8Array;
}
/**
 * Answers of the kernel: nothing, a few messages, or a stream of them that is
 * read bit by bit. `filtered` says whether a mark tells that something was left
 * out, in all messages, or not in the one that ends the dump (`entries`).
 * With `joined` the end comes along with the last of them.
 */
export type Answer = Reply[] | { dump: Iterable<Reply>; filtered?: boolean | 'entries'; joined?: boolean } | void;

/** The kernel's end of a protocol. */
export interface Protocol {
  /** Number of multicast groups. */
  readonly groups: number;
  /** Groups that programs without privileges may listen to. */
  readonly open: boolean;
  /** Whether programs without privileges may send to other programs. */
  readonly chat: boolean;
  /** The kernel does not listen, so that sending to it fails. */
  readonly deaf?: boolean;
  /** The kernel only listens in the first network namespace. */
  readonly onlyFirst?: boolean;
  /** One datagram of a program. */
  request(r: Request): Answer;
  /** Sees whole datagrams first, for protocols with batches. Returns false for one that is nothing special. */
  batch?(sock: NetlinkSocket, task: TaskContext, data: Uint8Array): boolean;
  /** A socket is gone. */
  closed?(sock: NetlinkSocket): void;
  /** Someone joined or left a group. */
  membership?(ns: NetNamespace): void;
}

export function encode(r: Reply, seq: number, pid: number, flags = 0): Uint8Array {
  const w = new Writer();
  w.w(HEADER + r.body.length).h(r.type).h((r.flags ?? 0) | flags).w(seq).w(pid).raw(r.body);
  return w.finish();
}

interface Dump {
  source: Iterator<Reply>;
  seq: number;
  flags: number;
  /** The flags of the message that ends it. */
  last: number;
  joined: boolean;
  /** Did not fit into the last datagram. */
  next: Uint8Array | null;
}

export class NetlinkSocket extends Socket {
  readonly hub: NetlinkHub;
  readonly kind: Protocol;
  /** Address of this socket, 0 as long as it has none. */
  port = 0;
  bound = false;
  /** Whether it ever had to do with groups. */
  private grouped = false;
  private peer: { port: number; groups: number } | null = null;
  readonly groups = new Set<number>();
  private readonly inbox: Inbox<{ port: number; group: number; stamp: bigint }>;
  private dump: Dump | null = null;
  private dumpSize = SMALL_DUMP;
  private wantGroup = false;
  private broadcastError = false;
  noOverrunError = false;
  /** Hears about devices in all namespaces that have a number here. */
  allNamespaces = false;
  private capAck = false;
  extendedAck = false;
  /** NETLINK_GET_STRICT_CHK: filters in dump requests count. */
  strict = false;
  /** For protocols that keep something per socket. */
  state: unknown = null;

  constructor(task: TaskContext | null, ns: NetNamespace, type: number, protocol: number, kind: Protocol) {
    super(task, ns, AF_NETLINK, type, protocol);
    this.hub = NetlinkHub.of(ns);
    this.kind = kind;
    this.inbox = new Inbox(this, (from, m) => {
      m.name = netlinkName(from.port, from.group === 0 || from.group > 32 ? 0 : 1 << (from.group - 1));
      if (this.wantGroup) m.controls.push(control32(SOL_NETLINK, NETLINK_PKTINFO, from.group));
      if (this.passCredentials) m.controls.push({ level: SOL_SOCKET, type: SCM_CREDENTIALS, data: new Uint8Array(12), cred: { pid: () => from.port, uid: 0, gid: 0, groups: [] } });
      addTimestamp(this, m, from.stamp);
    });
    this.inbox.onTaken = () => this.refill();
  }

  // ---- addresses

  private autobind(task: TaskContext): void {
    let port = task.pid;
    while (this.hub.find(this.protocol, port)) port = 0x80000000 + new DataView(this.ns.kernel.random(4).buffer).getUint32(0) / 2 >>> 0;
    this.attach(port);
  }
  private attach(port: number): void {
    this.port = port;
    this.bound = true;
    this.hub.add(this);
  }
  private regrouped(): void {
    this.hub.regroup(this);
    this.kind.membership?.(this.ns);
  }
  private mayListen(task: TaskContext): boolean {
    return this.kind.open || task.capable(CAP_NET_ADMIN, this.ns.owner);
  }

  override bind(task: TaskContext, address: Uint8Array): void {
    if (address.length < 12 || addressFamily(address) !== AF_NETLINK) fail(EINVAL);
    const r = new StructReader(address).at(4);
    const port = r.u32();
    const groups = r.u32();
    if (groups !== 0 && !this.mayListen(task)) fail(EPERM);
    if (groups !== 0) this.grouped = true;
    if (this.bound && port !== this.port) fail(EINVAL);
    if (!this.bound) {
      if (port === 0) this.autobind(task);
      else if (this.hub.find(this.protocol, port)) fail(EADDRINUSE);
      else this.attach(port);
    }
    for (let g = 1; g <= Math.min(32, this.kind.groups); g++) {
      if (groups & (1 << (g - 1))) this.groups.add(g);
      else this.groups.delete(g);
    }
    this.regrouped();
  }
  override connect(task: TaskContext, address: Uint8Array): number {
    if (address.length < 2) fail(EINVAL);
    if (addressFamily(address) === 0) {
      this.peer = null;
      return 0;
    }
    if (address.length < 12 || addressFamily(address) !== AF_NETLINK) fail(EINVAL);
    const r = new StructReader(address).at(4);
    const peer = { port: r.u32(), groups: r.u32() };
    if ((peer.port || peer.groups) && !this.kind.chat && !task.capable(CAP_NET_ADMIN, this.ns.owner)) fail(EPERM);
    if (!this.bound) this.autobind(task);
    this.peer = peer;
    return 0;
  }
  override address(peer: boolean): Uint8Array {
    if (peer) return netlinkName(this.peer?.port ?? 0, this.peer?.groups ?? 0);
    let mask = 0;
    for (const g of this.groups) if (g <= 32) mask |= 1 << (g - 1);
    return netlinkName(this.port, mask);
  }

  // ---- sending

  override send(task: TaskContext, m: Message): Maybe<number> {
    if (m.flags & MSG_OOB) return -EOPNOTSUPP;
    if (m.data.left === 0) return -ENODATA;
    let to = this.peer ?? { port: 0, groups: 0 };
    if (m.name !== null && m.name.length > 0) {
      if (m.name.length < 12 || addressFamily(m.name) !== AF_NETLINK) return -EINVAL;
      const r = new StructReader(m.name).at(4);
      to = { port: r.u32(), groups: r.u32() };
      if ((to.port || to.groups) && !this.kind.chat && !task.capable(CAP_NET_ADMIN, this.ns.owner)) return -EPERM;
    }
    if (m.control) parseControl(m.control);
    if (!this.bound) this.autobind(task);
    if (m.data.left > this.sendBuffer - 32) return -EMSGSIZE;
    const data = m.data.takeAll();
    // A group is a bit mask here, and only the lowest one counts.
    const group = to.groups === 0 ? 0 : 32 - Math.clz32(to.groups & -to.groups);
    if (group !== 0) this.hub.publish(this.protocol, group, data, this.port, (s) => s === this || (to.port !== 0 && s.port === to.port));
    if (to.port === 0) {
      if (this.kind.deaf || (this.kind.onlyFirst && this.ns !== this.ns.stack.first)) return -ECONNREFUSED;
      this.toKernel(task, data);
      return data.length;
    }
    const other = this.hub.find(this.protocol, to.port);
    // A connected socket hears nobody but its peer.
    if (!other || (other.peer !== null && other.peer.port !== this.port)) return -ECONNREFUSED;
    const heard = other.hear(data, this.port, group);
    return heard < 0 ? -EAGAIN : heard;
  }

  private toKernel(task: TaskContext, data: Uint8Array): void {
    if (this.kind.batch?.(this, task, data)) return;
    this.each(data, (type, flags, seq, pid, message) => this.handle(task, type, flags, seq, pid, message));
  }
  /** Take a datagram apart. */
  each(data: Uint8Array, use: (type: number, flags: number, seq: number, pid: number, message: Uint8Array) => boolean | void): void {
    const dv = new DataView(data.buffer, data.byteOffset, data.length);
    let at = 0;
    while (at + HEADER <= data.length) {
      const length = dv.getUint32(at, true);
      if (length < HEADER || at + length > data.length) return;
      const message = data.subarray(at, at + length);
      const stop = use(dv.getUint16(at + 4, true), dv.getUint16(at + 6, true), dv.getUint32(at + 8, true), dv.getUint32(at + 12, true), message);
      if (stop) return;
      at += (length + 3) & ~3;
    }
  }

  private handle(task: TaskContext, type: number, flags: number, seq: number, pid: number, message: Uint8Array): void {
    const ack = (e: Refusal | null): void => {
      if (e !== null || flags & NLM_F_ACK) this.acknowledge(message, seq, e);
    };
    if (!(flags & NLM_F_REQUEST) || type < NLMSG_MIN_TYPE) return ack(null);
    try {
      const answer = this.kind.request({ task, sock: this, type, flags, seq, pid, body: message.subarray(HEADER) });
      if (answer && 'dump' in answer) {
        if (this.dump) return ack(new Refusal(EBUSY));
        this.dump = { source: answer.dump[Symbol.iterator](), seq, flags: NLM_F_MULTI | (answer.filtered ? NLM_F_DUMP_FILTERED : 0), last: NLM_F_MULTI | (answer.filtered === true ? NLM_F_DUMP_FILTERED : 0), joined: answer.joined ?? false, next: null };
        this.refill(true);
        return;
      }
      for (const r of answer ?? []) this.reply(encode(r, seq, this.port));
      ack(null);
    } catch (e) {
      ack(asRefusal(e));
    }
  }
  /** Queue a message from the kernel. Never lost, since the program asked for it. */
  reply(message: Uint8Array): void {
    message = this.filtered(message);
    if (message.length === 0) return;
    this.inbox.force({ port: 0, group: 0, stamp: this.stamp() }, message, chargeFor(message.length));
  }
  /** What the filter leaves of a message. */
  private filtered(data: Uint8Array): Uint8Array {
    return this.filter === null || data.length === 0 ? data : data.subarray(0, this.filter.program.run({ ...contextOfMessage(data), link: 0 }));
  }
  private stamp(): bigint {
    return this.timestamps || this.timestamping ? this.ns.kernel.realtime() : 0n;
  }

  /** NLMSG_ERROR, which also reports success. */
  acknowledge(message: Uint8Array, seq: number, e: Refusal | null): void {
    const w = new Writer();
    let flags = 0;
    w.w(-(e?.errno ?? 0));
    if (e === null || this.capAck) {
      flags |= NLM_F_CAPPED;
      w.raw(message.subarray(0, HEADER));
    } else w.raw(message).align();
    if (this.extendedAck && e !== null && (e.text !== '' || e.offset >= 0)) {
      flags |= NLM_F_ACK_TLVS;
      this.explain(w, e.text, e.offset);
    }
    this.reply(encode({ type: NLMSG_ERROR, flags, body: w.finish() }, seq, this.port));
  }

  private explain(w: Writer, text: string, offset: number): void {
    if (text !== '') w.text(NLMSGERR_ATTR_MSG, text);
    if (offset >= 0) w.u32(NLMSGERR_ATTR_OFFS, offset);
  }

  /** Put the next part of a dump into the queue once the last one was read. */
  private refill(first = false): void {
    const { dump } = this;
    if (!dump || (!first && this.inbox.length > 0)) return;
    const w = new Writer();
    try {
      for (;;) {
        let next = dump.next;
        dump.next = null;
        if (next === null) {
          const r = dump.source.next();
          if (r.done) break;
          next = encode(r.value, dump.seq, this.port, dump.flags);
        }
        if (w.length > 0 && w.length + next.length > this.dumpSize) {
          dump.next = next;
          this.reply(w.finish());
          return;
        }
        w.raw(next).align();
      }
      const end = encode({ type: NLMSG_DONE, flags: dump.last, body: new Uint8Array(4) }, dump.seq, this.port);
      if (w.length > 0 && !(dump.joined && w.length + end.length <= this.dumpSize)) {
        // Where the end comes separately, a dump is under way until the program has seen all of it.
        this.reply(w.finish());
        return;
      }
      this.dump = null;
      this.reply(w.raw(end).finish());
    } catch (e) {
      this.dump = null;
      const { errno, text, offset } = asRefusal(e);
      const last = new Writer().w(-errno);
      const explained = this.extendedAck && (text !== '' || offset >= 0);
      if (explained) this.explain(last, text, offset);
      this.reply(encode({ type: NLMSG_DONE, flags: dump.last | (explained ? NLM_F_ACK_TLVS : 0), body: last.finish() }, dump.seq, this.port));
    }
  }

  // ---- receiving

  /** A message from another program or for a group. Returns its length as the sender shall see it, or -1 when it was lost. */
  hear(data: Uint8Array, from: number, group: number): number {
    const { length } = data;
    data = this.filtered(data);
    if (data.length === 0) return length;
    if (this.inbox.push({ port: from, group, stamp: this.stamp() }, data, chargeFor(data.length))) return data.length;
    if (!this.noOverrunError && group !== 0) this.setError(ENOBUFS);
    return -1;
  }
  override receive(task: TaskContext, m: Message): Maybe<number> {
    if (m.flags & MSG_OOB) return -EOPNOTSUPP;
    if (m.flags & MSG_ERRQUEUE) return -EAGAIN;
    this.dumpSize = Math.min(BIG_DUMP, Math.max(this.dumpSize, m.data.left));
    return this.inbox.receive(task, m);
  }
  override poll(): number {
    let events = POLLOUT | POLLWRNORM | POLLWRBAND;
    if (this.inbox.length > 0) events |= POLLIN | POLLRDNORM;
    if (this.pendingError) events |= POLLERR;
    return events;
  }

  // ---- options

  /** NDIAG_FLAG_* for `ss`. */
  get diagFlags(): number {
    return (this.dump ? 1 : 0) | (this.wantGroup ? 2 : 0) | (this.broadcastError ? 4 : 0) | (this.noOverrunError ? 8 : 0) | (this.allNamespaces ? 16 : 0) | (this.capAck ? 32 : 0);
  }
  private option(name: number, on: boolean): boolean {
    switch (name) {
      case NETLINK_PKTINFO: this.wantGroup = on; break;
      case NETLINK_BROADCAST_ERROR: this.broadcastError = on; break;
      case NETLINK_NO_ENOBUFS: this.noOverrunError = on; break;
      case NETLINK_LISTEN_ALL_NSID: this.allNamespaces = on; break;
      case NETLINK_CAP_ACK: this.capAck = on; break;
      case NETLINK_EXT_ACK: this.extendedAck = on; break;
      case NETLINK_GET_STRICT_CHK: this.strict = on; break;
      default: return false;
    }
    return true;
  }
  protected override setLevelOption(task: TaskContext, level: number, name: number, input: OptionInput): void {
    if (level !== SOL_NETLINK) fail(ENOPROTOOPT);
    const v = input.length >= 4 ? input.int() : 0;
    if (name === NETLINK_ADD_MEMBERSHIP || name === NETLINK_DROP_MEMBERSHIP) {
      if (!this.mayListen(task)) fail(EPERM);
      if (v < 1 || v > this.kind.groups) fail(EINVAL);
      if (name === NETLINK_ADD_MEMBERSHIP) this.groups.add(v);
      else this.groups.delete(v);
      this.grouped = true;
      this.regrouped();
      return;
    }
    if (!this.option(name, v !== 0)) fail(ENOPROTOOPT);
  }
  protected override getLevelOption(_task: TaskContext, level: number, name: number, length: number): OptionValue {
    if (level !== SOL_NETLINK) fail(ENOPROTOOPT);
    const flag = (on: boolean): number => (length < 4 ? fail(EINVAL) : on ? 1 : 0);
    switch (name) {
      case NETLINK_PKTINFO: return flag(this.wantGroup);
      case NETLINK_BROADCAST_ERROR: return flag(this.broadcastError);
      case NETLINK_NO_ENOBUFS: return flag(this.noOverrunError);
      case NETLINK_LISTEN_ALL_NSID: return flag(this.allNamespaces);
      case NETLINK_CAP_ACK: return flag(this.capAck);
      case NETLINK_EXT_ACK: return flag(this.extendedAck);
      case NETLINK_GET_STRICT_CHK: return flag(this.strict);
      case NETLINK_LIST_MEMBERSHIPS: {
        // Sockets that never cared about groups have no list.
        if (!this.grouped) return new Uint8Array(0);
        const words = new Uint32Array(this.kind.groups > 32 ? Math.ceil(this.kind.groups / 64) * 2 : 1);
        const w = new StructWriter(words.length * 4);
        for (const g of this.groups) words[(g - 1) >> 5]! |= 1 << ((g - 1) & 31);
        for (const x of words) w.u32(x);
        return w.bytes;
      }
      default: return fail(ENOPROTOOPT);
    }
  }
  override get queued(): [number, number] {
    return [this.inbox.charge, 0];
  }
  protected override shut(): void {
    this.dump = null;
    this.inbox.clear();
    this.groups.clear();
    this.hub.remove(this);
    this.regrouped();
    this.kind.closed?.(this);
  }
}

export function asRefusal(e: unknown): Refusal {
  if (e instanceof Refusal) return e;
  if (e instanceof Errno) return new Refusal(e.errno);
  throw e;
}

function netlinkName(port: number, groups: number): Uint8Array {
  return new StructWriter(12).u16(AF_NETLINK).u16(0).u32(port).u32(groups).bytes;
}

/** All netlink sockets of a namespace. */
export class NetlinkHub {
  private readonly ns: NetNamespace;
  private readonly sockets = new Map<number, Map<number, NetlinkSocket>>();
  private readonly members = new Set<NetlinkSocket>();

  constructor(ns: NetNamespace) {
    this.ns = ns;
  }
  static of(ns: NetNamespace): NetlinkHub {
    return (ns.netlink ??= new NetlinkHub(ns));
  }
  find(protocol: number, port: number): NetlinkSocket | undefined {
    return this.sockets.get(protocol)?.get(port);
  }
  add(s: NetlinkSocket): void {
    let map = this.sockets.get(s.protocol);
    if (!map) this.sockets.set(s.protocol, (map = new Map()));
    map.set(s.port, s);
  }
  remove(s: NetlinkSocket): void {
    if (s.bound) this.sockets.get(s.protocol)?.delete(s.port);
  }
  /** Called after a socket joined or left groups. Members only hear something once they have an address. */
  regroup(s: NetlinkSocket): void {
    if (s.groups.size > 0) this.members.add(s);
    else this.members.delete(s);
  }
  listening(protocol: number, group: number): boolean {
    for (const s of this.members) if (s.protocol === protocol && s.groups.has(group)) return true;
    return false;
  }
  /** Send to everybody who joined a group. */
  publish(protocol: number, group: number, data: Uint8Array, from = 0, except: ((s: NetlinkSocket) => boolean) | null = null): number {
    let reached = 0;
    for (const s of [...this.members]) {
      if (!s.bound || s.protocol !== protocol || !s.groups.has(group) || except?.(s)) continue;
      if (s.hear(data, from, group) >= 0) reached++;
    }
    return reached;
  }
  /** The request that is being worked on. Notifications name its sender and number. */
  cause: Request | null = null;
  publishReply(protocol: number, group: number, r: Reply): void {
    this.publish(protocol, group, encode(r, this.cause?.seq ?? 0, this.cause?.sock.port ?? 0));
  }
  /** /proc/net/netlink */
  table(): string {
    let out = 'sk               Eth Pid        Groups   Rmem     Wmem     Dump  Locks    Drops    Inode\n';
    for (const s of this.ns.sockets) {
      if (!(s instanceof NetlinkSocket)) continue;
      let mask = 0;
      for (const g of s.groups) if (g <= 32) mask |= 1 << (g - 1);
      const row: [string | number, number][] = [
        [(0x5a5a0000 + s.cookie).toString(16).padStart(16, '0'), 16], [s.protocol, 3], [s.port, 10], [(mask >>> 0).toString(16).padStart(8, '0'), 8],
        [s.memory[0], 8], [0, 8], [0, 5], [s.useCount + 1, 8], [s.drops, 8], [s.inode.ino, 8],
      ];
      out += `${row.map(([v, n]) => String(v).padEnd(n)).join(' ')}\n`;
    }
    return out;
  }
}
