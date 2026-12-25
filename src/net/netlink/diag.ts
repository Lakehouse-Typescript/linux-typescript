/** NETLINK_SOCK_DIAG: lists of sockets for `ss`, see sock_diag(7) and the comments in linux/inet_diag.h. */
import { CAP_NET_ADMIN } from '../../kernel/cred.ts';
import { ECONNABORTED, EINVAL, ENOENT, EOPNOTSUPP, EPERM, ESTALE } from '../../kernel/errno.ts';
import { devMajor, devMinor } from '../../fs/vfs.ts';
import { toBytes } from '../../lib/bytes.ts';
import { StructWriter } from '../../lib/struct.ts';
import { fromMapped, inNetwork, ipBytes, isMapped, readIp4, readIp6 } from '../addr.ts';
import type { Ip } from '../addr.ts';
import * as C from '../constants.ts';
import { InetSocket } from '../inet.ts';
import type { NetNamespace } from '../namespace.ts';
import { PacketSocket } from '../packet-socket.ts';
import { runningTimer } from '../procfs.ts';
import type { Socket } from '../socket.ts';
import type { Conn } from '../tcp/conn.ts';
import { tcpInfo } from '../tcp/options.ts';
import { TcpSocket } from '../tcp/socket.ts';
import { CLOSE, ESTABLISHED, FIN_WAIT2, LISTEN, SYN_RECV, TIME_WAIT } from '../tcp/states.ts';
import { UdpSocket } from '../udp.ts';
import { UnixSocket } from '../unix.ts';
import { refuse, Writer } from './attributes.ts';
import { NetlinkSocket, NLM_F_DUMP } from './socket.ts';
import type { Answer, Protocol, Reply, Request } from './socket.ts';

const TCPDIAG_GETSOCK = 18;
const SOCK_DIAG_BY_FAMILY = 20;
const SOCK_DESTROY = 21;
const NO_COOKIE = 0xffffffff;

const view = (b: Uint8Array): DataView => new DataView(b.buffer, b.byteOffset, b.length);

export const diagProtocol: Protocol = {
  groups: 4,
  open: true,
  chat: false,
  request(r): Answer {
    if (r.type === TCPDIAG_GETSOCK) return inet(legacy(r), r);
    if (r.type !== SOCK_DIAG_BY_FAMILY && r.type !== SOCK_DESTROY) return refuse(EINVAL);
    if (r.body.length < 2) refuse(EINVAL);
    const dumping = (r.flags & NLM_F_DUMP) === NLM_F_DUMP;
    const family = r.body[0]!;
    if (r.type === SOCK_DESTROY && family !== C.AF_INET && family !== C.AF_INET6) refuse(EOPNOTSUPP);
    switch (family) {
      case C.AF_INET:
      case C.AF_INET6: {
        if (r.body.length < 56) refuse(EINVAL);
        const dv = view(r.body);
        const { protocol, ext, states } = { protocol: r.body[1]!, ext: r.body[2]!, states: dv.getUint32(4, true) };
        return inet({ family, protocol, ext, states, id: r.body.subarray(8, 56), rest: r.body.subarray(56) }, r);
      }
      case C.AF_UNIX: return unix(r, dumping);
      case C.AF_PACKET: return dumping ? { dump: packets(r) } : refuse(EOPNOTSUPP);
      case C.AF_NETLINK: return dumping ? { dump: netlinks(r), joined: true } : refuse(EOPNOTSUPP);
      default: return refuse(ENOENT);
    }
  },
};

// ---- pieces that all families share

function memoryInfo(s: Socket): Uint8Array {
  const [receive, send] = s.memory;
  // Unix sockets do not queue anything on the way out.
  const queued = s.family === C.AF_UNIX ? 0 : send;
  return new StructWriter(36).u32(receive).u32(s.receiveBuffer).u32(send).u32(s.sendBuffer).u32(0).u32(queued).u32(0).u32(0).u32(s.drops).bytes;
}
function writeCookie(w: Writer, s: Socket): void {
  w.w(s.cookie >>> 0).w(Math.floor(s.cookie / 2 ** 32));
}
function sameCookie(s: Socket, low: number, high: number): boolean {
  return (low === NO_COOKIE && high === NO_COOKIE) || (low === s.cookie >>> 0 && high === Math.floor(s.cookie / 2 ** 32));
}
const userOf = (ns: NetNamespace, s: Socket): number => ns.owner.showUid(s.creator.uid);

// ---- TCP and UDP

interface InetQuery {
  family: number;
  protocol: number;
  /** One bit per extra attribute. */
  ext: number;
  /** One bit per state. */
  states: number;
  id: Uint8Array;
  /** Attributes with a filter program. */
  rest: Uint8Array;
}

/** A line of output: a socket, or a connection that has none any more. */
interface Entry {
  sock: InetSocket;
  conn: Conn | null;
  state: number;
  local: Ip;
  localPort: number;
  remote: Ip | null;
  remotePort: number;
}

// Bits of idiag_ext are attribute types minus one.
const DIAG = {
  MEMINFO: 1, INFO: 2, CONG: 4, TOS: 5, TCLASS: 6, SKMEMINFO: 7, SHUTDOWN: 8, SKV6ONLY: 11, MARK: 15, CLASS_ID: 17, CGROUP_ID: 21, SOCKOPT: 22,
} as const;
const REQ_BYTECODE = 1;
const REQ_PROTOCOL = 3;

/** The request of the time before other protocols than TCP could be listed. */
function legacy(r: Request): InetQuery {
  if (r.body.length < 60) refuse(EINVAL);
  const dv = view(r.body);
  return {
    family: r.body[0]!, protocol: C.IPPROTO_TCP, ext: r.body[3]!, states: dv.getUint32(52, true), id: r.body.subarray(4, 52), rest: r.body.subarray(60),
  };
}

function* entries(ns: NetNamespace, protocol: number): Generator<Entry> {
  if (protocol === C.IPPROTO_UDP || protocol === C.IPPROTO_UDPLITE) {
    for (const s of ns.sockets) {
      if (!(s instanceof UdpSocket) || s.protocol !== protocol || s.localPort === 0) continue;
      yield {
        sock: s, conn: null, state: s.remoteIp === null ? CLOSE : ESTABLISHED, local: s.localIp, localPort: s.localPort, remote: s.remoteIp, remotePort: s.remotePort,
      };
    }
    return;
  }
  for (const s of [...ns.tcp.allListeners()]) {
    yield { sock: s, conn: null, state: LISTEN, local: s.localIp, localPort: s.localPort, remote: null, remotePort: 0 };
  }
  for (const c of [...ns.tcp.all()]) {
    yield { sock: c.sock, conn: c, state: c.state, local: c.localIp, localPort: c.localPort, remote: c.remoteIp, remotePort: c.remotePort };
  }
}

/** Not a full socket any more, or not yet. */
const isShadow = (e: Entry): boolean => e.conn !== null && (e.state === TIME_WAIT || e.state === SYN_RECV || (e.state === FIN_WAIT2 && e.conn.orphan));

function address(family: number, ip: Ip | null): Uint8Array {
  const out = new Uint8Array(16);
  if (ip === null) return out;
  const b = ipBytes(ip);
  // An IPv6 socket shows IPv4 addresses in the mapped form.
  if (family === C.AF_INET6 && b.length === 4) {
    if (ip !== 0) out.set([255, 255, ...b], 10);
  } else out.set(b);
  return out;
}

function inetMessage(ns: NetNamespace, e: Entry, q: InetQuery, type: number, admin: boolean): Reply {
  const { sock: s, conn: c } = e;
  const w = new Writer();
  const now = ns.kernel.now();
  const timer = c ? runningTimer(c) : { kind: 0, deadline: now };
  w.b(s.family).b(e.state).b(timer.kind).b(timer.kind === 0 || !c ? 0 : timer.kind === 2 ? c.keepProbes : timer.kind === 1 ? c.ack.timeouts : timer.kind === 4 ? c.ack.probes : 0);
  w.n(e.localPort).n(e.remotePort).raw(address(s.family, e.local)).raw(address(s.family, e.remote)).w(s.boundDevice);
  writeCookie(w, s);
  w.w(timer.kind === 0 ? 0 : Math.max(0, Math.round((timer.deadline - now) / 1e6)));
  const shadow = isShadow(e);
  if (e.state === LISTEN) w.w((s as TcpSocket).ready.length).w((s as TcpSocket).backlog);
  else if (shadow) w.w(0).w(0);
  else if (c) w.w(c.in.shown).w(c.out.end - c.out.una);
  else w.w(s.memory[0]).w(s.memory[1]);
  w.w(shadow && e.state !== SYN_RECV ? 0 : userOf(ns, s)).w(c && (c.orphan || c.listener !== null) ? 0 : s.inode.ino);

  const wants = (attribute: number): boolean => (q.ext & (1 << (attribute - 1))) !== 0;
  const v6 = s.family === C.AF_INET6;
  if (!shadow) {
    w.u8(DIAG.SHUTDOWN, s instanceof TcpSocket ? s.shutdownMask : 0);
    if (wants(DIAG.TOS)) w.u8(DIAG.TOS, s.tos);
    if (v6 && wants(DIAG.TCLASS)) w.u8(DIAG.TCLASS, s.tclass);
    if (v6 && (e.state === LISTEN || e.state === CLOSE)) w.u8(DIAG.SKV6ONLY, s.v6only ? 1 : 0);
  }
  if (admin) w.u32(DIAG.MARK, shadow ? 0 : s.mark);
  if (shadow) return { type, body: w.finish() };
  if (wants(DIAG.TCLASS)) w.u32(DIAG.CLASS_ID, s.priority);
  w.u64(DIAG.CGROUP_ID, 1);
  const flags = (s.recvErr ? 1 : 0) | (s instanceof TcpSocket ? 2 : 0) | (s.freeBind ? 4 : 0) | (s.headerIncluded ? 8 : 0) | (s.multicastLoop ? 16 : 0) | (s.transparent ? 32 : 0) | (s.multicastAll ? 64 : 0);
  w.bytes(DIAG.SOCKOPT, new Uint8Array([flags, s.bindWithoutPort ? 1 : 0]));
  const [receive, send] = s.memory;
  if (wants(DIAG.MEMINFO)) w.nest(DIAG.MEMINFO, () => w.w(receive).w(send).w(0).w(send));
  if (wants(DIAG.SKMEMINFO)) w.bytes(DIAG.SKMEMINFO, memoryInfo(s));
  if (s instanceof TcpSocket) {
    if (wants(DIAG.INFO)) w.bytes(DIAG.INFO, tcpInfo(s, c));
    if (wants(DIAG.CONG)) w.text(DIAG.CONG, s.congestion);
  }
  return { type, body: w.finish() };
}

function inet(q: InetQuery, r: Request): Answer {
  const { ns } = r.sock;
  const admin = r.task.capable(CAP_NET_ADMIN, ns.owner);
  const at = view(q.id);
  let { protocol } = q;
  let program: Uint8Array | null = null;
  for (let i = 0; i + 4 <= q.rest.length; ) {
    const length = view(q.rest).getUint16(i, true);
    const type = view(q.rest).getUint16(i + 2, true);
    if (length < 4 || i + length > q.rest.length) break;
    if (type === REQ_BYTECODE) program = q.rest.subarray(i + 4, i + length);
    if (type === REQ_PROTOCOL && length >= 8) protocol = view(q.rest).getUint32(i + 4, true);
    i += (length + 3) & ~3;
  }
  const known = protocol === C.IPPROTO_TCP || protocol === C.IPPROTO_UDP;
  if ((r.flags & NLM_F_DUMP) === NLM_F_DUMP) {
    if (program !== null) checkProgram(program);
    const sport = at.getUint16(0);
    const dport = at.getUint16(2);
    const sockets = function* (): Generator<Reply> {
      if (!known) refuse(ENOENT);
      for (const e of entries(ns, protocol)) {
        // A request for IPv4 or IPv6 only, and a TIME_WAIT entry of a socket that nobody has.
        if (e.sock.family !== q.family || !(q.states & (1 << e.state))) continue;
        if ((sport !== 0 && sport !== e.localPort) || (dport !== 0 && dport !== e.remotePort)) continue;
        if (program !== null && !passes(program, e)) continue;
        yield inetMessage(ns, e, q, r.type, admin);
      }
    };
    return { dump: sockets() };
  }
  if (!known) return refuse(ENOENT);
  const e = one(ns, q, protocol, at);
  if (r.type !== SOCK_DESTROY) return [inetMessage(ns, e, q, r.type, admin)];
  if (!admin) refuse(EPERM);
  destroy(e);
}

/** Find a socket by its addresses. For UDP they are those of a packet that it would get. */
function one(ns: NetNamespace, q: InetQuery, protocol: number, id: DataView): Entry {
  const read = (at: number): Ip => {
    if (q.family === C.AF_INET) return readIp4(q.id, at);
    const ip = readIp6(q.id, at);
    return isMapped(ip) ? fromMapped(ip) : ip;
  };
  const udp = protocol === C.IPPROTO_UDP;
  let [src, dst, sport, dport] = [read(4), read(20), id.getUint16(0), id.getUint16(2)];
  if (udp) [src, dst, sport, dport] = [dst, src, dport, sport];
  const isNobody = (ip: Ip | null): boolean => ip === null || ip === 0 || ip === '\0'.repeat(16);
  let wild: Entry | null = null;
  for (const e of entries(ns, protocol)) {
    if (e.localPort !== sport) continue;
    if (e.remote !== null ? e.remote === dst && e.remotePort === dport && e.local === src : false) {
      wild = e;
      break;
    }
    if (e.remote === null && (e.local === src || isNobody(e.local))) wild ??= e;
  }
  if (!wild || !sameCookie(wild.sock, id.getUint32(40, true), id.getUint32(44, true))) return refuse(ENOENT);
  return wild;
}

/** `ss -K`. Programs see ECONNABORTED. */
function destroy(e: Entry): void {
  const { sock: s, conn: c } = e;
  if (c) c.abort(ECONNABORTED);
  else if (s instanceof TcpSocket) s.stopListening(ECONNABORTED);
  else s.setError(ECONNABORTED);
}

// ---- filter programs: conditional jumps forward, see linux/inet_diag.h

const OP = {
  NOP: 0, JMP: 1, S_GE: 2, S_LE: 3, D_GE: 4, D_LE: 5, AUTO: 6, S_COND: 7, D_COND: 8, DEV_COND: 9, MARK_COND: 10, S_EQ: 11, D_EQ: 12, CGROUP_COND: 13,
} as const;

/** Every jump has to land on an instruction, or just behind the last one. */
function checkProgram(p: Uint8Array): void {
  const dv = view(p);
  for (let at = 0; at < p.length; ) {
    if (at + 4 > p.length) refuse(EINVAL);
    const yes = p[at + 1]!;
    const no = dv.getUint16(at + 2, true);
    const long = p[at] === OP.S_COND || p[at] === OP.D_COND ? 12 : (p[at]! >= OP.S_GE && p[at]! <= OP.D_LE) || p[at] === OP.DEV_COND || p[at] === OP.S_EQ || p[at] === OP.D_EQ ? 8 : 4;
    if (p[at]! > OP.CGROUP_COND || yes < long || yes & 3 || no & 3 || at + yes > p.length + 4 || at + no > p.length + 4 || at + long > p.length || no < 4) refuse(EINVAL);
    at += yes;
  }
}

function passes(p: Uint8Array, e: Entry): boolean {
  const dv = view(p);
  let at = 0;
  while (at < p.length) {
    const code = p[at]!;
    let ok = true;
    // A port is kept in the field of the next instruction that says where to go.
    const port = at + 8 <= p.length ? dv.getUint16(at + 6, true) : 0;
    switch (code) {
      case OP.NOP: break;
      case OP.JMP: ok = false; break;
      case OP.S_GE: ok = e.localPort >= port; break;
      case OP.S_LE: ok = e.localPort <= port; break;
      case OP.S_EQ: ok = e.localPort === port; break;
      case OP.D_GE: ok = e.remotePort >= port; break;
      case OP.D_LE: ok = e.remotePort <= port; break;
      case OP.D_EQ: ok = e.remotePort === port; break;
      case OP.AUTO: ok = e.conn !== null && !e.sock.bound; break;
      case OP.S_COND: ok = hostFits(p, at + 4, e.local, e.localPort); break;
      case OP.D_COND: ok = hostFits(p, at + 4, e.remote ?? 0, e.remotePort); break;
      case OP.DEV_COND: ok = e.sock.boundDevice === dv.getUint32(at + 4, true); break;
      case OP.MARK_COND: ok = ((e.sock.mark ^ dv.getUint32(at + 4, true)) & dv.getUint32(at + 8, true)) === 0; break;
      case OP.CGROUP_COND: ok = dv.getUint32(at + 4, true) === 1; break;
      default: ok = false;
    }
    at += ok ? p[at + 1]! : dv.getUint16(at + 2, true);
  }
  // Jumping too far means no.
  return at === p.length;
}
/** struct inet_diag_hostcond: family, length of the prefix, port or -1, address. */
function hostFits(p: Uint8Array, at: number, ip: Ip, port: number): boolean {
  const wanted = view(p).getInt32(at + 4, true);
  if (wanted !== -1 && wanted !== port) return false;
  const prefix = p[at + 1]!;
  if (prefix === 0) return true;
  if (p[at] === C.AF_INET) return typeof ip === 'number' && inNetwork(ip, readIp4(p, at + 8), prefix);
  return typeof ip === 'string' && inNetwork(ip, readIp6(p, at + 8), prefix);
}

// ---- Unix sockets

const SHOW = { NAME: 1, VFS: 2, PEER: 4, ICONS: 8, RQLEN: 16, MEMINFO: 32, UID: 64 } as const;
const UNIX = { NAME: 0, VFS: 1, PEER: 2, ICONS: 3, RQLEN: 4, MEMINFO: 5, SHUTDOWN: 6, UID: 7 } as const;

function unixState(s: UnixSocket): number {
  if (s.accepting) return LISTEN;
  return s.peer !== null || (s.type !== C.SOCK_DGRAM && s.connected) ? ESTABLISHED : CLOSE;
}
function unixMessage(ns: NetNamespace, s: UnixSocket, show: number, type: number): Reply {
  const w = new Writer();
  const number = (x: UnixSocket): number => (x.awaited ? 0 : x.inode.ino);
  w.b(C.AF_UNIX).b(s.type).b(unixState(s)).b(0).w(number(s));
  writeCookie(w, s);
  if (show & SHOW.NAME && s.name !== null) w.bytes(UNIX.NAME, toBytes(s.name.startsWith('\0') ? s.name : `${s.name}\0`));
  const { boundFile } = s;
  if (show & SHOW.VFS && boundFile !== null) w.nest(UNIX.VFS, () => w.w(boundFile.ino).w((devMajor(boundFile.dev) << 20) | devMinor(boundFile.dev)));
  if (show & SHOW.PEER && (s.peer !== null || unixState(s) === ESTABLISHED)) w.u32(UNIX.PEER, s.peer ? number(s.peer) : 0);
  if (show & SHOW.ICONS && s.accepting && s.pending.length > 0) w.nest(UNIX.ICONS, () => s.pending.forEach((x) => w.w(x.peer ? number(x.peer) : 0)));
  if (show & SHOW.RQLEN) {
    const [receive, send] = s.accepting ? [s.pending.length, s.queueLimit] : s.queued;
    w.nest(UNIX.RQLEN, () => w.w(receive).w(send));
  }
  if (show & SHOW.MEMINFO) w.bytes(UNIX.MEMINFO, memoryInfo(s));
  w.u8(UNIX.SHUTDOWN, s.shutdownMask);
  if (show & SHOW.UID) w.u32(UNIX.UID, userOf(ns, s));
  return { type, body: w.finish() };
}
function unix(r: Request, dumping: boolean): Answer {
  if (r.body.length < 24) refuse(EINVAL);
  const { ns } = r.sock;
  const dv = view(r.body);
  const [states, ino, show] = [dv.getUint32(4, true), dv.getUint32(8, true), dv.getUint32(12, true)];
  if (dumping) {
    const sockets = function* (): Generator<Reply> {
      for (const s of [...ns.unixSockets].reverse()) if (!s.awaited && states & (1 << unixState(s))) yield unixMessage(ns, s, show, r.type);
    };
    return { dump: sockets() };
  }
  if (ino === 0) refuse(EINVAL);
  const s = [...ns.unixSockets].find((x) => !x.awaited && x.inode.ino === ino) ?? refuse(ENOENT);
  if (!sameCookie(s, dv.getUint32(16, true), dv.getUint32(20, true))) refuse(ESTALE);
  return [unixMessage(ns, s, show, r.type)];
}

// ---- packet and netlink sockets

const PACKET = { INFO: 0, MCLIST: 1, UID: 5, MEMINFO: 6 } as const;
function* packets(r: Request): Generator<Reply> {
  if (r.body.length < 20) refuse(EINVAL);
  if (r.body[1] !== 0) refuse(EINVAL);
  const show = view(r.body).getUint32(8, true);
  for (const s of r.sock.ns.sockets) {
    if (!(s instanceof PacketSocket)) continue;
    const w = new Writer();
    w.b(C.AF_PACKET).b(s.type).h(s.wanted).w(s.inode.ino);
    writeCookie(w, s);
    const { version, reserve, flags, memberships } = s.settingsForDiag();
    if (show & 1) {
      w.nest(PACKET.INFO, () => w.w(s.dev?.index ?? 0).w(version).w(reserve).w(0).w(0).w(flags));
      w.u32(PACKET.UID, userOf(r.sock.ns, s));
    }
    if (show & 2) {
      w.nest(PACKET.MCLIST, () => {
        for (const m of memberships) {
          const mac = new Uint8Array(32);
          mac.set(m.mac);
          w.w(m.dev.index).w(m.count).h(m.type).h(m.mac.length).raw(mac);
        }
      });
    }
    if (show & 16) w.bytes(PACKET.MEMINFO, memoryInfo(s));
    yield { type: r.type, body: w.finish() };
  }
}

const ALL_PROTOCOLS = 255;
const NETLINK = { MEMINFO: 0, GROUPS: 1, FLAGS: 4 } as const;
function* netlinks(r: Request): Generator<Reply> {
  if (r.body.length < 20) refuse(EINVAL);
  const show = view(r.body).getUint32(8, true);
  const protocol = r.body[1]!;
  for (const s of r.sock.ns.sockets) {
    if (!(s instanceof NetlinkSocket) || (protocol !== ALL_PROTOCOLS && s.protocol !== protocol)) continue;
    const w = new Writer();
    w.b(C.AF_NETLINK).b(s.type).b(s.protocol).b(CLOSE).w(s.port).w(0).w(0).w(s.inode.ino);
    writeCookie(w, s);
    if (show & 1) w.bytes(NETLINK.MEMINFO, memoryInfo(s));
    if (show & 2 && s.groups.size > 0) {
      const mask = new Uint8Array(Math.ceil(s.kind.groups / 32) * 4);
      for (const g of s.groups) mask[(g - 1) >> 3]! |= 1 << ((g - 1) & 7);
      w.bytes(NETLINK.GROUPS, mask);
    }
    if (show & 8) w.u32(NETLINK.FLAGS, s.diagFlags);
    yield { type: r.type, body: w.finish() };
  }
}
