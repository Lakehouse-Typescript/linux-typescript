/** A TCP socket as programs see it, see tcp(7). */
import type { TaskContext } from '../../kernel/context.ts';
import { NET_BIND_TCP, NET_CONNECT_TCP } from '../../kernel/landlock.ts';
import {
  EADDRNOTAVAIL, EAFNOSUPPORT, EAGAIN, EALREADY, ECONNABORTED, ECONNRESET, EINPROGRESS, EINVAL, EISCONN, ENETUNREACH, ENOTCONN, fail,
} from '../../kernel/errno.ts';
import { KernelBuf } from '../../kernel/iobuf.ts';
import type { Blocking, Maybe } from '../../kernel/wait.ts';
import {
  POLLERR, POLLHUP, POLLIN, POLLOUT, POLLPRI, POLLRDHUP, POLLRDNORM, POLLWRNORM,
} from '../../kernel/wait.ts';
import type { Ip } from '../addr.ts';
import { isAny, isMapped, isMulticast } from '../addr.ts';
import { addTimestamp, control32, parseControl } from '../cmsg.ts';
import * as C from '../constants.ts';
import { RTN_BROADCAST, RTN_ANYCAST, RTN_LOCAL, RTN_UNICAST } from '../fib.ts';
import { InetSocket } from '../inet.ts';
import type { NetNamespace } from '../namespace.ts';
import type { Packet } from '../packet.ts';
import { answerOptions, pathWith } from '../options4.ts';
import { nearest, query } from '../routing.ts';
import type { Path } from '../routing.ts';
import { addressFamily } from '../sockaddr.ts';
import type { OptionInput, OptionValue } from '../sockopt.ts';
import type { Message, Socket } from '../socket.ts';
import { Conn, WAIT_RTO } from './conn.ts';
import { ACK, FIN, RST, SYN } from './header.ts';
import type { Header } from './header.ts';
import { Segment } from './queues.ts';
import { getTcpOption, setTcpOption } from './options.ts';
import { readSyn } from './receive.ts';
import { pushOut, sendReset, sendSyn } from './send.ts';
import { CLOSE, ESTABLISHED, FIN_WAIT2, LISTEN, maySend, SYN_RECV, SYN_SENT, TIME_WAIT } from './states.ts';

const SIOCINQ = 0x541b;
const SIOCOUTQ = 0x5411;
const SIOCOUTQNSD = 0x894b;
const SIOCATMARK = 0x8905;

const READABLE = POLLIN | POLLRDNORM;
const WRITABLE = POLLOUT | POLLWRNORM;

/** What connect(2) goes by. It differs from the state of the connection until the program asked again. */
const IDLE = 0;
const CONNECTING = 1;
const CONNECTED = 2;

/** Decides about connections that arrive at a listener, before anything is answered. */
export type Gatekeeper = (c: Conn, syn: Packet) => boolean;

export class TcpSocket extends InetSocket {
  conn: Conn | null = null;
  private progress = IDLE;
  /** connect(2) says no: the socket has listened before, or was shut down while it connected. */
  private spent = false;
  // Bound by the program, so it stays when a connection ends.
  portByUser = false;
  private ipByUser = false;
  private portAsked = false;
  /** The port is only shown: it was given back when the connection ended. */
  private portGone = false;
  /** A socket that ever had a connection cannot become a listener. */
  private wasConnected = false;
  /** What was shut down when it began to listen. The connections come to the world like that. */
  private bequest = 0;
  private readShut = false;
  private writeShut = false;

  // Listening.
  private accepting = false;
  backlog = 0;
  /** Connections that wait for accept, and those whose handshake is not finished. */
  readonly ready: Conn[] = [];
  readonly opening = new Set<Conn>();
  /** Set by the gateway: listens to every address and decides itself what to accept. */
  gatekeeper: Gatekeeper | null = null;

  // Options of tcp(7). Times in nanoseconds unless noted.
  noDelay = false;
  cork = false;
  maxSegment = 0;
  keepIdle: number;
  keepInterval: number;
  keepCount: number;
  synRetries = 0;
  /** Seconds, 0 for the default and negative for none. */
  finWait2 = 0;
  /** Seconds. */
  deferAccept = 0;
  windowClamp = 0;
  /** Null until the program decides. */
  quickAck: boolean | null = null;
  congestion: string;
  thinLinear = false;
  /** Milliseconds. */
  userTimeout = 0;
  unsentLowWater = 0;
  saveSyn = 0;
  reportQueue = false;
  fastOpen = 0;
  fastOpenConnect = false;
  fastOpenNoCookie = false;
  txDelay = 0;
  /** Keys for TCP Fast Open cookies, one or two of them. */
  fastOpenKey: Uint8Array = new Uint8Array(0);
  /** The longest time between two attempts to send something, in milliseconds. */
  longestRto: number;
  private zeroCopies = 0;

  constructor(task: TaskContext | null, ns: NetNamespace, family: number) {
    super(task, ns, family, C.SOCK_STREAM, C.IPPROTO_TCP);
    const { sysctl } = ns;
    this.receiveBuffer = sysctl.tcp_rmem[1];
    this.sendBuffer = sysctl.tcp_wmem[1];
    this.keepIdle = sysctl.tcp_keepalive_time * 1e9;
    this.keepInterval = sysctl.tcp_keepalive_intvl * 1e9;
    this.keepCount = sysctl.tcp_keepalive_probes;
    this.congestion = sysctl.tcp_congestion_control;
    this.longestRto = sysctl.tcp_rto_max_ms;
  }

  override get settled(): boolean {
    return this.state !== CLOSE || (this.localPort !== 0 && !this.portGone);
  }
  get state(): number {
    if (this.accepting) return LISTEN;
    const { conn } = this;
    // The connection may linger on, but for the program it is over.
    return conn === null || conn.state === TIME_WAIT ? CLOSE : conn.state;
  }
  override get convertible(): boolean {
    return true;
  }
  override get established(): boolean {
    return this.state === ESTABLISHED;
  }
  override get countable(): boolean {
    return this.state !== CLOSE && this.state !== LISTEN;
  }
  /** Room for so much is made as well, unless the program chose the size of the buffer itself. */
  override setLowWater(v: number): void {
    const most = Math.floor((this.receiveBufferLocked ? this.receiveBuffer : this.ns.sysctl.tcp_rmem[2]) / 2);
    this.receiveLowWater = v < 0 ? most : Math.min(v || 1, most);
    if (!this.receiveBufferLocked) this.receiveBuffer = Math.max(this.receiveBuffer, this.receiveLowWater * 2);
  }
  override get listening(): boolean {
    return this.accepting;
  }

  // ---- names

  override bind(task: TaskContext, address: Uint8Array): void {
    task.cred.domain?.demandPort(this.family, address, NET_BIND_TCP);
    const e = this.readBind(task, address);
    if (isMulticast(e.ip) || (typeof e.ip === 'number' && e.ip !== 0 && this.ns.routes.addressType(e.ip) === RTN_BROADCAST)) fail(EADDRNOTAVAIL);
    if (this.settled) fail(EINVAL);
    if (e.port === 0 && this.bindWithoutPort) {
      this.forgetPort();
      this.localIp = e.ip;
      this.ipByUser = true;
      this.settleFamily(e.ip);
      return;
    }
    // Also what an earlier bind left is gone if this one fails.
    this.localIp = this.anyIp;
    this.ns.tcp.claim(this, e.ip, e.port);
    this.portGone = false;
    this.localIp = e.ip;
    this.bound = true;
    this.portByUser = true;
    this.portAsked = e.port !== 0;
    // Once chosen, the address stays when a connection ends, even if it was chosen before the latest bind.
    this.ipByUser ||= !isAny(e.ip) || typeof e.ip !== typeof this.anyIp;
    this.settleFamily(e.ip);
  }

  override connect(task: TaskContext, address: Uint8Array, nonBlocking: boolean): Maybe<number> {
    if (address.length < 2) fail(EINVAL);
    task.cred.domain?.demandPort(this.family, address, NET_CONNECT_TCP);
    if (addressFamily(address) === C.AF_UNSPEC) {
      this.disconnect();
      return 0;
    }
    if (this.progress === CONNECTED || this.accepting) return -EISCONN;
    if (this.progress === CONNECTING) {
      if (this.spent) return -EINVAL;
      const known = this.outcome();
      if (known !== null) return known;
      if (nonBlocking) return -EALREADY;
    } else {
      this.pendingError = 0;
      this.open(address);
      if (nonBlocking) return -EINPROGRESS;
    }
    return this.finishConnect(task);
  }
  private *finishConnect(task: TaskContext): Blocking<number> {
    const deadline = this.writeDeadline(false);
    for (;;) {
      const known = this.outcome();
      if (known !== null) return known;
      const e = yield* this.pause(task, this.outgoing, deadline);
      if (e === -EAGAIN) return -EINPROGRESS;
      if (e < 0) return e;
    }
  }
  /** Trouble that did not end the connection is told to those who ask. */
  override askError(): number {
    const known = this.takeError();
    const { conn } = this;
    if (known !== 0 || conn === null) return known;
    const soft = conn.softError;
    conn.softError = 0;
    return soft;
  }
  /** How the attempt to connect ended, or null while it goes on. */
  private outcome(): number | null {
    const { conn } = this;
    if (conn !== null && conn.handshaking) return null;
    if (this.state !== CLOSE && !this.pendingError) {
      this.progress = CONNECTED;
      return 0;
    }
    this.progress = IDLE;
    this.conn = null;
    this.readShut = this.writeShut = false;
    if (!this.ipByUser) this.localIp = this.anyIp;
    this.remoteIp = null;
    return -(this.takeError() || ECONNABORTED);
  }

  /** Send the first SYN. */
  open(address: Uint8Array): void {
    const e = this.readPeer(address);
    const { ip } = e;
    const label = this.labelFor(e);
    const choice = this.choice(ip, e.scope);
    this.wasConnected ||= !this.spent;
    const src = isAny(this.localIp) ? null : this.localIp;
    const pathFrom = (from: Ip | null, to = ip): Path => {
      const path = pathWith(
        this.ns.routes,
        query(to, {
          src: typeof from === typeof to ? from : null, oif: choice.oif, tos: choice.tos, mark: choice.mark, uid: this.creator.uid, protocol: C.IPPROTO_TCP,
          sport: this.localPort, dport: e.port, minScope: nearest(ip, choice.direct), preferences: this.addressPreferences,
        }),
        typeof ip === 'number' ? this.ipOptions : null,
      );
      if (typeof path === 'number') {
        if (path === -ENETUNREACH) this.ns.mib.ip.OutNoRoutes++;
        return fail(-path);
      }
      if (typeof to === 'string' && typeof this.localIp === 'number') fail(EAFNOSUPPORT);
      return path.type === RTN_UNICAST || path.type === RTN_LOCAL || path.type === RTN_ANYCAST ? path : fail(ENETUNREACH);
    };
    let path = pathFrom(src);
    // Rules can look at the source, which is only known now, and at the port, which has to fit the source.
    if (src === null) path = pathFrom(path.src, path.dst);
    const known = this.localPort;
    this.forgetPort();
    this.ns.tcp.claimForConnect(this, path.src, path.dst, e.port);
    if (this.localPort !== known) {
      try {
        path = pathFrom(path.src, path.dst);
      } catch (e) {
        this.givePortBack();
        throw e;
      }
    }
    this.localIp = path.src;
    if (this.spent) {
      // Noticed so late that it has the same effect on names as an attempt that failed.
      if (!this.ipByUser) this.localIp = this.anyIp;
      this.givePortBack();
      fail(EINVAL);
    }
    this.remoteIp = path.dst;
    this.remotePort = e.port;
    this.scope = e.scope;
    this.flowLabel = label;
    this.pendingError = 0;
    this.errors.length = 0;
    this.progress = CONNECTING;
    this.conn = new Conn(this, path.src, this.localPort, path.dst, e.port, this.ownView(path), choice.oif);
    this.ns.tcp.add(this.conn);
    this.conn.connect();
  }

  /** connect(2) with AF_UNSPEC. */
  private disconnect(): void {
    if (this.accepting) this.stopListening();
    const { conn } = this;
    if (this.progress !== IDLE) this.spent = false;
    if (conn) {
      const alive = conn.state !== CLOSE && conn.state !== TIME_WAIT && conn.state !== SYN_SENT;
      if (alive) sendReset(conn);
      if (conn.state !== TIME_WAIT) conn.finish();
      if (alive) this.setError(ECONNRESET);
      this.conn = null;
    }
    this.progress = IDLE;
    this.remoteIp = null;
    this.remotePort = 0;
    this.readShut = this.writeShut = false;
    if (!this.ipByUser) this.localIp = this.anyIp;
  }

  /** Only a port that the program asked for outlives the connection. The old number can still be seen. */
  private givePortBack(): void {
    if (this.portAsked || this.localPort === 0 || this.portGone) return;
    this.portByUser = false;
    this.portGone = true;
    this.ns.tcp.release(this);
  }
  private forgetPort(): void {
    if (this.portGone) this.localPort = 0;
    this.portGone = false;
  }

  override address(peer: boolean): Uint8Array {
    if (peer && (this.conn === null || this.state === CLOSE || this.state === SYN_SENT)) return fail(ENOTCONN);
    return super.address(peer);
  }
  override get peerLabel(): number {
    return this.conn?.callerLabel ?? 0;
  }
  /** Also when the other end is gone already. */
  override acceptedFrom(): Uint8Array {
    return super.address(true);
  }

  // ---- listening

  override listen(_task: TaskContext | null, backlog: number): void {
    if (!this.accepting) {
      if (this.progress !== IDLE) fail(EINVAL);
      this.forgetPort();
      this.ns.tcp.demandListen(this);
      if (this.conn !== null || this.wasConnected) fail(EINVAL);
      this.ns.tcp.listen(this);
      this.accepting = true;
      this.bequest = this.shutdownMask;
      this.readShut = this.writeShut = false;
    }
    this.backlog = Math.min(backlog >>> 0, this.ns.sysctl.somaxconn);
  }
  stopListening(errno = 0): void {
    this.accepting = false;
    this.spent = true;
    if (errno !== 0) this.setError(errno);
    this.ns.tcp.unlisten(this);
    if (!this.closed) this.givePortBack();
    for (const c of [...this.opening]) c.finish();
    this.opening.clear();
    for (const c of this.ready.splice(0)) c.abort();
  }
  /** What shutdown(2) closed, one bit per direction. */
  get shutdownMask(): number {
    return (this.readShut || this.conn?.in.ended ? 1 : 0) | (this.writeShut ? 2 : 0);
  }
  private get full(): boolean {
    return this.ready.length > this.backlog;
  }

  /** A segment for this listener that belongs to no connection. */
  segment(p: Packet, h: Header): void {
    const { ns } = this;
    const { tcpExt } = ns.mib;
    if (h.flags & RST) return;
    if (h.flags & ACK) {
      ns.tcp.resetFor(p, h, false, { sock: this, conn: null });
      return;
    }
    if (!(h.flags & SYN) || h.flags & FIN) return;
    if (typeof p.src === 'string' && isMapped(p.src)) {
      // It tries to look like a connection over IPv4, RFC 4942 2.2.
      ns.mib.ip6.InHdrErrors++;
      return;
    }
    if (ns.tcp.unanswerable(p)) {
      tcpExt.ListenDrops++;
      return;
    }
    if (this.full && this.gatekeeper === null) {
      tcpExt.ListenOverflows++;
      tcpExt.ListenDrops++;
      return;
    }
    if (this.opening.size >= Math.max(this.backlog, 8) && this.opening.size >= Math.min(ns.sysctl.tcp_max_syn_backlog, Math.max(this.backlog, 8) * 2)) {
      // Make room by giving up on whoever has kept us waiting for longest.
      const [oldest] = this.opening;
      tcpExt.TCPReqQFullDrop++;
      oldest!.finish();
    }
    const oif = this.boundDevice || (typeof p.src === 'string' && p.src.startsWith('\xfe') ? p.dev!.index : 0);
    const options = answerOptions(p);
    const q = query(p.src, { src: p.dst, oif, tos: this.tos, mark: this.mark, protocol: C.IPPROTO_TCP, sport: h.dport, dport: h.sport });
    const path = options === undefined ? -ENETUNREACH : pathWith(ns.routes, q, options);
    if (typeof path === 'number') {
      (typeof p.src === 'number' ? ns.mib.ip : ns.mib.ip6).OutNoRoutes++;
      tcpExt.ListenDrops++;
      return;
    }
    this.answer(p, h, path, oif, options!);
  }
  private answer(p: Packet, h: Header, path: Path, oif: number, options: Uint8Array | null): void {
    const { ns } = this;
    const c = new Conn(this, p.dst, h.dport, p.src, h.sport, path, oif);
    c.listener = this;
    c.ipOptions = options;
    c.state = SYN_RECV;
    c.next = c.iss + 1;
    const { sysctl } = ns;
    const most = this.receiveBufferLocked ? Math.max(this.receiveBuffer, sysctl.rmem_max) : Math.max(sysctl.tcp_rmem[2], sysctl.rmem_max);
    while (c.receiveScale < 14 && most / 2 ** c.receiveScale > 65535) c.receiveScale++;
    readSyn(c, p, h);
    c.callerLabel = c.peerLabel;
    if (this.saveSyn) c.savedSyn = p.buf.slice(this.saveSyn === 2 && p.mac >= 0 ? p.mac : p.net, p.transport + h.size);
    this.opening.add(c);
    ns.tcp.add(c);
    if (this.gatekeeper !== null) {
      c.held = true;
      if (!this.gatekeeper(c, p)) return;
      c.held = false;
    }
    sendSyn(c);
    c.waitFor(WAIT_RTO, 1e9);
  }
  /** The gatekeeper made up its mind about a connection that it had put off. */
  letIn(c: Conn): void {
    if (c.state !== SYN_RECV) return;
    c.held = false;
    sendSyn(c);
    c.waitFor(WAIT_RTO, 1e9);
  }

  /** The handshake is complete. Is there room for one more connection? */
  mayEstablish(c: Conn): boolean {
    if (!this.full) return true;
    const { mib, sysctl } = this.ns;
    mib.tcpExt.ListenOverflows++;
    mib.tcpExt.ListenDrops++;
    if (sysctl.tcp_abort_on_overflow) c.abort();
    // Otherwise pretend that the last packet got lost. The client will try again.
    return false;
  }
  completed(c: Conn): void {
    this.opening.delete(c);
    this.ready.push(c);
    c.options = this.bequeath();
    if (this.bequest & 2) c.finishSending();
    this.ns.mib.tcp.PassiveOpens++;
    this.incoming.wake(READABLE);
  }

  override accept(task: TaskContext, nonBlocking: boolean): Maybe<Socket | number> {
    if (!this.accepting) return -EINVAL;
    const c = this.ready.shift();
    if (c) return this.adopt(task, c);
    if (nonBlocking) return -EAGAIN;
    return this.waitForConnection(task);
  }
  private *waitForConnection(task: TaskContext): Blocking<Socket | number> {
    const deadline = this.readDeadline(false);
    let e = 0;
    for (;;) {
      if (!this.accepting) return -EINVAL;
      const c = this.ready.shift();
      if (c) return this.adopt(task, c);
      if (e < 0) return e;
      e = yield* this.pause(task, this.incoming, deadline, true);
    }
  }
  /** Give a connection its own socket. It inherits the options of the listener. */
  adopt(task: TaskContext | null, c: Conn): TcpSocket {
    const s = new TcpSocket(task, this.ns, this.family);
    Object.assign(s, c.options);
    s.ipOptions = c.ipOptions;
    s.joinGroup(this.group);
    s.filter = this.filter?.hold() ?? null;
    s.filterLocked = this.filterLocked;
    s.idle = { ...s.idle };
    if (s.quickAck === false) c.interactive = true;
    s.localIp = c.localIp;
    s.localPort = c.localPort;
    s.remoteIp = c.remoteIp;
    s.remotePort = c.remotePort;
    s.scope = c.oif;
    s.boundDevice = this.boundDevice;
    s.ipByUser = this.ipByUser;
    s.wasConnected = true;
    s.incomingCpu = 0;
    s.readShut = (this.bequest & 1) !== 0;
    s.writeShut = (this.bequest & 2) !== 0;
    s.progress = CONNECTED;
    s.conn = c;
    c.sock = s;
    c.listener = null;
    this.ns.tcp.join(s);
    c.optionsChanged();
    c.ack.tuneSendBuffer();
    // Reset before somebody accepted it.
    if (s.state === CLOSE) s.givePortBack();
    s.pendingError = c.failure;
    return s;
  }
  /** The options that new connections start with. Kept until one of them changes. */
  private legacy: Record<string, unknown> | null = null;
  private bequeath(): Record<string, unknown> {
    const mine = this as unknown as Record<string, unknown>;
    return (this.legacy ??= { ...Object.fromEntries(INHERITED.map((name) => [name, mine[name]])), idle: { ...this.idle } });
  }

  // ---- news from the connection

  /** Our own connect succeeded. */
  connected(_c: Conn): void {
    this.wakeAll(WRITABLE);
  }
  /** Some of what we sent has arrived. */
  sentSome(c: Conn): void {
    if (c.listener === null && !this.outgoing.empty && this.roomy) this.outgoing.wakeAll(WRITABLE);
  }
  peerFinished(c: Conn): void {
    if (c.listener === null) this.wakeAll(READABLE | POLLRDHUP);
  }
  failed(c: Conn, errno: number): void {
    if (c.listener !== null || this.closed) return;
    this.pendingError = errno;
    this.wakeAll(POLLERR | POLLHUP | READABLE | WRITABLE);
  }
  /** The connection has reached its end, or TIME_WAIT. */
  ended(c: Conn): void {
    if (c.listener !== null) this.opening.delete(c);
    else if (this.closed) this.ns.tcp.release(this);
    else if (c === this.conn) {
      this.givePortBack();
      this.wakeAll();
    }
  }

  // ---- sending

  /** Room in the send buffer, and enough of it to be worth a wake-up. */
  private get room(): number {
    return this.sendBuffer - this.conn!.out.bytes;
  }
  private get roomy(): boolean {
    const { out } = this.conn!;
    const low = this.unsentLowWater || this.ns.sysctl.tcp_notsent_lowat;
    return out.bytes * 1.5 <= this.sendBuffer && (low >= 0x7fffffff || out.unsentBytes < low);
  }

  override send(task: TaskContext, m: Message): Maybe<number> {
    if (m.control !== null && m.control.length > 0) this.checkControl(m.control);
    if (m.flags & C.MSG_FASTOPEN && (m.name !== null || this.progress === IDLE)) {
      if (m.name === null) return -EINVAL;
      task.cred.domain?.demandPort(this.family, m.name, NET_CONNECT_TCP);
      if (this.progress === IDLE) this.open(m.name);
      if (m.nonBlocking) return -EINPROGRESS;
    }
    const { conn } = this;
    if (conn !== null && conn.handshaking) return m.nonBlocking ? -EAGAIN : this.sendLater(task, m, 0);
    const done = this.put(task, m, 0);
    if (done < 0 || m.data.left === 0) return done;
    if (m.nonBlocking) return done > 0 ? done : -EAGAIN;
    return this.sendLater(task, m, done);
  }
  private checkControl(raw: Uint8Array): void {
    for (const { level, type } of parseControl(raw)) {
      if (level !== C.SOL_SOCKET) continue;
      if (type === C.SCM_RIGHTS || type === C.SCM_CREDENTIALS || type === C.SO_MARK || type === C.SO_PRIORITY) continue;
      if (type !== C.SO_TIMESTAMPING && type !== C.SO_TIMESTAMPING_NEW && type !== C.SO_TXTIME) fail(EINVAL);
    }
  }
  /** Queue as much as fits. Returns the total so far, or an error if nothing was sent. */
  private put(task: TaskContext, m: Message, done: number): number {
    if (this.pendingError) return done || -this.takeError();
    const { conn } = this;
    if (conn === null || this.writeShut || !maySend(conn.state)) return done || this.brokenPipe(task, m);
    if (m.data.left === 0) return done;
    const room = this.room;
    if (room > 0 && (!this.unsentLowWater || conn.out.unsentBytes < this.unsentLowWater)) {
      try {
        done += conn.out.write(m.data, room, conn.goal);
      } catch (e) {
        if (done === 0) throw e;
        return done;
      }
      if (m.data.left === 0) {
        if (m.flags & C.MSG_OOB) conn.urgentEnd = conn.out.end;
        if (m.flags & C.MSG_ZEROCOPY && this.zeroCopy) this.reportCopied();
      }
    }
    conn.more = (m.flags & C.MSG_MORE) !== 0 && m.data.left === 0;
    pushOut(conn);
    return done;
  }
  private *sendLater(task: TaskContext, m: Message, done: number): Blocking<number> {
    const deadline = this.writeDeadline(false);
    let e = 0;
    for (;;) {
      if (!this.conn?.handshaking) {
        done = this.put(task, m, done);
        if (done < 0 || m.data.left === 0) return done;
        if (this.pendingError || !this.conn || !maySend(this.conn.state)) return done;
      }
      if (e < 0) return done > 0 ? done : e;
      e = yield* this.pause(task, this.outgoing, deadline);
    }
  }

  // For users inside of the kernel, which do not wait.

  get hasRoom(): boolean {
    return this.room > 0;
  }
  /** Send all of it, even when that is more than the buffer should hold. The array must not change any more. */
  feed(data: Uint8Array): void {
    const conn = this.conn!;
    const { out, goal } = conn;
    if (data.length < 2048) out.write(new KernelBuf(data), data.length, goal);
    else for (let at = 0; at < data.length; at += goal) out.push(new Segment(out.end, data.subarray(at, at + goal), Math.min(goal, data.length - at)));
    pushOut(conn);
  }

  /** Everything is copied here, and MSG_ZEROCOPY allows to say so. */
  private reportCopied(): void {
    const n = this.zeroCopies++;
    const last = this.errors.at(-1);
    if (last && last.origin === C.SO_EE_ORIGIN_ZEROCOPY && last.data === n - 1) {
      last.data = n;
      return;
    }
    this.queueError({ errno: 0, origin: C.SO_EE_ORIGIN_ZEROCOPY, type: 0, code: 1, info: n, data: n, name: null, offender: null, payload: new Uint8Array(0), stamp: 0n });
  }

  // ---- receiving

  override receive(task: TaskContext, m: Message): Maybe<number> {
    if (m.flags & C.MSG_ERRQUEUE) return this.takeErrorReport(m, this.describeError);
    if (this.accepting) return -ENOTCONN;
    if (m.flags & C.MSG_OOB) return this.receiveUrgent(m);
    const want = m.data.left;
    const enough = m.flags & C.MSG_WAITALL ? want : Math.min(want, this.receiveLowWater);
    const done = this.take(m, 0);
    // Even a read of nothing waits for something to read.
    if (want === 0 && this.conn && this.conn.in.unread > 0) return 0;
    const result = done >= enough && done > 0 ? done : this.stop(m, done);
    if (result !== null) return this.finishReceive(m, result);
    return this.receiveLater(task, m, done, enough);
  }
  private *receiveLater(task: TaskContext, m: Message, done: number, enough: number): Blocking<number> {
    const deadline = this.readDeadline(false);
    let e = 0;
    for (;;) {
      done += this.take(m, done);
      if (enough === 0 ? this.conn !== null && this.conn.in.unread > 0 : done >= enough) return this.finishReceive(m, done);
      const result = this.stop(m, done);
      if (result !== null) return this.finishReceive(m, result);
      if (e < 0) return done > 0 ? this.finishReceive(m, done) : e;
      e = yield* this.pause(task, this.incoming, deadline);
    }
  }
  private finishReceive(m: Message, n: number): number {
    if (this.conn?.in.ended && this.conn.in.unread === 0) this.conn.in.endSeen = true;
    if (n > 0 && m.wantsControl) {
      const { conn } = this;
      if (this.reportQueue && conn) m.controls.push(control32(C.SOL_TCP, C.TCP_INQ, conn.in.unread || (conn.in.ended ? 1 : 0)));
      if (conn) addTimestamp(this, m, conn.lastStamp);
    }
    return n;
  }
  /** Reasons to stop waiting. Null when there are none. */
  private stop(m: Message, done: number): number | null {
    const { conn } = this;
    const over = this.readShut || conn === null || conn.in.ended || conn.state === CLOSE || conn.state === TIME_WAIT;
    if (done > 0) {
      if (over || this.pendingError || m.nonBlocking) return done;
      // The read ends in front of urgent data.
      return conn.urgentAt === conn.in.copied && conn.in.unread > 0 ? done : null;
    }
    if (conn?.in.ended) {
      conn.in.endSeen = true;
      return 0;
    }
    if (this.pendingError) return -this.takeError();
    if (this.readShut) return 0;
    if (over) return this.progress === IDLE ? -ENOTCONN : 0;
    return m.nonBlocking ? -EAGAIN : null;
  }

  /** Copy data that is there. `done`: bytes that this call copied before. */
  private take(m: Message, done: number): number {
    const { conn } = this;
    if (conn === null) return 0;
    const { in: q } = conn;
    const peek = (m.flags & C.MSG_PEEK) !== 0;
    let skip = peek ? done + Math.max(this.peekOffset, 0) : 0;
    if (q.unread <= skip || m.data.left === 0) return 0;
    const mark = conn.urgentAt - q.copied - skip;
    if (conn.urgentAt >= 0 && mark === 0) {
      if (done > 0) return 0;
      if (!this.oobInline) {
        // The urgent byte is not part of the normal stream.
        if (peek) skip++;
        else conn.consumed(1);
      }
    }
    let n = Math.min(q.unread - skip, m.data.left);
    if (conn.urgentAt >= 0 && mark > 0) n = Math.min(n, mark);
    if (n <= 0) return 0;
    let got = n;
    if (m.flags & C.MSG_TRUNC) m.data.skip(n);
    else got = q.peek(m.data, skip, n);
    if (!peek) {
      conn.consumed(got);
      if (this.peekOffset > 0) this.peekOffset = Math.max(0, this.peekOffset - got);
    } else if (this.peekOffset >= 0) this.peekOffset += got;
    return got;
  }

  private receiveUrgent(m: Message): number {
    const { conn } = this;
    if (this.oobInline || conn === null || conn.urgentAt < 0 || conn.urgentByte === -2) return -EINVAL;
    if (conn.state === CLOSE) return -ENOTCONN;
    if (conn.urgentByte < 0) return -EAGAIN;
    m.result |= C.MSG_OOB;
    const byte = new Uint8Array([conn.urgentByte]);
    // It also counts as read by somebody who has no room for it.
    if (!(m.flags & C.MSG_PEEK)) conn.urgentByte = -2;
    if (m.data.left > 0) return m.data.put(byte);
    m.result |= C.MSG_TRUNC;
    return 0;
  }

  // ---- the rest

  override poll(): number {
    if (this.accepting) return this.ready.length > 0 ? READABLE : 0;
    const { conn, state } = this;
    let events = 0;
    const readEnd = this.readShut || conn?.in.ended === true || (conn !== null && state === CLOSE && this.progress !== IDLE);
    const writeEnd = this.writeShut || (conn !== null && state === CLOSE && this.progress !== IDLE);
    if ((readEnd && writeEnd) || state === CLOSE) events |= POLLHUP;
    if (readEnd) events |= READABLE | POLLRDHUP;
    if (conn === null) events |= WRITABLE | (state === CLOSE && this.progress === IDLE ? 0x10 : 0);
    else if (!conn.handshaking) {
      const { in: q } = conn;
      const hidden = conn.urgentAt === q.copied && !this.oobInline && q.unread > 0 ? 1 : 0;
      if (q.unread - hidden >= Math.min(this.receiveLowWater, conn.windowLimit) && q.unread > hidden) events |= READABLE;
      if (writeEnd || this.roomy) events |= WRITABLE;
      if (conn.urgentAt >= 0 && conn.urgentByte >= 0) events |= POLLPRI;
    }
    if (this.pendingError || this.errors.length > 0) events |= POLLERR;
    return events;
  }

  override shutdown(how: number): void {
    const { conn } = this;
    if (this.progress === CONNECTING && this.state === CLOSE) this.spent = true;
    if (this.accepting) {
      if (how === C.SHUT_WR) return;
      this.stopListening();
      this.wakeAll();
      return;
    }
    if (conn === null || this.state === CLOSE) {
      if (how !== C.SHUT_WR) this.readShut = true;
      if (how !== C.SHUT_RD) this.writeShut = true;
      return fail(ENOTCONN);
    }
    if (conn.state === SYN_SENT) {
      // That was only the attempt. The socket is as good as new, and whoever waited for it hears the error.
      conn.finish();
      this.setError(ECONNRESET);
      this.readShut = this.writeShut = false;
      this.progress = IDLE;
      this.wakeAll();
      return;
    }
    // Whoever shuts it down knows that the connection was made.
    this.progress = CONNECTED;
    if (how !== C.SHUT_WR) this.readShut = true;
    if (how !== C.SHUT_RD) {
      this.writeShut = true;
      conn.finishSending();
    }
    this.wakeAll();
  }
  /** Nothing will be sent any more. */
  get mute(): boolean {
    return this.writeShut;
  }
  /** Data arrives although the program said that it will not read any more. */
  get deaf(): boolean {
    return this.readShut || (this.accepting && (this.bequest & 1) !== 0);
  }

  protected override shut(): void {
    this.leaveAll();
    if (this.accepting) this.stopListening();
    const { conn } = this;
    if (conn === null || this.state === CLOSE) {
      this.ns.tcp.release(this);
      return;
    }
    const { tcpExt } = this.ns.mib;
    if (conn.state === SYN_SENT) conn.finish();
    else if (conn.in.unread > 0) {
      // The other end must learn that its data was not read, RFC 2525 2.17.
      tcpExt.TCPAbortOnClose++;
      conn.abort();
    } else if (this.linger === 0) {
      tcpExt.TCPAbortOnData++;
      conn.abort();
    } else conn.release();
  }
  /** close(2) waits for this when SO_LINGER is set: until everything has arrived, or time is up. */
  override *lingering(task: TaskContext): Blocking<void> {
    const { conn, linger } = this;
    if (!linger || conn === null || this.accepting || conn.in.unread > 0) return;
    if (!this.writeShut) this.shutdown(C.SHUT_WR);
    const deadline = this.ns.kernel.now() + linger * 1e9;
    while (conn.state !== CLOSE && conn.state !== TIME_WAIT && conn.state !== FIN_WAIT2) {
      if ((yield* this.pause(task, this.outgoing, deadline)) < 0) return;
    }
  }

  protected override socketIoctl(task: TaskContext, request: number, arg: number): number {
    const { conn } = this;
    let v = 0;
    switch (request) {
      case SIOCINQ:
        if (this.accepting) return fail(EINVAL);
        if (conn && !conn.handshaking) {
          const { in: q } = conn;
          v = q.unread;
          // Up to the mark, and nothing while standing at it.
          if (conn.urgentAt >= q.copied && !this.oobInline) v = Math.min(v, conn.urgentAt - q.copied);
        }
        break;
      case SIOCOUTQ:
      case SIOCOUTQNSD:
        if (this.accepting) return fail(EINVAL);
        if (conn && !conn.handshaking) v = request === SIOCOUTQ ? conn.out.bytes : conn.out.unsentBytes;
        break;
      case SIOCATMARK:
        v = conn && conn.urgentAt >= 0 && conn.urgentAt === conn.in.copied ? 1 : 0;
        break;
      default:
        return super.socketIoctl(task, request, arg);
    }
    task.mem.writeU32(arg, v);
    return 0;
  }
  override get queued(): [number, number] {
    if (this.accepting) return [this.ready.length, this.backlog];
    return this.conn ? [this.conn.in.unread, this.conn.out.bytes] : [0, 0];
  }

  override get memory(): [number, number] {
    return this.accepting ? [0, 0] : this.queued;
  }

  override get canTeamUp(): boolean {
    return this.reusePort || (this.accepting && this.team !== null);
  }
  override bufferChanged(): void {
    if (this.conn && this.roomy) this.outgoing.wakeAll(WRITABLE);
  }
  /** An option that the connection has to know about. */
  protected override setLevelOption(task: TaskContext, level: number, name: number, value: OptionInput): void {
    super.setLevelOption(task, level, name, value);
    this.conn?.optionsChanged();
  }
  override setOption(task: TaskContext, level: number, name: number, value: OptionInput): void {
    this.legacy = null;
    super.setOption(task, level, name, value);
    if (level !== C.SOL_SOCKET || name !== C.SO_KEEPALIVE || !this.conn) return;
    if (this.keepAlive) this.conn.startKeepAlive();
    else this.conn.stopKeepAlive();
  }
  protected override setProtocolOption(task: TaskContext, level: number, name: number, value: OptionInput): void {
    setTcpOption(task, this, level, name, value);
  }
  protected override getProtocolOption(task: TaskContext, level: number, name: number, length: number): OptionValue {
    return getTcpOption(task, this, level, name, length);
  }
}

/** Options that an accepted socket takes over from its listener. */
const INHERITED: readonly string[] = [
  'debug', 'reuseAddress', 'reusePort', 'keepAlive', 'broadcast', 'dontRoute', 'oobInline', 'linger', 'mark', 'receiveBuffer',
  'sendBuffer', 'receiveBufferLocked', 'sendBufferLocked', 'receiveLowWater', 'receiveTimeout', 'sendTimeout', 'timestamps', 'timestampsNew',
  'timestamping', 'reportPriority', 'departure', 'departs', 'busyPoll', 'maxPacingRate', 'zeroCopy', 'selectErrorQueue', 'ttl', 'tos',
  'pmtuMode', 'recvErr', 'recvPktinfo', 'recvTtl', 'recvTos', 'freeBind', 'transparent', 'minTtl', 'multicastTtl', 'multicastLoop', 'v6only',
  'hops6', 'tclass', 'multicastHops6', 'multicastLoop6', 'pmtuMode6', 'recvErr6', 'news6', 'headers6', 'minHops6',
  'autoFlowLabel', 'sendsFlow', 'reflectsLabel', 'addressPreferences',  'noDelay', 'cork', 'maxSegment', 'keepIdle', 'keepInterval', 'keepCount', 'synRetries', 'finWait2', 'windowClamp', 'congestion',
  'noCheck', 'reportOverflow', 'peekOffset', 'noFcs', 'recvOptions', 'returnOptions', 'bindWithoutPort', 'multicastAll', 'quickAck', 'saveSyn',
  'thinLinear', 'userTimeout', 'unsentLowWater', 'reportQueue', 'txDelay', 'portRange', 'longestRto',
];
