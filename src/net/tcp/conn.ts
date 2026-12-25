/**
 * One end of a TCP connection, RFC 9293. What goes out is in send.ts, what
 * comes in is in receive.ts, and what acknowledgements mean is in ack.ts.
 */
import { ECONNRESET, EPIPE, ETIMEDOUT } from '../../kernel/errno.ts';
import type { Ip } from '../addr.ts';
import type { SendOptions } from '../ipv4.ts';
import { IPPROTO_TCP } from '../constants.ts';
import { REFLECT_ESTABLISHED } from '../flowlabel.ts';
import type { NetNamespace } from '../namespace.ts';
import { pathWith } from '../options4.ts';
import { nearest, query } from '../routing.ts';
import type { Path } from '../routing.ts';
import { LazyTimer } from '../timer.ts';
import { AckState } from './ack.ts';
import { RateLimit } from '../icmp.ts';
import { makeCongestion } from './congestion.ts';
import type { Congestion } from './congestion.ts';
import { ReceiveQueue, SendQueue } from './queues.ts';
import { keepAliveCheck, retransmitTimeout } from './timeout.ts';
import { pushOut, sendAck, sendReset, sendSyn } from './send.ts';
import type { TcpSocket } from './socket.ts';
import {
  CLOSE, CLOSE_WAIT, CLOSING, ESTABLISHED, FIN_WAIT1, FIN_WAIT2, LAST_ACK, maySend, SYN_RECV, SYN_SENT, TIME_WAIT,
} from './states.ts';

/** What the retransmission timer is waiting for. */
export const WAIT_NOTHING = 0;
export const WAIT_RTO = 1;
/** Tail loss probe, RFC 8985 section 7. */
export const WAIT_PROBE = 2;
/** Segments that are only out of order get a moment before they count as lost. */
export const WAIT_REORDER = 3;
/** The other end closed its window, RFC 9293 3.8.6.1. */
export const WAIT_WINDOW = 4;

const TIME_WAIT_LENGTH = 60e9;

export class Conn {
  readonly ns: NetNamespace;
  /** The socket whose options count: the listener until somebody accepts the connection. */
  sock: TcpSocket;
  /** Set while nobody accepted it. */
  listener: TcpSocket | null = null;
  state = CLOSE;
  readonly localIp: Ip;
  readonly localPort: number;
  readonly remoteIp: Ip;
  readonly remotePort: number;
  /** Interface the connection is tied to, or 0. */
  readonly oif: number;
  path: Path;
  /** Error that explains a timeout, from ICMP. */
  softError = 0;
  /** Why it ended, for a program that has not accepted it yet. */
  failure = 0;
  /** Those of the listener when the connection was made, for the socket that accept(2) will return. */
  options: Record<string, unknown> | null = null;
  /** No program holds this end any more. */
  orphan = false;
  /** It only waits for its end, and belongs to nobody any more. */
  unowned = false;

  // Sending.
  readonly out: SendQueue;
  readonly iss: number;
  /** Next sequence number that was never sent. */
  next: number;
  window = 0;
  windowSeq = 0;
  windowAck = 0;
  maxWindow = 0;
  sendScale = 0;
  /** Both ends know the window scale option, RFC 7323. */
  scaleOn = false;
  /** Payload per packet, and per segment that goes through our own stack in one piece. */
  mss = 536;
  goal = 536;
  /** Limit from the SYN of the other end. */
  peerMss = 536;
  /** End of the last segment that was smaller than a full one, for Nagle's algorithm. */
  smallEnd = 0;
  /** End of the last segment that asked the other end to pass its data on. */
  pushed: number;
  /** A caller promised more data (MSG_MORE). */
  more = false;
  /** First byte after urgent data, or -1. */
  urgentEnd = -1;
  lastSent = 0;

  // Receiving.
  readonly in: ReceiveQueue;
  irs = 0;
  /** Right edge of the window that the other end knows of. It never moves back. */
  edge = 0;
  receiveScale = 0;
  /** Everything below was acknowledged. */
  acked = 0;
  /** Biggest segment seen lately. */
  receiveMss = 536;
  ackNow = false;
  /** Acknowledgements that are sent at once, while the other end is still finding its speed. */
  quick = 16;
  /** Requests and answers take turns, so an acknowledgement can travel with the answer. */
  interactive = false;
  lastReceived = 0;
  lastData = -Infinity;
  /** SO_TIMESTAMP of the last packet with data. */
  lastStamp = 0n;
  duplicate: [number, number] | null = null;
  /** Acknowledgements since the last progress that only reported what came too early. */
  early = 0;
  /** The next one of those may wait for company. */
  ackSoon = false;
  /** Position of urgent data, or -1. */
  urgentAt = -1;
  /** Byte that MSG_OOB returns, -1 when none is waiting. */
  urgentByte = -1;
  private tuneAt = 0;
  private tuneCopied = 0;

  // Options that both ends agreed on.
  sackOn = false;
  timeOn = false;
  timeOffset = 0;
  /** Timestamp to echo, and when it came. */
  recent = 0;
  recentAt = 0;

  // Explicit congestion notification, RFC 3168.
  ecnAsked = false;
  ecnOn = false;
  ecnSeen = false;
  /** A packet of the other end was marked, and it has not told us yet that it slowed down. */
  echoing = false;
  /** We slowed down, and the next new segment says so. */
  slowedDown = false;

  readonly ack: AckState;
  congestion: Congestion;
  /** When the connection was set up, and how much went through. */
  readonly created: number;
  bytesReceived = 0;
  segmentsIn = 0;
  segmentsOut = 0;
  dataIn = 0;
  dataOut = 0;
  bytesSent = 0;

  waiting = WAIT_NOTHING;
  readonly timer: LazyTimer;
  readonly ackTimer: LazyTimer;
  /** Keepalive, or the end of FIN_WAIT2 and TIME_WAIT. */
  readonly life: LazyTimer;
  keepProbes = 0;
  lastChallenge = -Infinity;
  /** Limits answers to segments outside of the window. */
  readonly answers = new RateLimit(5);
  /** The handshake is complete but the listener waits for data, TCP_DEFER_ACCEPT. */
  deferred = false;
  /** TCP_SAVE_SYN. */
  savedSyn: Uint8Array | null = null;
  /** A gateway decides later whether to take the connection. */
  held = false;
  readonly ipOut: SendOptions;
  /** The flow label of the other end when it opened the connection. */
  peerLabel = 0;
  /** The same if it was the one who called. Programs can only ask for this. */
  callerLabel = 0;
  /** IP options for a connection that came with some, until it has a socket of its own. */
  ipOptions: Uint8Array | null = null;

  constructor(sock: TcpSocket, localIp: Ip, localPort: number, remoteIp: Ip, remotePort: number, path: Path, oif: number) {
    const { ns } = sock;
    this.ns = ns;
    this.sock = sock;
    this.localIp = localIp;
    this.localPort = localPort;
    this.remoteIp = remoteIp;
    this.remotePort = remotePort;
    this.path = path;
    this.oif = oif;
    const { kernel } = ns;
    this.created = this.lastReceived = this.lastSent = kernel.now();
    this.iss = ns.tcp.isn.first(localIp, localPort, remoteIp, remotePort);
    this.timeOffset = ns.tcp.isn.timeOffset(localIp, remoteIp);
    this.next = this.iss;
    this.pushed = this.iss + 1;
    this.out = new SendQueue(this.iss + 1);
    this.out.una = this.iss;
    this.in = new ReceiveQueue();
    this.ack = new AckState(this);
    this.congestion = makeCongestion(sock.congestion);
    this.timer = new LazyTimer(kernel, () => retransmitTimeout(this));
    this.ackTimer = new LazyTimer(kernel, () => {
      this.ns.mib.tcpExt.DelayedACKs++;
      // The answer did not come in time, so this is not a conversation.
      this.interactive = false;
      sendAck(this);
    });
    this.life = new LazyTimer(kernel, () => this.lifeEnds());
    this.ipOut = { protocol: IPPROTO_TCP, ttl: 64, tos: 0, dontFragment: true, options: null };
    this.optionsChanged();
  }

  now(): number {
    return this.ns.kernel.now();
  }
  /** Clock of the timestamp option, in milliseconds. */
  stamp(now = this.now()): number {
    return (Math.floor(now / 1e6) + this.timeOffset) >>> 0;
  }
  get v6(): boolean {
    return typeof this.remoteIp === 'string';
  }
  get handshaking(): boolean {
    return this.state === SYN_SENT || this.state === SYN_RECV;
  }

  // ---- the way to the other end

  /** Copies what IP needs to know from the socket. */
  optionsChanged(): void {
    const o = this.ipOut;
    const { sock } = this;
    o.ttl = sock.hopLimit(this.path);
    o.tos = this.v6 ? sock.tclass : sock.tos;
    o.dontFragment = sock.dontFragment(this.path);
    if (this.v6) {
      o.headers = sock.labels.find((l) => l.label === sock.flowLabel)?.headers ?? sock.headers6;
      this.labelFlow();
    }
    const options = this.v6 ? null : this.listener === null ? sock.ipOptions : this.ipOptions;
    if (options !== o.options) {
      o.options = options;
      // A source route may lead somewhere else.
      this.path = { ...this.path, generation: 0 };
    }
    this.fitMss();
  }
  /** The flow label of every packet. One that nobody chose changes `again` when packets get lost, so that they may take another way. */
  labelFlow(again = false): void {
    const { ipOut: o, sock } = this;
    const { labels, sysctl } = this.ns;
    if (sock.reflectsLabel || sysctl.flowlabel_reflect & REFLECT_ESTABLISHED) o.flow = this.peerLabel;
    else if (this.listener === null && sock.flowLabel !== 0) o.flow = sock.flowLabel;
    else if (!labels.wantsAutomatic(sock)) o.flow = 0;
    else if (again || !o.flow) o.flow = labels.random();
  }
  /** The route may have changed since the last packet. */
  currentPath(): Path | null {
    if (this.path.generation === this.ns.routes.generation) return this.path;
    const { sock } = this;
    const found = pathWith(
      this.ns.routes,
      query(this.remoteIp, {
        src: this.localIp, oif: this.oif, tos: this.ipOut.tos, mark: sock.mark, uid: sock.creator.uid, protocol: IPPROTO_TCP,
        sport: this.localPort, dport: this.remotePort, minScope: nearest(this.remoteIp, sock.dontRoute), preferences: sock.addressPreferences,
      }),
      this.ipOut.options ?? null,
    );
    if (typeof found === 'number') {
      this.softError = -found;
      return null;
    }
    this.path = sock.ownView(found);
    this.optionsChanged();
    return this.path;
  }
  get ipHeader(): number {
    return this.v6 ? 40 + (this.ipOut.headers?.length ?? 0) : 20 + (this.ipOut.options?.length ?? 0);
  }
  /** Payload size from the path and from what the other end can take, RFC 6691. */
  fitMss(): void {
    const headers = this.ipHeader + 20;
    let mss = Math.min(this.path.mtu, this.v6 ? 65535 + 40 : 65535) - headers;
    if (this.sock.maxSegment > 0) mss = Math.min(mss, this.sock.maxSegment);
    mss = Math.min(mss, this.peerMss);
    if (this.timeOn) mss -= 12;
    // One segment must not fill the whole window, or each would wait for the answer to the last.
    if (this.maxWindow > 0) mss = Math.min(mss, Math.max(this.maxWindow >> 1, 536));
    this.mss = Math.max(mss, 8);
    this.goal = this.mss * Math.max(1, Math.floor((65535 - headers - 12) / this.mss));
  }

  // ---- windows

  /** How much unread data we are ready to keep. Part of the buffer pays for bookkeeping. */
  get windowLimit(): number {
    const { sock } = this;
    const limit = Math.floor(sock.receiveBuffer / 2);
    return sock.windowClamp > 0 ? Math.min(limit, sock.windowClamp) : limit;
  }
  /** The program took data out. Fast readers get a bigger buffer. */
  tune(): void {
    const { sock } = this;
    if (this.listener !== null || sock.receiveBufferLocked || !this.ns.sysctl.tcp_moderate_rcvbuf) return;
    const now = this.now();
    if (now - this.tuneAt < Math.max(this.ack.srtt, 1000)) return;
    const taken = this.tuneAt === 0 ? 0 : this.in.copied - this.tuneCopied;
    this.tuneAt = now;
    this.tuneCopied = this.in.copied;
    const wanted = Math.min(taken * 4, this.ns.sysctl.tcp_rmem[2]);
    if (wanted > sock.receiveBuffer) sock.receiveBuffer = wanted;
  }

  /** The program took n bytes. Tell the other end when that makes a difference. */
  consumed(n: number): void {
    const { in: q } = this;
    q.consume(n);
    // Who reads past the urgent byte has lost it.
    if (this.urgentAt >= 0 && this.urgentAt < q.copied) this.urgentAt = this.urgentByte = -1;
    if (q.ended || this.state === CLOSE || this.state === TIME_WAIT) return;
    this.tune();
    const limit = this.windowLimit;
    const window = Math.max(0, limit - q.unread);
    const left = this.edge - q.next;
    // A program that only reads will not send anything that could carry the acknowledgement,
    // and the other end may wait for it with its next piece.
    const waited = q.unread === 0 && q.next > this.acked && !this.interactive;
    if (waited || (window >= 2 * left && window - left >= Math.min(this.receiveMss, limit / 2))) sendAck(this);
  }

  // ---- opening

  connect(): void {
    this.state = SYN_SENT;
    this.ns.mib.tcp.ActiveOpens++;
    this.next = this.iss + 1;
    sendSyn(this);
    this.waitFor(WAIT_RTO, this.ack.rto());
  }
  /** Both ends know of each other now. */
  established(): void {
    this.state = ESTABLISHED;
    this.lastReceived = this.now();
    this.ack.opened();
    if (this.sock.keepAlive) this.startKeepAlive();
  }

  // ---- closing

  /** Nothing more to send. */
  finishSending(): void {
    if (this.state === SYN_RECV || this.state === ESTABLISHED) this.state = FIN_WAIT1;
    else if (this.state === CLOSE_WAIT) this.state = LAST_ACK;
    else return;
    this.out.finish();
    this.more = false;
    pushOut(this);
  }
  /** Our FIN was acknowledged. */
  finAcknowledged(): void {
    if (this.state === FIN_WAIT1) {
      this.state = FIN_WAIT2;
      if (this.orphan) this.limitFinWait();
      else this.sock.wakeAll();
    } else if (this.state === CLOSING) this.timeWait();
    else if (this.state === LAST_ACK) this.finish();
  }
  /** The other end sent its FIN. */
  finArrived(): void {
    if (this.state === ESTABLISHED || this.state === SYN_RECV) this.state = CLOSE_WAIT;
    else if (this.state === FIN_WAIT1) this.state = CLOSING;
    else if (this.state === FIN_WAIT2) {
      sendAck(this);
      this.timeWait();
    }
  }
  /** The program closed its last file descriptor. */
  release(): void {
    this.orphan = true;
    if (this.state === FIN_WAIT2) this.limitFinWait();
    else if (maySend(this.state)) this.finishSending();
  }
  private limitFinWait(): void {
    const { sock } = this;
    const limit = sock.finWait2 !== 0 ? sock.finWait2 : this.ns.sysctl.tcp_fin_timeout;
    if (limit < 0) {
      this.ns.mib.tcpExt.TCPAbortOnLinger++;
      this.abort();
    } else this.life.set(this.now() + limit * 1e9);
  }

  /** Old packets must not disturb a new connection between the same ports, RFC 9293 3.4.2. */
  timeWait(): void {
    this.state = TIME_WAIT;
    this.ns.mib.tcpExt.TW++;
    this.timer.stop();
    this.waiting = WAIT_NOTHING;
    this.ackTimer.stop();
    this.life.set(this.now() + TIME_WAIT_LENGTH);
    this.out.clear();
    this.sock.ended(this);
    this.ns.tcp.keepTimeWait(this);
  }

  /** Tell the other end that this connection is over at once. */
  abort(errno = 0): void {
    if (this.state !== CLOSE && this.state !== TIME_WAIT && this.state !== SYN_SENT) sendReset(this);
    this.fail(errno);
  }
  /** The connection ends without a proper goodbye. */
  fail(errno: number): void {
    const { state } = this;
    if (state === CLOSE) return;
    if (state === SYN_SENT || state === SYN_RECV) this.ns.mib.tcp.AttemptFails++;
    else if (state === ESTABLISHED || state === CLOSE_WAIT) this.ns.mib.tcp.EstabResets++;
    this.finish();
    this.failure = errno;
    if (errno !== 0) this.sock.failed(this, errno);
  }
  reset(): void {
    // The other end had said goodbye, so only writing is an error.
    this.fail(this.state === CLOSE_WAIT ? EPIPE : ECONNRESET);
  }
  timedOut(): void {
    this.ns.mib.tcpExt.TCPAbortOnTimeout++;
    this.fail(this.softError || ETIMEDOUT);
  }

  /** Forget everything. */
  finish(): void {
    if (this.state === CLOSE) return;
    this.state = CLOSE;
    this.waiting = WAIT_NOTHING;
    this.timer.stop();
    this.ackTimer.stop();
    this.life.stop();
    this.out.clear();
    this.ns.tcp.remove(this);
    this.sock.ended(this);
  }

  // ---- timers

  waitFor(what: number, after: number): void {
    this.waiting = what;
    const { userTimeout } = this.sock;
    const now = this.now();
    let deadline = now + after;
    if (userTimeout > 0 && this.ack.firstTimeout > 0 && what !== WAIT_REORDER) deadline = Math.min(deadline, Math.max(this.ack.firstTimeout + userTimeout * 1e6, now + 1e6));
    this.timer.set(deadline);
  }
  stopWaiting(): void {
    this.waiting = WAIT_NOTHING;
    this.timer.clear();
  }
  startKeepAlive(): void {
    if (this.state === TIME_WAIT || this.state === CLOSE || this.handshaking || (this.orphan && this.state === FIN_WAIT2)) return;
    this.life.set(this.now() + this.sock.keepIdle);
  }
  stopKeepAlive(): void {
    if (this.state !== TIME_WAIT && !(this.orphan && this.state === FIN_WAIT2)) this.life.clear();
  }
  private lifeEnds(): void {
    if (this.state === TIME_WAIT || (this.orphan && this.state === FIN_WAIT2)) this.finish();
    else keepAliveCheck(this);
  }
}
