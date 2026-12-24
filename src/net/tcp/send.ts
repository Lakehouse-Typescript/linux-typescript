/** Everything that leaves a connection: data, acknowledgements, resets. */
import { put16, put32 } from '../checksum.ts';
import { TCP_CORK_TIME } from './timeout.ts';
import { Packet } from '../packet.ts';
import { ACK, CWR, ECE, FIN, PSH, RST, SYN, URG, writeSacks, writeSynOptions, writeTime } from './header.ts';
import type { Conn } from './conn.ts';
import { WAIT_NOTHING, WAIT_PROBE, WAIT_RTO, WAIT_WINDOW } from './conn.ts';
import type { Segment } from './queues.ts';
import { SYN_SENT } from './states.ts';

/** How long an acknowledgement may wait for company. */
export const DELAY = 40e6;
/** Almost at once, but enough for a program that is about to do something. */
export const SOON = 4e6;

/** Move the window's edge forward if there is reason to, and express it for the header. */
function windowField(c: Conn): number {
  const { next, unread } = c.in;
  const limit = c.windowLimit;
  const edge = next + Math.max(0, limit - unread);
  // Tiny steps would invite tiny segments, RFC 9293 3.8.6.2.2.
  const worth = edge - c.edge >= Math.min(c.receiveMss, limit / 2);
  const window = (worth ? edge : c.edge) - next;
  if (window <= 0) return 0;
  const field = Math.min(65535, Math.ceil(window / 2 ** c.receiveScale));
  c.edge = Math.max(c.edge, next + field * 2 ** c.receiveScale);
  return field;
}

function header(c: Conn, flags: number, seq: number, options: number): Packet {
  const p = Packet.make(20 + options);
  const b = p.buf;
  const at = p.off;
  put16(b, at, c.localPort);
  put16(b, at + 2, c.remotePort);
  put32(b, at + 4, seq >>> 0);
  if (flags & ACK) put32(b, at + 8, c.in.next >>> 0);
  b[at + 12] = (20 + options) << 2;
  b[at + 13] = flags;
  return p;
}

/** Hand a finished segment to IP. */
function ship(c: Conn, p: Packet, packets: number, capable = false): void {
  const { ns, sock } = c;
  p.unsummed = true;
  p.mark = sock.mark;
  p.priority = sock.priority;
  p.sock = sock;
  p.conn = c;
  c.segmentsOut += packets;
  ns.mib.tcp.OutSegs += packets;
  const path = c.currentPath();
  if (path === null) return;
  // Routers may mark new data instead of dropping it, RFC 3168 6.1.
  if (c.ecnOn) c.ipOut.tos = (c.ipOut.tos & 0xfc) | (capable ? 2 : 0);
  if (c.v6) ns.ip6.send(p, path, c.ipOut);
  else ns.ip4.send(p, path, c.ipOut);
}

function acknowledged(c: Conn): void {
  if (c.acked !== c.in.next) c.early = 0;
  c.acked = c.in.next;
  c.ackNow = c.ackSoon = false;
  c.ackTimer.clear();
  if (c.quick > 0) c.quick--;
}

/** SYN, or SYN and ACK. */
export function sendSyn(c: Conn): void {
  const { ns, sock } = c;
  const { sysctl } = ns;
  const first = c.state === SYN_SENT;
  const now = c.now();
  const time = first ? sysctl.tcp_timestamps !== 0 : c.timeOn;
  if (first) {
    c.receiveScale = 0;
    // Big enough for the biggest buffer that this connection may get.
    const buffer = sock.receiveBufferLocked ? Math.max(sock.receiveBuffer, sysctl.rmem_max) : Math.max(sysctl.tcp_rmem[2], sysctl.rmem_max);
    if (sysctl.tcp_window_scaling) while (c.receiveScale < 14 && buffer / 2 ** c.receiveScale > 65535) c.receiveScale++;
  }
  const options = {
    mss: ns.routes.advertisedMss(c.path, c.v6 ? 60 : 40),
    wscale: c.receiveScale > 0 || (first && sysctl.tcp_window_scaling) || c.scaleOn ? c.receiveScale : -1,
    sackOk: first ? sysctl.tcp_sack !== 0 : c.sackOn,
    hasTime: time,
    time: c.stamp(now),
    echo: c.recent,
  };
  if (sock.maxSegment > 0) options.mss = Math.min(options.mss, sock.maxSegment);
  const length = 4 + (options.hasTime ? 12 : options.sackOk ? 4 : 0) + (options.wscale >= 0 ? 4 : 0);
  // Something on the way may not like the question, so do not insist, RFC 3168 6.1.1.1.
  if (first) c.ecnAsked = sysctl.tcp_ecn === 1 && !(c.ack.timeouts > 0 && sysctl.tcp_ecn_fallback);
  const p = header(c, first ? SYN | (c.ecnAsked ? ECE | CWR : 0) : SYN | ACK | (c.ecnOn ? ECE : 0), c.iss, length);
  writeSynOptions(p.buf, p.off + 20, options);
  // The window of a SYN is never scaled. It is for whole segments, whose size the caller does not know yet.
  const size = options.mss - (c.timeOn && c.listener !== null ? 12 : 0);
  const most = Math.min(c.windowLimit, 65535);
  const window = most - (most % Math.min(size, most));
  put16(p.buf, p.off + 14, window);
  c.edge = c.in.next + window;
  c.acked = c.in.next;
  c.ack.synSent(now);
  ship(c, p, 1);
}

export function sendAck(c: Conn): void {
  if (c.handshaking && c.state === SYN_SENT) return;
  bare(c, ACK, c.next, early(c));
}
/** What arrived too early, or twice. */
function early(c: Conn): number[] {
  const { duplicate, ns, in: q } = c;
  if (!c.sackOn || (duplicate === null && !q.hasEarly)) return [];
  const room = c.timeOn ? 3 : 4;
  if (duplicate === null) return q.blocks(room);
  if (duplicate[1] <= q.next) ns.mib.tcpExt.TCPDSACKOldSent++;
  else ns.mib.tcpExt.TCPDSACKOfoSent++;
  c.duplicate = null;
  return [...duplicate, ...q.blocks(room - 1)];
}

/** A segment without data. */
function bare(c: Conn, flags: number, seq: number, edges: readonly number[] = []): void {
  const time = c.timeOn ? 12 : 0;
  if (c.echoing && !(flags & RST)) flags |= ECE;
  const p = header(c, flags, seq, time + (edges.length > 0 ? 4 + edges.length * 4 : 0));
  const at = p.off + 20;
  if (time) writeTime(p.buf, at, c.stamp(), c.recent);
  if (edges.length > 0) writeSacks(p.buf, at + time, edges);
  put16(p.buf, p.off + 14, flags & RST ? 0 : windowField(c));
  if (flags & ACK && !(flags & RST)) acknowledged(c);
  ship(c, p, 1);
}

export function sendReset(c: Conn): void {
  c.ns.mib.tcp.OutRsts++;
  bare(c, RST | ACK, c.next, early(c));
}
/** Asks the other end to say where it stands: a sequence number that it has seen already. */
export function sendWindowProbe(c: Conn): void {
  c.ns.mib.tcpExt.TCPWinProbe++;
  bare(c, ACK, c.out.una - 1);
}
/** An answer to something suspicious, but not more than one every half second, RFC 5961. */
export function challenge(c: Conn): void {
  const now = c.now();
  if (now - c.lastChallenge < 500e6) return;
  c.lastChallenge = now;
  c.ns.mib.tcpExt.TCPChallengeACK++;
  sendAck(c);
}

/** Send a queued segment, for the first time or again. */
export function transmit(c: Conn, s: Segment): void {
  const { length } = s.data;
  const now = c.now();
  const again = s.transmissions > 0;
  const time = c.timeOn ? 12 : 0;
  let flags = ACK | (s.flags & FIN) | (c.echoing ? ECE : 0);
  if (length > 0 && (c.out.isLast(s) || s.end - c.pushed > c.maxWindow / 2)) {
    flags |= PSH;
    if (!again) c.pushed = s.end;
  }
  const fresh = length > 0 && !again;
  if (fresh && c.slowedDown) {
    c.slowedDown = false;
    flags |= CWR;
  }
  const p = header(c, flags, s.seq, time);
  const b = p.buf;
  const at = p.off;
  if (c.urgentEnd > s.seq) {
    if (c.urgentEnd - s.seq <= 0xffff) {
      b[at + 13]! |= URG;
      put16(b, at + 18, c.urgentEnd - s.seq);
    } else {
      // Too far away to say where it is, but that it exists can be said.
      b[at + 13]! |= URG;
      put16(b, at + 18, 0xffff);
    }
  }
  if (time) writeTime(b, at + 20, c.stamp(now), c.recent);
  put16(b, at + 14, windowField(c));
  acknowledged(c);
  if (length > 0) {
    p.tail = s.data;
    if (length > c.mss) p.segmentSize = c.mss;
  }
  const packets = Math.max(1, Math.ceil(length / c.mss));
  c.ack.sending(s, packets, now, again);
  c.lastSent = now;
  if (now - c.lastData < DELAY) c.interactive = true;
  c.bytesSent += length;
  if (length > 0) c.dataOut += packets;
  ship(c, p, packets, fresh);
}

/** Whether a segment that is not full has to wait for more, RFC 9293 3.7.4. */
function heldBack(c: Conn, s: Segment): boolean {
  // Nothing waits until the other side has the urgent byte.
  if (s.flags & FIN || c.urgentEnd > c.out.una) return false;
  const { sock } = c;
  if (c.more || sock.cork) return true;
  // Only one small segment may be under way.
  return !sock.noDelay && c.smallEnd > c.out.una;
}

/**
 * Send as much new data as the windows allow. `force` is for the window timer:
 * then a small piece is better than nothing.
 */
export function pushOut(c: Conn, force = false): void {
  const { out, ack } = c;
  if (!out.hasUnsent || c.handshaking) return;
  const now = c.now();
  // After a pause the old congestion window says nothing about the network, RFC 5681 4.1.
  if (c.ack.inFlight === 0 && c.lastSent > 0 && c.ns.sysctl.tcp_slow_start_after_idle && now - c.lastSent > ack.rto()) ack.restart();
  let held = false;
  for (;;) {
    const s = out.peekUnsent();
    if (s === undefined) break;
    const { length } = s.data;
    const room = out.una + c.window - s.seq;
    const packets = ack.cwnd - ack.inFlight;
    if (packets <= 0) {
      ack.limited = true;
      break;
    }
    if (length > 0 && room <= 0) break;
    let n = Math.min(length, room, packets * c.mss, c.goal);
    if (n < length || (n > c.mss && n % c.mss !== 0)) {
      if (n > c.mss) n -= n % c.mss;
      else if (n < c.mss && n < length && n < c.maxWindow / 2 && !force) {
        // Silly window syndrome, RFC 9293 3.8.6.2.1: wait until the window is worth it.
        break;
      }
      if (n < length) out.split(s, n);
    }
    if (n < c.mss) {
      if (n === s.data.length && out.isLast(s) && !force && heldBack(c, s)) {
        held = true;
        break;
      }
      if (n > 0) c.smallEnd = s.seq + n;
    }
    out.markSent();
    c.next = s.end;
    transmit(c, s);
    force = false;
  }
  arm(c, held);
}

/** See to it that something happens when no acknowledgement comes. */
function arm(c: Conn, held: boolean): void {
  const { ack, out } = c;
  if (ack.sentPackets > 0) {
    if (c.waiting === WAIT_NOTHING || c.waiting === WAIT_WINDOW || c.waiting === WAIT_PROBE || c.waiting === WAIT_RTO) ack.schedule();
  } else if (out.hasUnsent && c.waiting === WAIT_NOTHING) {
    // Nothing under way whose acknowledgement would open the window or let the held piece go.
    c.waitFor(WAIT_WINDOW, held ? TCP_CORK_TIME : ack.rto());
  }
}
