/** A segment arrives: RFC 9293 3.10.7, with the hardening of RFC 5961 and timestamps of RFC 7323. */
import { ECONNREFUSED, ECONNRESET } from '../../kernel/errno.ts';
import { POLLIN, POLLPRI, POLLRDBAND, POLLRDNORM } from '../../kernel/wait.ts';
import { get32 } from '../checksum.ts';
import { LABEL } from '../flowlabel.ts';
import type { Packet } from '../packet.ts';
import type { Conn } from './conn.ts';
import { WAIT_RTO } from './conn.ts';
import { ACK, CWR, ECE, FIN, RST, SYN, URG } from './header.ts';
import type { Header } from './header.ts';
import { near } from './queues.ts';
import { challenge, DELAY, pushOut, sendAck, sendSyn, SOON } from './send.ts';
import { CLOSE, ESTABLISHED, FIN_WAIT1, FIN_WAIT2, SYN_RECV, SYN_SENT, TIME_WAIT } from './states.ts';

/** Timestamps older than this say nothing any more, RFC 7323 5.5. */
const STAMP_LIFE = 24 * 86400e9;

const packetsIn = (p: Packet, length: number): number => (p.segmentSize > 0 ? Math.ceil(length / p.segmentSize) : 1);

/** Take over what the SYN of the other end says. */
export function readSyn(c: Conn, p: Packet, h: Header): void {
  const { sysctl } = c.ns;
  if (c.v6) c.peerLabel = get32(p.buf, p.net) & LABEL;
  c.peerMss = Math.max(h.mss || (c.v6 ? 1220 : 536), sysctl.tcp_min_snd_mss);
  c.timeOn = h.hasTime && sysctl.tcp_timestamps !== 0;
  c.sackOn = h.sackOk && sysctl.tcp_sack !== 0;
  c.scaleOn = h.wscale >= 0 && sysctl.tcp_window_scaling !== 0;
  c.sendScale = c.scaleOn ? h.wscale : 0;
  if (!c.scaleOn) c.receiveScale = 0;
  if (c.timeOn) {
    c.recent = h.time;
    c.recentAt = c.now();
  }
  c.irs = h.seq;
  c.in.start(h.seq + 1);
  c.edge = c.acked = h.seq + 1;
  c.window = c.maxWindow = h.window;
  c.windowSeq = h.seq;
  c.windowAck = c.iss;
  readEcn(c, h);
  c.optionsChanged();
  c.receiveMss = Math.min(c.mss, 536);
}

/** Congestion marks are used when the caller asks for them and the other one agrees, RFC 3168 6.1.1. */
function readEcn(c: Conn, h: Header): void {
  const both = h.flags & (ECE | CWR);
  if (h.flags & ACK) c.ecnOn = c.ecnAsked && both === ECE;
  else c.ecnOn = both === (ECE | CWR) && c.ns.sysctl.tcp_ecn !== 0;
}

export function segmentArrived(c: Conn, p: Packet, h: Header): void {
  const length = p.length - h.size;
  c.segmentsIn += packetsIn(p, length);
  // There is only one processor.
  if (c.listener === null) c.sock.incomingCpu = 0;
  if (c.state === SYN_SENT) return answerArrived(c, p, h);
  const { in: q } = c;
  const { flags } = h;
  const now = c.now();
  let seq = near(q.next, h.seq);
  let end = seq + length;
  if (flags & (SYN | FIN)) end += (flags & SYN ? 1 : 0) + (flags & FIN ? 1 : 0);

  if (c.timeOn && h.hasTime && ((h.time - c.recent) | 0) < 0 && now - c.recentAt < STAMP_LIFE && !(flags & RST)) {
    // Protection against wrapped sequence numbers.
    c.ns.mib.tcpExt.PAWSEstab++;
    answerOld(c, seq, length, now);
    return;
  }
  if (c.listener !== null && !(flags & RST) && flags & ACK && near(c.next, h.ack) !== c.next) {
    // Before a connection exists a wrong acknowledgement counts for more than a wrong position.
    c.ns.tcp.resetFor(p, h, false, { sock: c.sock, conn: c });
    return;
  }
  // The end of data that we have already is news only to an existing connection.
  const news = c.listener !== null && end > seq && !(flags & SYN && seq === c.irs && !(flags & ACK)) ? end > q.next : end >= q.next;
  const inWindow = news && (seq < c.edge || (seq === c.edge && end === seq));
  if (!inWindow) {
    if (seq >= c.edge) c.ns.mib.tcpExt.BeyondWindow++;
    if (!(flags & RST)) answerOld(c, seq, length, now);
    return;
  }
  if (flags & RST) {
    // Only an exact match is certain not to be a guess.
    if (seq === q.next) resetArrived(c);
    else challenge(c);
    return;
  }
  if (flags & SYN) {
    if (c.state !== SYN_RECV) {
      c.ns.mib.tcpExt.TCPSYNChallenge++;
      challenge(c);
      return;
    }
    if (seq === c.irs && !(flags & ACK)) {
      // Our answer got lost.
      if (!c.held) sendSyn(c);
      return;
    }
    if (c.listener) {
      // The other end has forgotten its first attempt and starts anew.
      c.ns.tcp.resetFor(p, h, false, { sock: c.sock, conn: c });
      c.finish();
      return;
    }
    if (!(flags & ACK)) {
      challenge(c);
      return;
    }
    if (c.sackOn && c.ns.sysctl.tcp_dsack) c.duplicate = [seq, seq + 1];
    c.ackNow = true;
    seq++;
  }
  if (!(flags & ACK)) return;
  if (c.state === SYN_RECV && !openingAck(c, p, h, length)) return;

  if (c.timeOn && h.hasTime && seq <= c.acked) {
    c.recent = h.time;
    c.recentAt = now;
  }
  c.lastReceived = now;
  c.keepProbes = 0;
  // Whoever hears from the other end stops waiting for the rest of a piece.
  if (c.more && (c.out.una === c.next || flags & FIN)) c.more = false;
  if (c.ecnOn) marks(c, p, h, length);
  if (!acknowledgement(c, h, seq, length)) return;
  if (c.state === TIME_WAIT) return;
  if (flags & URG) urgentNews(c, seq, h.urgent);
  if (length > 0 || flags & FIN) text(c, p, h, seq, length);
  answer(c, now);
}

/** Something that we have already, or that we did not ask for. Say what we are waiting for. */
function answerOld(c: Conn, seq: number, length: number, now: number): void {
  if (length > 0) {
    if (seq < c.in.next) {
      c.ns.mib.tcpExt.DelayedACKLost++;
      if (c.sackOn && c.ns.sysctl.tcp_dsack) c.duplicate = [seq, Math.min(seq + length, c.in.next)];
    }
    c.quick = Math.max(c.quick, 4);
    sendAck(c);
  } else if (c.answers.allow(now, 500e6)) sendAck(c);
}

/** What routers and the other end say about congestion, RFC 3168 6.1.3. */
function marks(c: Conn, p: Packet, h: Header, length: number): void {
  if (length > 0) {
    if (h.flags & CWR) {
      c.echoing = false;
      c.ackNow = true;
    }
    const mark = p.tos & 3;
    if (mark !== 0) c.ecnSeen = true;
    if (mark === 3) c.echoing = true;
  }
  if (h.flags & ECE) c.ack.congestionEchoed(near(c.out.una, h.ack));
}

/** In reply to our SYN. */
function answerArrived(c: Conn, p: Packet, h: Header): void {
  const { flags } = h;
  if (flags & ACK && near(c.next, h.ack) !== c.next) {
    if (!(flags & RST)) c.ns.tcp.resetFor(p, h, false, { sock: c.sock, conn: c });
    // The other end remembered an old connection, and now it does not any more.
    if (c.ack.timeouts === 0) c.waitFor(WAIT_RTO, SOON);
    return;
  }
  if (flags & RST) {
    if (flags & ACK) c.fail(ECONNREFUSED);
    return;
  }
  if (!(flags & SYN)) return;
  readSyn(c, p, h);
  c.lastReceived = c.now();
  if (!(flags & ACK)) {
    // Both ends call each other at the same time.
    c.state = SYN_RECV;
    sendSyn(c);
    return;
  }
  c.out.una = c.next;
  c.windowAck = c.next;
  c.established();
  c.sock.connected(c);
  pushOut(c);
  // Data that was waiting for the connection carries the acknowledgement.
  if (c.state !== CLOSE && (c.dataOut === 0 || c.acked !== c.in.next)) sendAck(c);
}

/** The last step of the handshake. Returns false when the segment must not be processed further. */
function openingAck(c: Conn, p: Packet, h: Header, length: number): boolean {
  const ack = near(c.next, h.ack);
  if (ack !== c.next) {
    c.ns.tcp.resetFor(p, h, false, { sock: c.sock, conn: c });
    return false;
  }
  const { listener } = c;
  if (listener !== null) {
    if (length === 0 && !(h.flags & FIN) && listener.deferAccept > 0 && c.now() - c.created < listener.deferAccept * 1e9) {
      c.deferred = true;
      c.ns.mib.tcpExt.TCPDeferAcceptDrop++;
      return false;
    }
    if (!listener.mayEstablish(c)) return false;
  }
  c.out.una = c.next;
  c.window = h.window * 2 ** c.sendScale;
  c.maxWindow = Math.max(c.maxWindow, c.window);
  c.fitMss();
  c.established();
  if (listener !== null) listener.completed(c);
  else {
    c.sock.connected(c);
    if (c.sock.mute) c.finishSending();
  }
  return c.state !== CLOSE;
}

function resetArrived(c: Conn): void {
  const { listener } = c;
  if (c.state === SYN_RECV) {
    if (listener) c.ns.mib.tcpExt.EmbryonicRsts++;
    c.fail(ECONNRESET);
  } else c.reset();
}

function acknowledgement(c: Conn, h: Header, seq: number, length: number): boolean {
  const { out } = c;
  const { una } = out;
  const ack = near(una, h.ack);
  if (ack > c.next) {
    if (c.answers.allow(c.now(), 500e6)) sendAck(c);
    return false;
  }
  if (ack < una) {
    if (ack < Math.max(una - Math.max(c.maxWindow, 65535), c.iss + 1)) {
      challenge(c);
      return false;
    }
    return true;
  }
  const window = h.window * 2 ** c.sendScale;
  const changed = window !== c.window;
  if (ack > una || seq > c.windowSeq || (seq === c.windowSeq && ack >= c.windowAck)) {
    c.window = window;
    c.windowSeq = seq;
    c.windowAck = ack;
    if (window > c.maxWindow) {
      c.maxWindow = window;
      c.fitMss();
    }
  }
  const finished = c.ack.finished;
  c.ack.received(h, ack, length === 0 && !changed && !(h.flags & FIN));
  if (ack > una) {
    c.sock.sentSome(c);
    if (!finished && c.ack.finished) {
      c.finAcknowledged();
      if (c.state === CLOSE) return false;
    }
  }
  return true;
}

/** Urgent data, RFC 6093 and tcp(7). */
function urgentNews(c: Conn, seq: number, pointer: number): void {
  const { in: q } = c;
  if (c.state !== ESTABLISHED && c.state !== FIN_WAIT1 && c.state !== FIN_WAIT2) return;
  // By tradition the pointer names the byte after the urgent one.
  const at = seq + pointer - (c.ns.sysctl.tcp_stdurg || pointer === 0 ? 0 : 1);
  if (at < q.copied || at < q.next || at <= c.urgentAt) return;
  // A reader that stands right in front of the old urgent byte will not get it any more.
  if (c.urgentAt === q.copied && q.unread > 0 && !c.sock.oobInline) c.consumed(1);
  c.urgentAt = at;
  c.urgentByte = -1;
  c.sock.incoming.wakeAll(POLLPRI | POLLRDBAND);
}

/** Data, and the end of data. */
function text(c: Conn, p: Packet, h: Header, seq: number, length: number): void {
  const { in: q, ns } = c;
  if (c.state !== ESTABLISHED && c.state !== FIN_WAIT1 && c.state !== FIN_WAIT2) return;
  let data = p.payload(h.size);
  if (h.flags & FIN && seq + length <= c.edge) q.endsAt(seq + length);
  if (length > 0) {
    if (c.orphan || (c.sock.deaf && c.state !== ESTABLISHED)) {
      // Nobody is left who could read it, RFC 9293 3.6.1.
      ns.mib.tcpExt.TCPAbortOnData++;
      ns.tcp.resetFor(p, h, false, { sock: c.sock, conn: c });
      if (c.orphan) c.finish();
      else c.reset();
      return;
    }
    const size = p.segmentSize || length;
    if (size > c.receiveMss) c.receiveMss = size;
    c.dataIn += packetsIn(p, length);
    c.lastData = c.now();
    if (c.sock.timestamps | c.sock.timestamping) c.lastStamp = p.stamp || ns.kernel.realtime();
  }
  if (seq < q.next) {
    const old = q.next - seq;
    if (length > 0) {
      if (c.sackOn && ns.sysctl.tcp_dsack) c.duplicate = [seq, Math.min(seq + length, q.next)];
      c.ackNow = true;
    }
    data = data.subarray(Math.min(old, length));
    seq = q.next;
  }
  if (data.length > c.edge - seq) data = data.subarray(0, Math.max(0, c.edge - seq));
  const before = q.next;
  if (data.length > 0) {
    if (c.urgentAt >= seq && c.urgentAt < seq + data.length) {
      c.urgentByte = data[c.urgentAt - seq]!;
      c.sock.incoming.wakeAll(POLLPRI | POLLRDBAND);
    }
    if (seq === q.next) {
      q.append(data);
      if (q.hasEarly) {
        const duplicate = q.catchUp();
        if (duplicate && c.sackOn && ns.sysctl.tcp_dsack) c.duplicate ??= duplicate;
        c.ackNow = true;
      }
    } else {
      ns.mib.tcpExt.TCPOFOQueue++;
      const duplicate = q.insertEarly(seq, data);
      if (duplicate && c.sackOn && ns.sysctl.tcp_dsack) {
        // Every report counts.
        if (c.duplicate !== null) sendAck(c);
        c.duplicate = duplicate;
      }
      // Three are enough to tell that something is missing.
      if (c.sackOn && ++c.early > 3 && c.early - 3 <= ns.sysctl.tcp_comp_sack_nr) c.ackSoon = true;
      else c.ackNow = true;
    }
  } else if (seq > q.next) c.ackNow = true;
  c.bytesReceived += q.next - before;
  const fin = q.next === q.endAt && !q.ended;
  if (fin) {
    q.finish();
    // Often the program closes its end at once, and one segment can say both.
    if (c.state === ESTABLISHED && !c.ackNow && c.acked === before) c.ackTimer.set(c.now() + (c.dataIn === 0 ? SOON : DELAY));
    else c.ackNow = true;
    c.finArrived();
    if (!c.orphan) c.sock.peerFinished(c);
  }
  if (q.next > before && !c.orphan) c.sock.incoming.wakeAll(POLLIN | POLLRDNORM);
}

/** Send what may be sent now, and acknowledge: with the data, at once, or a little later. */
function answer(c: Conn, now: number): void {
  if (c.state === CLOSE || c.state === TIME_WAIT) return;
  if (c.out.hasUnsent) pushOut(c);
  const pending = c.in.next - c.acked;
  if (c.ackSoon && !c.ackNow) {
    c.ns.mib.tcpExt.TCPAckCompressed++;
    c.ackTimer.set(Math.min(c.ackTimer.deadline, now + Math.min(c.ack.srtt / 20, c.ns.sysctl.tcp_comp_sack_delay_ns)));
  } else if (c.ackNow || (pending > 0 && !(c.in.endAt >= 0 && c.ackTimer.active) && (pending > c.receiveMss || (c.quick > 0 && !c.interactive) || c.sock.quickAck))) sendAck(c);
  else if (pending > 0 && !c.ackTimer.active) c.ackTimer.set(now + DELAY);
}

/** A segment for a connection that is over, but whose packets may still be around. */
export function lateSegment(c: Conn, h: Header, length: number): void {
  if (h.flags & RST) {
    if (!c.ns.sysctl.tcp_rfc1337 && near(c.in.next, h.seq) === c.in.next) {
      c.ns.mib.tcpExt.TWKilled++;
      c.finish();
    }
    return;
  }
  // Our last acknowledgement may have been lost.
  if (length > 0 || h.flags & (FIN | SYN) || near(c.in.next, h.seq) !== c.in.next) {
    if (h.flags & FIN) c.timeWait();
    if (c.answers.allow(c.now(), 500e6)) sendAck(c);
  }
}
