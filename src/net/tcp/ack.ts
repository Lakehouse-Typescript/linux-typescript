/**
 * What acknowledgements tell a sender: how long a round trip takes (RFC 6298),
 * what was lost (RFC 8985, or RFC 6582 without selective acknowledgements) and
 * how much may be under way (RFC 5681, with RFC 6937 during recovery).
 */
import type { Conn } from './conn.ts';
import { WAIT_PROBE, WAIT_REORDER, WAIT_RTO } from './conn.ts';
import type { Header } from './header.ts';
import { near } from './queues.ts';
import type { Segment } from './queues.ts';
import { pushOut, transmit } from './send.ts';
import { SYN_SENT } from './states.ts';
import type { Window } from './congestion.ts';

// Numbers of tcpi_ca_state in tcp(7).
export const OPEN = 0;
export const DISORDER = 1;
export const REDUCED = 2;
export const RECOVERY = 3;
export const LOSS = 4;

/** RFC 6928. */
const INITIAL_WINDOW = 10;
const DUPLICATE_ACKS = 3;

/** Memory that a packet with this much payload counts as, for sizing the send buffer. */
const packetCharge = (mss: number): number => 256 + 2 ** Math.ceil(Math.log2(mss + 640));

export class AckState implements Window {
  private readonly c: Conn;
  cwnd = INITIAL_WINDOW;
  ssthresh = Infinity;

  // Round trips, in nanoseconds.
  srtt = 0;
  rttvar = 0;
  minRtt = Infinity;
  private minRttAt = 0;
  backoff = 0;
  /** Timeouts in a row, and when the segment that suffers was sent first. */
  timeouts = 0;
  firstTimeout = 0;
  /** Window probes in a row, and how many of them nobody answered. */
  probes = 0;
  unanswered = 0;
  private synAt = 0;
  private synCount = 0;

  // Packets by what we know about them.
  sentPackets = 0;
  sackedPackets = 0;
  lostPackets = 0;
  resentPackets = 0;
  delivered = 0;
  private deliveredAt = 0;
  /** Bytes per second. */
  rate = 0;
  retransmissions = 0;
  bytesResent = 0;

  phase = OPEN;
  /** The episode is over when everything below is acknowledged. */
  private recoverTo = 0;
  /** The congestion window, and not the program, was the limit. */
  limited = false;

  // RACK: the segment that was sent last among those that arrived.
  private rackSent = 0;
  private rackEnd = 0;
  private rackRtt = 0;
  private reorderSeen = false;
  private reorderSteps = 1;
  reordering = DUPLICATE_ACKS;
  private duplicates = 0;
  /** End of the highest segment that arrived. */
  private highest = 0;
  dsacks = 0;
  /** One reduction for congestion marks is enough until everything below is acknowledged. */
  private slowUntil = -1;

  // Tail loss probe under way.
  private probeEnd = -1;
  private probeResent = false;

  // Proportional rate reduction.
  private prrDelivered = 0;
  private prrOut = 0;
  private prrFlight = 1;

  // To take back a reduction that turns out to be a mistake.
  private undoCwnd = 0;
  private undoSsthresh = 0;
  /** Clock value of the first retransmission of the episode, or -1. */
  private resentStamp = -1;
  private episodeResent = 0;

  // Results of the acknowledgement being processed.
  private newly = 0;
  private rtt = -1;
  private now = 0;

  constructor(c: Conn) {
    this.c = c;
  }

  get inFlight(): number {
    return this.sentPackets - this.sackedPackets - this.lostPackets + this.resentPackets;
  }

  // ---- round trips

  private sample(ns: number): void {
    if (ns < 0) return;
    if (this.srtt === 0) {
      this.srtt = Math.max(ns, 1);
      this.rttvar = ns / 2;
    } else {
      this.rttvar += (Math.abs(this.srtt - ns) - this.rttvar) / 4;
      this.srtt += (ns - this.srtt) / 8;
    }
    if (ns <= this.minRtt || this.now - this.minRttAt > 300e9) {
      this.minRtt = ns;
      this.minRttAt = this.now;
    }
  }
  rto(): number {
    const { tcp_rto_min_us, tcp_rto_max_ms } = this.c.ns.sysctl;
    const base = this.srtt === 0 ? 1e9 : this.srtt + Math.max(4 * this.rttvar, tcp_rto_min_us * 1e3);
    return Math.min(base * 2 ** this.backoff, tcp_rto_max_ms * 1e6);
  }

  // ---- the handshake

  synSent(now: number): void {
    this.synAt = now;
    if (this.synCount++ > 0) this.retransmissions++;
  }
  /** Time until the next SYN. The first few come at a steady pace. */
  synWait(): number {
    const steady = this.c.state === SYN_SENT ? this.c.ns.sysctl.tcp_syn_linear_timeouts : 0;
    return Math.min(1e9 * 2 ** Math.max(0, this.timeouts - steady), this.c.ns.sysctl.tcp_rto_max_ms * 1e6);
  }
  /** Our SYN was acknowledged. */
  opened(): void {
    const { c } = this;
    this.now = c.now();
    if (this.synCount === 1) this.sample(this.now - this.synAt);
    // A SYN that got lost is a bad sign, RFC 5681 3.1.
    if (this.synCount > 1) this.cwnd = 1;
    this.timeouts = 0;
    this.firstTimeout = 0;
    this.highest = c.out.una;
    c.stopWaiting();
    this.tuneSendBuffer();
  }
  get synTime(): number {
    return this.synAt;
  }

  /** The buffer holds two windows: one under way and one to refill it from. */
  tuneSendBuffer(): void {
    const { sock } = this.c;
    if (sock.sendBufferLocked || this.c.listener !== null) return;
    const wanted = 2 * Math.max(this.cwnd, INITIAL_WINDOW) * packetCharge(this.c.mss);
    const size = Math.min(wanted, this.c.ns.sysctl.tcp_wmem[2]);
    if (size > sock.sendBuffer) sock.sendBuffer = size;
  }

  // ---- bookkeeping

  private uncount(s: Segment): void {
    this.sentPackets -= s.packets;
    if (s.sacked) this.sackedPackets -= s.packets;
    if (s.lost) this.lostPackets -= s.packets;
    if (s.resent) this.resentPackets -= s.packets;
  }
  private recount(s: Segment): void {
    s.packets = Math.max(1, Math.ceil(s.data.length / this.c.mss));
    this.sentPackets += s.packets;
    if (s.sacked) this.sackedPackets += s.packets;
    if (s.lost) this.lostPackets += s.packets;
    if (s.resent) this.resentPackets += s.packets;
  }
  private split(i: number, length: number): void {
    const { out } = this.c;
    const s = out.sentAt(i);
    this.uncount(s);
    out.split(s, length);
    this.recount(s);
    this.recount(out.sentAt(i + 1));
  }

  /** A segment goes out. */
  sending(s: Segment, packets: number, now: number, again: boolean): void {
    if (again) {
      this.uncount(s);
      s.resent = true;
      this.recount(s);
      this.retransmissions += s.packets;
      this.bytesResent += s.data.length;
      this.episodeResent += s.packets;
      this.prrOut += s.packets;
      if (this.resentStamp < 0) this.resentStamp = this.c.stamp(now);
      this.c.ns.mib.tcp.RetransSegs += s.packets;
    } else {
      s.packets = packets;
      if (this.sentPackets === 0) this.deliveredAt = now;
      this.sentPackets += packets;
      if (this.phase === RECOVERY) this.prrOut += packets;
      this.c.ns.mib.tcpExt.TCPOrigDataSent += packets;
    }
    s.sentAt = now;
    s.transmissions++;
    s.delivered = this.delivered;
    s.deliveredAt = this.deliveredAt;
  }

  private markLost(s: Segment): void {
    if (!s.lost) {
      s.lost = true;
      this.lostPackets += s.packets;
    }
    if (s.resent) {
      s.resent = false;
      this.resentPackets -= s.packets;
      this.c.ns.mib.tcpExt.TCPLostRetransmit++;
    }
  }

  // ---- acknowledgements

  /**
   * Digest an acknowledgement in range. `plain`: it carries nothing else, and
   * the window did not change, so it may be a duplicate.
   */
  received(h: Header, ack: number, plain: boolean): void {
    const { c } = this;
    const { out } = c;
    const advanced = ack > out.una;
    this.unanswered = 0;
    if (!advanced && this.sentPackets === 0) {
      this.firstTimeout = 0;
      return;
    }
    const now = (this.now = c.now());
    const flight = this.inFlight;
    this.newly = 0;
    this.rtt = -1;
    if (advanced) {
      this.filledHole = false;
      out.acknowledge(ack, this.gone);
      // What waited behind a hole at the other end was acknowledged late, which says nothing about the way there.
      if (this.filledHole) this.rtt = -1;
      const first = out.first();
      if (first !== undefined && first.packets > 1) {
        this.uncount(first);
        this.recount(first);
      }
      if (this.highest < ack) this.highest = ack;
      if (this.rtt < 0 && c.timeOn && h.hasTime && h.echo !== 0) this.rtt = Math.max(0, ((c.stamp(now) - h.echo) | 0) * 1e6);
      this.backoff = 0;
      this.timeouts = 0;
      this.firstTimeout = 0;
      this.probes = 0;
    }
    const dsacksBefore = this.dsacks;
    if (c.sackOn) {
      if (h.sacks.length > 0) this.readSacks(h, ack);
    } else this.countDuplicate(advanced, plain);
    this.sample(this.rtt);
    if (this.newly > 0) {
      this.delivered += this.newly;
      this.deliveredAt = now;
      c.ns.mib.tcpExt.TCPDelivered += this.newly;
    }
    if (this.probeEnd >= 0) this.checkProbe(h, ack, this.dsacks > dsacksBefore);
    if (this.phase >= RECOVERY) {
      if (this.resentStamp >= 0 && this.mistaken(h, advanced)) this.undo();
      else if (out.una >= this.recoverTo) this.recovered();
    }
    this.findLosses(advanced);
    this.adjustWindow(flight);
    if (this.sentPackets === 0) {
      c.stopWaiting();
      this.limited = false;
    } else if (c.waiting !== WAIT_REORDER) this.schedule();
    if (this.lostPackets > 0) this.resend();
  }

  private filledHole = false;
  private readonly gone = (s: Segment): void => {
    if (s.transmissions > 1) this.filledHole = true;
    this.uncount(s);
    if (!s.sacked) this.arrived(s);
  };

  /** A segment reached the other end. */
  private arrived(s: Segment): void {
    this.newly += s.packets;
    const took = this.now - s.sentAt;
    if (s.transmissions === 1) {
      this.rtt = took;
      if (s.end < this.highest && !s.resent) this.reordered(s);
    } else if (took < this.minRtt) {
      // Too fast for the copy, so it was the original that arrived.
      return;
    }
    if (s.end > this.highest) this.highest = s.end;
    this.rackRtt = took;
    if (s.sentAt > this.rackSent || (s.sentAt === this.rackSent && s.end > this.rackEnd)) {
      this.rackSent = s.sentAt;
      this.rackEnd = s.end;
    }
    const time = this.now - s.deliveredAt;
    if (time > 0) this.rate = ((this.delivered + this.newly - s.delivered) * this.c.mss * 1e9) / time;
  }
  private reordered(s: Segment): void {
    this.reorderSeen = true;
    const distance = Math.ceil((this.highest - s.seq) / this.c.mss);
    this.reordering = Math.min(Math.max(this.reordering, distance), 300);
    this.c.ns.mib.tcpExt.TCPSACKReorder++;
  }

  /** Selective acknowledgements, RFC 2018, and reports of duplicates, RFC 2883. */
  private readSacks(h: Header, ack: number): void {
    const { c } = this;
    const { out } = c;
    const { una } = out;
    const { sacks } = h;
    for (let k = 0; k + 1 < sacks.length; k += 2) {
      const from = near(una, sacks[k]!);
      const to = near(una, sacks[k + 1]!);
      if (to <= from) continue;
      if (k === 0 && (to <= ack || (sacks.length > 2 && from >= near(una, sacks[2]!) && to <= near(una, sacks[3]!)))) {
        this.duplicateReported(to - from);
        continue;
      }
      if (from < una || to > c.next) {
        c.ns.mib.tcpExt.TCPSACKDiscard++;
        continue;
      }
      for (let i = 0; i < out.sentCount; i++) {
        const s = out.sentAt(i);
        if (s.seq >= to) break;
        if (s.end <= from || s.sacked) continue;
        if (s.seq < from) {
          this.split(i, from - s.seq);
          continue;
        }
        if (s.end > to) {
          if (to - s.seq >= s.data.length) continue;
          this.split(i, to - s.seq);
        }
        this.uncount(s);
        s.sacked = true;
        this.arrived(s);
        s.lost = false;
        s.resent = false;
        this.recount(s);
      }
    }
  }
  private duplicateReported(bytes: number): void {
    this.dsacks++;
    this.c.ns.mib.tcpExt.TCPDSACKRecv++;
    this.episodeResent -= Math.max(1, Math.ceil(bytes / this.c.mss));
    // We resent something too early, so be more patient, RFC 8985 6.2 step 4.
    this.reorderSteps = Math.min(this.reorderSteps + 1, 16);
  }

  /** Without selective acknowledgements every duplicate means that one more packet arrived. */
  private countDuplicate(advanced: boolean, plain: boolean): void {
    if (advanced) {
      this.duplicates = 0;
      this.sackedPackets = 0;
      return;
    }
    if (!plain) return;
    this.duplicates++;
    this.newly++;
    this.sackedPackets = Math.min(this.duplicates, Math.max(0, this.sentPackets - this.lostPackets - 1));
  }

  // ---- losses

  private findLosses(advanced: boolean): void {
    const { c } = this;
    if (c.sackOn) {
      if (this.sackedPackets > 0 || this.phase >= RECOVERY) this.rack();
    } else if (this.phase === RECOVERY ? advanced : this.phase < RECOVERY && this.duplicates >= DUPLICATE_ACKS) this.loseFirst();
    if (this.phase < RECOVERY) {
      if (this.lostPackets > 0) this.enterRecovery();
      else this.phase = this.sackedPackets > 0 ? DISORDER : OPEN;
    }
  }
  /** One packet is lost, and all we know is that it is the first one. */
  private loseFirst(): void {
    const first = this.c.out.first();
    if (!first || first.lost) return;
    if (first.data.length > this.c.mss) this.split(0, this.c.mss);
    this.markLost(first);
  }

  private reorderWindow(): number {
    if (!this.reorderSeen && (this.phase >= RECOVERY || this.sackedPackets >= DUPLICATE_ACKS)) return 0;
    if (this.minRtt === Infinity) return 1e6;
    return Math.min((this.reorderSteps * this.minRtt) / 4, this.srtt);
  }
  /** A segment is lost when one that was sent sufficiently later has arrived, RFC 8985. */
  private rack(): void {
    if (this.rackSent === 0) return;
    const { c } = this;
    const { out } = c;
    const patience = this.reorderWindow();
    let wait = 0;
    for (let i = 0; i < out.sentCount; i++) {
      const s = out.sentAt(i);
      if (s.sacked || (s.lost && !s.resent)) continue;
      if (s.sentAt > this.rackSent || (s.sentAt === this.rackSent && s.end >= this.rackEnd)) continue;
      const left = s.sentAt + this.rackRtt + patience - this.now;
      if (left <= 0) this.markLost(s);
      else if (left > wait) wait = left;
    }
    if (wait > 0) c.waitFor(WAIT_REORDER, wait + 1e6);
    else if (c.waiting === WAIT_REORDER) c.stopWaiting();
  }
  reorderTimeout(now: number): void {
    this.now = now;
    this.rack();
    if (this.lostPackets > 0) {
      if (this.phase < RECOVERY) this.enterRecovery();
      if (this.phase === RECOVERY) this.cwnd = Math.max(this.cwnd, this.inFlight + 1);
      this.resend();
    }
    if (this.c.waiting !== WAIT_REORDER) this.schedule();
    pushOut(this.c);
  }

  private remember(): void {
    this.undoCwnd = this.cwnd;
    this.undoSsthresh = this.ssthresh;
    this.resentStamp = -1;
    this.episodeResent = 0;
  }
  private enterRecovery(): void {
    this.remember();
    this.phase = RECOVERY;
    this.recoverTo = this.c.next;
    this.prrFlight = Math.max(1, this.sentPackets);
    this.prrDelivered = 0;
    this.prrOut = 0;
    this.ssthresh = this.congestion.reduce(this);
    const { tcpExt } = this.c.ns.mib;
    if (this.c.sackOn) tcpExt.TCPSackRecovery++;
    else tcpExt.TCPRenoRecovery++;
  }
  private recovered(): void {
    if (this.phase === RECOVERY) this.cwnd = this.ssthresh;
    this.phase = OPEN;
    this.duplicates = 0;
    this.resentStamp = -1;
    if (!this.c.sackOn) this.sackedPackets = 0;
  }
  private get congestion(): Conn['congestion'] {
    return this.c.congestion;
  }

  /** The original arrived after all: an answer that is older than our retransmission (RFC 3522), or a report of duplicates for all copies. */
  private mistaken(h: Header, advanced: boolean): boolean {
    if (this.dsacks > 0 && this.episodeResent <= 0) return true;
    return advanced && this.c.timeOn && h.hasTime && h.echo !== 0 && ((h.echo - this.resentStamp) | 0) < 0;
  }
  private undo(): void {
    const { tcpExt } = this.c.ns.mib;
    if (this.phase === LOSS) tcpExt.TCPLossUndo++;
    else tcpExt.TCPFullUndo++;
    this.cwnd = Math.max(this.cwnd, this.undoCwnd);
    this.ssthresh = this.undoSsthresh;
    this.phase = OPEN;
    this.resentStamp = -1;
    this.duplicates = 0;
    for (const s of this.c.out.sent()) {
      if (!s.lost) continue;
      s.lost = false;
      this.lostPackets -= s.packets;
    }
  }

  /** A packet of ours was marked on its way. Send less, as if it had been lost, RFC 3168 6.1.2. */
  congestionEchoed(ack: number): void {
    const { c } = this;
    if (this.phase >= RECOVERY || ack <= this.slowUntil || this.sentPackets === 0) return;
    this.slowUntil = c.next;
    this.ssthresh = this.congestion.reduce(this);
    this.cwnd = Math.min(this.cwnd, this.ssthresh);
    c.slowedDown = true;
  }
  /** As in tcp_info. */
  get shownPhase(): number {
    return this.phase < RECOVERY && this.c.out.una < this.slowUntil ? REDUCED : this.phase;
  }

  private adjustWindow(flight: number): void {
    if (this.newly === 0) return;
    if (this.phase === RECOVERY) {
      this.prrDelivered += this.newly;
      const now = this.inFlight;
      let more: number;
      if (now > this.ssthresh) more = Math.ceil((this.prrDelivered * this.ssthresh) / this.prrFlight) - this.prrOut;
      else more = Math.min(this.ssthresh - now, Math.max(this.prrDelivered - this.prrOut, this.newly) + 1);
      // The first retransmission goes out in any case.
      this.cwnd = now + Math.max(more, this.prrOut === 0 ? 1 : 0);
      return;
    }
    // A window that was not used up says nothing about what the network can take.
    if (this.limited || flight >= this.cwnd || (this.cwnd < this.ssthresh && flight * 2 >= this.cwnd)) {
      this.congestion.acked(this, this.newly, this.now);
      this.limited = false;
      this.tuneSendBuffer();
    }
  }

  /** Send again what is lost, as far as the window allows. */
  private resend(): void {
    const { c } = this;
    const { out } = c;
    for (let i = 0; i < out.sentCount && this.lostPackets > 0; i++) {
      const s = out.sentAt(i);
      if (!s.lost || s.resent || s.sacked) continue;
      const room = this.cwnd - this.inFlight;
      if (room <= 0) break;
      if (i > 0 && s.seq + s.data.length > out.una + c.window) break;
      if (s.data.length > room * c.mss) this.split(i, room * c.mss);
      else this.fill(i);
      if (this.phase === LOSS) c.ns.mib.tcpExt.TCPSlowStartRetrans++;
      else c.ns.mib.tcpExt.TCPFastRetrans++;
      transmit(c, s);
    }
    if (c.waiting !== WAIT_REORDER) this.schedule();
  }

  /** Small segments that are lost in a row go into one packet. */
  private fill(i: number): void {
    const { out, mss } = this.c;
    const s = out.sentAt(i);
    while (i + 1 < out.sentCount) {
      const next = out.sentAt(i + 1);
      if (!next.lost || next.resent || next.sacked || s.data.length + next.data.length > mss) return;
      this.uncount(s);
      this.uncount(next);
      out.join(i);
      this.recount(s);
    }
  }

  // ---- timers

  /** Set the timer for the oldest segment that is under way. */
  schedule(): void {
    const { c } = this;
    const first = c.out.first();
    if (first === undefined) return;
    const now = c.now();
    const late = Math.max(first.sentAt + this.rto() - now, 1e6);
    if (c.sackOn && c.ns.sysctl.tcp_early_retrans > 0 && this.phase < RECOVERY && this.sackedPackets === 0 && this.probeEnd < 0 && this.backoff === 0 && this.srtt > 0) {
      // The other end may take its time to acknowledge a single packet.
      const probe = 2 * this.srtt + (this.sentPackets === 1 ? c.ns.sysctl.tcp_rto_min_us * 1e3 : 2e6);
      c.waitFor(WAIT_PROBE, Math.min(probe, late));
      return;
    }
    c.waitFor(WAIT_RTO, late);
  }

  /** The end of what we sent got no answer. Sending something there makes the other end tell what it has. */
  probe(): void {
    const { c } = this;
    const { out } = c;
    if (this.sentPackets === 0) return;
    c.ns.mib.tcpExt.TCPLossProbes++;
    const fresh = out.peekUnsent();
    if (fresh !== undefined && fresh.data.length > 0 && fresh.seq < out.una + c.window) {
      const n = Math.min(fresh.data.length, c.mss, out.una + c.window - fresh.seq);
      if (n < fresh.data.length) out.split(fresh, n);
      out.markSent();
      c.next = fresh.end;
      this.probeResent = false;
      transmit(c, fresh);
    } else {
      let i = out.sentCount - 1;
      let s = out.sentAt(i);
      if (s.data.length > c.mss) {
        const tail = s.data.length % c.mss || c.mss;
        this.split(i, s.data.length - tail);
        s = out.sentAt(++i);
      }
      this.probeResent = true;
      transmit(c, s);
    }
    this.probeEnd = c.next;
    c.waitFor(WAIT_RTO, this.rto());
  }
  /** If the probe filled a hole, there was a loss that nobody would have noticed. */
  private checkProbe(h: Header, ack: number, duplicate: boolean): void {
    if (ack < this.probeEnd && !duplicate) return;
    const original = duplicate || (this.c.timeOn && h.hasTime && this.resentStamp >= 0 && ((h.echo - this.resentStamp) | 0) < 0);
    if (this.probeResent && !original && this.phase < RECOVERY) {
      this.ssthresh = this.congestion.reduce(this);
      this.cwnd = Math.min(this.cwnd, this.ssthresh);
      this.c.ns.mib.tcpExt.TCPLossProbeRecovery++;
    }
    this.probeEnd = -1;
    if (this.phase < RECOVERY) this.resentStamp = -1;
  }

  /** Nothing came back for a long time. Assume the worst, RFC 5681 section 5 and RFC 6298 5.4. */
  timeout(now: number): void {
    const { c } = this;
    const { out } = c;
    this.now = now;
    const first = out.first();
    if (first === undefined) return;
    c.ns.mib.tcpExt.TCPTimeouts++;
    if (this.phase !== LOSS) {
      this.remember();
      this.ssthresh = this.congestion.reduce(this);
    }
    this.phase = LOSS;
    this.recoverTo = c.next;
    this.cwnd = 1;
    this.congestion.reset();
    this.backoff++;
    this.probeEnd = -1;
    this.duplicates = 0;
    // The other end may drop what it only acknowledged selectively, RFC 2018 section 8.
    const forgot = first.sacked;
    if (forgot) c.ns.mib.tcpExt.TCPSACKReneging++;
    if (!c.sackOn) this.sackedPackets = 0;
    for (const s of out.sent()) {
      this.uncount(s);
      if (forgot) s.sacked = false;
      s.resent = false;
      s.lost = !s.sacked;
      this.recount(s);
    }
    // Any size will do, but a smaller one gets through when the path has a problem with big packets.
    this.resend();
    if (c.waiting !== WAIT_RTO) this.schedule();
  }

  /** The path takes only smaller packets now. What was too big is lost, but not because of congestion. */
  packetTooBig(): void {
    const { c } = this;
    const before = c.mss;
    if (c.currentPath() === null || c.mss >= before) return;
    for (const s of c.out.sent()) {
      this.uncount(s);
      if (!s.sacked && s.data.length > c.mss) {
        s.lost = true;
        s.resent = false;
      }
      this.recount(s);
    }
    this.cwnd = Math.max(this.cwnd, this.inFlight + 1);
    this.resend();
  }

  /** The connection was idle, so start again slowly. */
  restart(): void {
    if (this.phase !== OPEN) return;
    this.congestion.reset();
    this.ssthresh = Math.max(this.ssthresh, (this.cwnd * 3) / 4);
    this.cwnd = Math.min(this.cwnd, INITIAL_WINDOW);
  }
  /** Whether our FIN has arrived. */
  get finished(): boolean {
    const { out } = this.c;
    return out.finQueued && out.una >= out.end;
  }
}
