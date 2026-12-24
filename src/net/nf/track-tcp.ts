/**
 * What a TCP connection looks like from somewhere in the middle. States follow
 * from RFC 9293. Which sequence numbers can belong to a connection follows
 * Guido van Rooij, "Real Stateful TCP Packet Filtering in IP Filter".
 */
import { get16, get32 } from '../checksum.ts';
import type { NetSettings } from '../conf.ts';
import type { Packet } from '../packet.ts';

/** Numbers as ctnetlink reports them. */
export const SYN_SENT = 1;
export const SYN_RECV = 2;
export const ESTABLISHED = 3;
export const FIN_WAIT = 4;
export const CLOSE_WAIT = 5;
export const LAST_ACK = 6;
export const TIME_WAIT = 7;
export const CLOSE = 8;
export const SYN_SENT2 = 9;
export const TCP_STATE_NAMES = ['NONE', 'SYN_SENT', 'SYN_RECV', 'ESTABLISHED', 'FIN_WAIT', 'CLOSE_WAIT', 'LAST_ACK', 'TIME_WAIT', 'CLOSE', 'SYN_SENT2'];

const FIN = 1;
const SYN = 2;
const RST = 4;
const ACK = 16;
/** An acknowledgement may be this much older than the newest data, as in the paper. */
const OLD_ACK = 66000;
const MAX_SCALE = 14;

/** One end, as far as its packets tell. */
class End {
  /** It has sent something. */
  seen = false;
  /** Sequence number behind the last byte it sent. */
  end = 0;
  /** What the other end confirmed. */
  acked = 0;
  /** Up to here the other end's window allows it to send. Only known once the other end was seen. */
  limit = 0;
  /** Biggest window it offered. */
  window = 1;
  /** Window scale, -1 when it was not offered. */
  scale = -1;
  sack = false;
  /** Sequence number behind its FIN. */
  fin = -1;
}

const after = (a: number, b: number): boolean => ((a - b) | 0) > 0;
const later = (a: number, b: number): number => (after(a, b) ? a : b);
const plus = (a: number, n: number): number => (a + n) >>> 0;

interface Segment {
  flags: number;
  seq: number;
  end: number;
  /** Bytes, SYN and FIN count as one each. */
  length: number;
  ack: number;
  /** Highest number that the ACK or a SACK confirms. */
  highest: number;
  window: number;
}

function read(p: Packet, from: End): Segment {
  const b = p.buf;
  const t = p.transport;
  const flags = b[t + 13]!;
  const header = (b[t + 12]! >> 4) * 4;
  const seq = get32(b, t + 4);
  const length = p.length - (t - p.off) - header + (flags & SYN ? 1 : 0) + (flags & FIN ? 1 : 0);
  const ack = get32(b, t + 8);
  let highest = ack;
  for (let at = t + 20; at + 1 < t + header; ) {
    const kind = b[at]!;
    if (kind === 0) break;
    if (kind === 1) {
      at++;
      continue;
    }
    const n = b[at + 1]!;
    if (n < 2 || at + n > t + header) break;
    if (flags & SYN) {
      if (kind === 3 && n === 3) from.scale = Math.min(b[at + 2]!, MAX_SCALE);
      else if (kind === 4) from.sack = true;
    } else if (kind === 5) for (let i = at + 2; i + 8 <= at + n; i += 8) highest = later(get32(b, i + 4), highest);
    at += n;
  }
  return { flags, seq, length, end: plus(seq, length), ack, highest, window: get16(b, t + 14) };
}

/** `reopen`: a new connection between the same ports. `refused`: nobody wanted the connection. */
export type Judgement = 'ok' | 'invalid' | 'reopen' | 'refused';

export class TcpTrack {
  state = 0;
  /** The original direction first. */
  readonly ends: readonly [End, End] = [new End(), new End()];
  /** Which end sent the first FIN. */
  private firstFin = 0;
  /** Set when the connection was found in the middle, so that the window scales are not known. */
  private pickedUp = false;
  private repeats = 0;
  private last: Segment | null = null;

  /** Look at the first packet. Returns false when no connection begins like that. */
  begin(p: Packet, loose: boolean): boolean {
    const flags = p.buf[p.transport + 13]!;
    if (flags & RST) return false;
    if (!(flags & ACK)) {
      if ((flags & (SYN | FIN)) !== SYN) return false;
      this.state = SYN_SENT;
      return true;
    }
    if (!loose || flags & SYN) return false;
    this.state = ESTABLISHED;
    this.pickedUp = true;
    return true;
  }

  see(p: Packet, reply: boolean, settings: NetSettings): Judgement {
    const from = this.ends[reply ? 1 : 0];
    const to = this.ends[reply ? 0 : 1];
    const syn = (p.buf[p.transport + 13]! & (SYN | ACK)) === SYN;
    if (syn && from.seen) {
      if (this.state === TIME_WAIT || this.state === CLOSE) return 'reopen';
      // The receiver answers with a challenge, RFC 5961.
      if (this.state !== SYN_SENT && this.state !== SYN_SENT2 && this.state !== SYN_RECV) return 'ok';
    }
    const s = read(p, from);
    const opening = (s.flags & SYN) !== 0;
    if (!opening) s.window *= 2 ** (this.pickedUp ? MAX_SCALE : from.scale >= 0 && to.scale >= 0 ? from.scale : 0);
    if (s.flags & RST) return this.reset(s, from, to);
    if (!opening && !this.fits(s, from, to) && !settings.nf_conntrack_tcp_be_liberal) return 'invalid';

    from.end = from.seen && !opening ? later(s.end, from.end) : s.end;
    from.seen = true;
    from.window = Math.max(from.window, s.window);
    if (s.flags & ACK) {
      const limit = plus(s.ack, Math.max(s.window, 1));
      to.limit = to.seen ? later(limit, to.limit) : limit;
      to.acked = to.seen ? later(s.ack, to.acked) : s.ack;
      if (!to.seen) to.end = s.ack;
    }
    this.advance(s, reply, from, to);
    if (s.length > 0) {
      this.repeats = this.last?.seq === s.seq && this.last.end === s.end ? this.repeats + 1 : 0;
      this.last = s;
    }
    return 'ok';
  }

  /** The four conditions of the paper. Nothing is known about an end that was never seen. */
  private fits(s: Segment, from: End, to: End): boolean {
    if (from.seen && to.seen && after(s.end, from.limit)) return false;
    if (from.seen && after(plus(from.end, -Math.max(to.window, 1)), s.seq)) return false;
    if (!(s.flags & ACK) || !to.seen) return true;
    return !after(s.highest, to.end) && !after(plus(to.end, -OLD_ACK), s.ack);
  }

  private reset(s: Segment, from: End, to: End): Judgement {
    if (!from.seen) {
      // The answer to a SYN for a closed port.
      if (this.state === SYN_SENT && s.flags & ACK && s.ack !== to.end) return 'invalid';
      this.state = CLOSE;
      return 'refused';
    }
    if (to.seen && !this.pickedUp && s.seq !== from.end && s.seq !== from.acked) {
      // Only the exact number ends a connection at once, RFC 5961. Another one within the window is asked for again.
      return after(s.seq, from.limit) || after(from.acked, s.seq) ? 'invalid' : 'ok';
    }
    const answered = to.seen;
    this.state = CLOSE;
    return answered ? 'ok' : 'refused';
  }

  private advance(s: Segment, reply: boolean, from: End, to: End): void {
    const { flags } = s;
    if (flags & SYN) {
      if (!(flags & ACK)) {
        if (reply && this.state === SYN_SENT) this.state = SYN_SENT2;
      } else if ((reply && this.state === SYN_SENT) || this.state === SYN_SENT2) this.state = SYN_RECV;
      return;
    }
    if (flags & ACK && this.state === SYN_RECV && !reply) this.state = ESTABLISHED;
    if (flags & FIN) {
      from.fin = s.end;
      if (this.state === SYN_RECV || this.state === ESTABLISHED) {
        this.state = FIN_WAIT;
        this.firstFin = reply ? 1 : 0;
      } else if ((this.state === FIN_WAIT || this.state === CLOSE_WAIT) && (reply ? 1 : 0) !== this.firstFin) this.state = LAST_ACK;
      return;
    }
    if (!(flags & ACK) || to.fin < 0 || after(to.fin, s.ack)) return;
    if (this.state === FIN_WAIT) this.state = CLOSE_WAIT;
    else if (this.state === LAST_ACK) this.state = TIME_WAIT;
  }

  /** Both ends agreed on the connection, so it is worth keeping when the table is full. */
  get complete(): boolean {
    return this.state >= ESTABLISHED && this.state <= TIME_WAIT && this.ends[0].seen && this.ends[1].seen;
  }

  /** Seconds until the connection is forgotten. The name is that of the sysctl. */
  timeout(s: NetSettings): number {
    const usual = s[`nf_conntrack_tcp_timeout_${this.timeoutName}`];
    // The same segment again and again means that the other end is gone.
    if (this.repeats >= s.nf_conntrack_tcp_max_retrans) return Math.min(usual, s.nf_conntrack_tcp_timeout_max_retrans);
    if (this.state === ESTABLISHED && !(this.ends[0].seen && this.ends[1].seen)) return Math.min(usual, s.nf_conntrack_tcp_timeout_unacknowledged);
    return usual;
  }
  get timeoutName(): 'syn_sent' | 'syn_recv' | 'established' | 'fin_wait' | 'close_wait' | 'last_ack' | 'time_wait' | 'close' {
    switch (this.state) {
      case SYN_SENT: case SYN_SENT2: return 'syn_sent';
      case SYN_RECV: return 'syn_recv';
      case ESTABLISHED: return 'established';
      case FIN_WAIT: return 'fin_wait';
      case CLOSE_WAIT: return 'close_wait';
      case LAST_ACK: return 'last_ack';
      case TIME_WAIT: return 'time_wait';
      default: return 'close';
    }
  }
}
