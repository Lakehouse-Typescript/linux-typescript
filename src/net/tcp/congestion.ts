/** Congestion control: Reno (RFC 5681) and CUBIC (RFC 9438). Windows are counted in segments. */
import { ENOENT, fail } from '../../kernel/errno.ts';

export interface Window {
  cwnd: number;
  ssthresh: number;
  /** Smallest round trip seen, in nanoseconds. */
  minRtt: number;
  srtt: number;
}

export interface Congestion {
  readonly name: string;
  /** `acked` segments were delivered while the window was in full use. */
  acked(w: Window, acked: number, now: number): void;
  /** The threshold after a loss. */
  reduce(w: Window): number;
  /** Forget the history, after a timeout or a long pause. */
  reset(): void;
}

/** Below the threshold the window doubles every round trip. Returns the segments that are left for the slow part. */
function slowStart(w: Window, acked: number): number {
  const grown = Math.min(w.cwnd + acked, w.ssthresh);
  const left = acked - (grown - w.cwnd);
  w.cwnd = grown;
  return left;
}

export class Reno implements Congestion {
  readonly name = 'reno';
  private credit = 0;

  acked(w: Window, acked: number): void {
    if (w.cwnd < w.ssthresh) {
      acked = slowStart(w, acked);
      if (acked <= 0) return;
    }
    this.credit += acked;
    if (this.credit >= w.cwnd) {
      const n = Math.floor(this.credit / w.cwnd);
      this.credit -= n * w.cwnd;
      w.cwnd += n;
    }
  }
  reduce(w: Window): number {
    return Math.max(w.cwnd >> 1, 2);
  }
  reset(): void {
    this.credit = 0;
  }
}

const C = 0.4;
const BETA = 0.7;

export class Cubic implements Congestion {
  readonly name = 'cubic';
  private maxWindow = 0;
  private epoch = 0;
  private origin = 0;
  private k = 0;
  private friendly = 0;
  private credit = 0;

  acked(w: Window, acked: number, now: number): void {
    if (w.cwnd < w.ssthresh) {
      acked = slowStart(w, acked);
      if (acked <= 0) return;
    }
    if (this.epoch === 0) {
      this.epoch = now;
      this.friendly = w.cwnd;
      if (w.cwnd < this.maxWindow) {
        this.k = Math.cbrt((this.maxWindow - w.cwnd) / C);
        this.origin = this.maxWindow;
      } else {
        this.k = 0;
        this.origin = w.cwnd;
      }
    }
    const t = (now - this.epoch + w.minRtt) / 1e9;
    const target = Math.min(this.origin + C * (t - this.k) ** 3, w.cwnd * 1.5);
    // Never slower than Reno would be, RFC 9438 4.3.
    this.friendly += ((3 * (1 - BETA)) / (1 + BETA)) * (acked / w.cwnd);
    const goal = Math.max(target, this.friendly);
    this.credit += goal > w.cwnd ? ((goal - w.cwnd) / w.cwnd) * acked : acked / (100 * w.cwnd);
    if (this.credit >= 1) {
      const n = Math.floor(this.credit);
      this.credit -= n;
      w.cwnd += n;
    }
  }
  reduce(w: Window): number {
    // Fast convergence: a flow that did not reach its old maximum leaves room to newcomers.
    this.maxWindow = w.cwnd < this.maxWindow ? (w.cwnd * (1 + BETA)) / 2 : w.cwnd;
    this.epoch = 0;
    return Math.max(Math.floor(w.cwnd * BETA), 2);
  }
  reset(): void {
    this.maxWindow = 0;
    this.epoch = 0;
    this.credit = 0;
  }
}

export const CONGESTION_NAMES: readonly string[] = ['reno', 'cubic'];

export function makeCongestion(name: string): Congestion {
  if (name === 'cubic') return new Cubic();
  if (name === 'reno') return new Reno();
  return fail(ENOENT);
}
