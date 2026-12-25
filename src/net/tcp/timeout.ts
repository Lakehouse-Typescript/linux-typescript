/** What a connection does when nothing happens for too long. */
import type { Conn } from './conn.ts';
import { WAIT_NOTHING, WAIT_PROBE, WAIT_REORDER, WAIT_RTO, WAIT_WINDOW } from './conn.ts';
import { pushOut, sendReset, sendSyn, sendWindowProbe } from './send.ts';
import { ETIMEDOUT } from '../../kernel/errno.ts';
import { CLOSE, SYN_RECV, SYN_SENT } from './states.ts';

/** TCP_CORK holds data back for at most 200 milliseconds, see tcp(7). */
export const TCP_CORK_TIME = 200e6;

/** How long `n` retransmissions take, the way tcp_retries2 is documented in ip-sysctl. */
export function patience(n: number, first: number, most: number): number {
  let total = 0;
  for (let i = 0; i <= n; i++) total += Math.min(first * 2 ** i, most);
  return total;
}

function givenUp(c: Conn, now: number, timeouts: number): boolean {
  const { sysctl } = c.ns;
  const { userTimeout } = c.sock;
  const since = c.ack.firstTimeout;
  if (c.state === SYN_SENT) {
    if (userTimeout > 0) return since > 0 && now - since >= userTimeout * 1e6;
    // The number stands for the time that so many doublings take, although the first ones do not double.
    return since > 0 && now - since >= patience(c.sock.synRetries || sysctl.tcp_syn_retries, 1e9, c.sock.longestRto * 1e6) - 1e6;
  }
  if (c.state === SYN_RECV) return timeouts > (c.sock.synRetries || sysctl.tcp_synack_retries);
  if (since === 0) return false;
  if (userTimeout > 0) return now - since >= userTimeout * 1e6;
  // Nobody cares about the data of a closed socket for long. 0 stands for 8, see tcp(7).
  const retries = c.orphan ? sysctl.tcp_orphan_retries || 8 : sysctl.tcp_retries2;
  return now - since >= patience(retries, sysctl.tcp_rto_min_us * 1e3, c.sock.longestRto * 1e6) - 1e6;
}

export function retransmitTimeout(c: Conn): void {
  const what = c.waiting;
  c.waiting = WAIT_NOTHING;
  if (c.state === CLOSE) return;
  const { ack } = c;
  const now = c.now();
  if (what === WAIT_REORDER) {
    ack.reorderTimeout(now);
    return;
  }
  if (what === WAIT_PROBE) {
    ack.probe();
    return;
  }
  if (what === WAIT_WINDOW) {
    windowTimeout(c, now);
    return;
  }
  if (what !== WAIT_RTO) return;
  ack.timeouts++;
  if (givenUp(c, now, ack.timeouts)) {
    c.timedOut();
    return;
  }
  ack.firstTimeout ||= c.handshaking ? ack.synTime : now;
  if (c.handshaking) {
    if (c.deferred && now - c.created < c.sock.deferAccept * 1e9) {
      // The other end is there, but we only want to hear from it when it has something to say.
      c.waitFor(WAIT_RTO, ack.synWait());
      return;
    }
    c.ns.mib.tcpExt.TCPTimeouts++;
    c.ns.mib.tcp.RetransSegs++;
    if (c.state === SYN_SENT) c.ns.mib.tcpExt.TCPSynRetrans++;
    if (c.v6) c.labelFlow(true);
    if (!c.held) sendSyn(c);
    c.waitFor(WAIT_RTO, ack.synWait());
    return;
  }
  if (c.v6) c.labelFlow(true);
  ack.timeout(now);
}

/** The window has been closed for a while, or data was held back long enough. */
function windowTimeout(c: Conn, now: number): void {
  const { ack, out } = c;
  if (!out.hasUnsent || ack.sentPackets > 0) return;
  const s = out.peekUnsent()!;
  if (out.una + c.window > s.seq || s.data.length === 0) {
    ack.probes = 0;
    const before = c.next;
    pushOut(c, true);
    if (c.next !== before) return;
  }
  ack.firstTimeout ||= now;
  const { sysctl } = c.ns;
  const { userTimeout } = c.sock;
  const limit = c.orphan ? sysctl.tcp_orphan_retries || 8 : sysctl.tcp_retries2;
  // As long as probes are answered, a closed window may last forever.
  if (userTimeout > 0 ? now - ack.firstTimeout >= userTimeout * 1e6 && ack.unanswered > 0 : ack.unanswered >= limit) {
    c.timedOut();
    return;
  }
  ack.probes++;
  ack.unanswered++;
  sendWindowProbe(c);
  c.waitFor(WAIT_WINDOW, Math.min(ack.rto() * 2 ** ack.probes, c.sock.longestRto * 1e6));
}

export function keepAliveCheck(c: Conn): void {
  const { sock, ack } = c;
  if (!sock.keepAlive || c.state === CLOSE || c.handshaking) return;
  const now = c.now();
  // Data under way is as good as a probe.
  if (ack.sentPackets > 0 || c.out.hasUnsent) {
    c.life.set(now + sock.keepIdle);
    return;
  }
  const quiet = now - c.lastReceived;
  if (quiet < sock.keepIdle) {
    c.life.set(c.lastReceived + sock.keepIdle);
    return;
  }
  const { userTimeout } = sock;
  if (userTimeout > 0 ? quiet >= userTimeout * 1e6 && c.keepProbes > 0 : c.keepProbes >= sock.keepCount) {
    sendReset(c);
    c.ns.mib.tcpExt.TCPAbortOnTimeout++;
    c.fail(c.softError || ETIMEDOUT);
    return;
  }
  c.keepProbes++;
  c.ns.mib.tcpExt.TCPKeepAlive++;
  sendWindowProbe(c);
  c.life.set(now + sock.keepInterval);
}
