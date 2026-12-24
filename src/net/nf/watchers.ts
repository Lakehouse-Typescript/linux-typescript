/** Programs that joined a log group, like ulogd or `tcpdump -i nflog`. */
import { ENOBUFS } from '../../kernel/errno.ts';
import type { Timer } from '../../kernel/services.ts';
import type { ByteString } from '../../lib/bytes.ts';
import { Writer } from '../netlink/attributes.ts';
import { encode } from '../netlink/socket.ts';
import type { NetlinkSocket } from '../netlink/socket.ts';
import type { Eval } from './eval.ts';
import { sender } from './eval.ts';
import { HOOK_FORWARD } from './hooks.ts';

const NFULNL_MSG_PACKET = 0x0400;
const NLMSG_DONE = 3;
const COPY_PACKET = 2;
/** What fits into one attribute. */
export const FULL_RANGE = 65531;
const TICK = 1e7;

/** One group and the program that hears it. */
export class Watcher {
  readonly sock: NetlinkSocket;
  readonly group: number;
  /** The settings and defaults of libnetfilter_log(3). */
  mode = COPY_PACKET;
  range = FULL_RANGE;
  flags = 0;
  /** Packets that may wait for company, and for how many hundredths of a second. */
  threshold = 100;
  patience = 100;
  bufferSize = 4096;
  sequence = 0;
  private waiting: Uint8Array[] = [];
  private size = 0;
  private timer: Timer | null = null;

  constructor(sock: NetlinkSocket, group: number) {
    this.sock = sock;
    this.group = group;
  }

  add(message: Uint8Array, threshold: number): void {
    if (this.size + message.length > this.bufferSize) this.flush();
    this.waiting.push(message);
    this.size += message.length;
    if (this.waiting.length >= Math.min(this.threshold, threshold || this.threshold)) this.flush();
    else {
      const { kernel } = this.sock.ns;
      this.timer ??= kernel.addTimer(kernel.now() + this.patience * TICK, () => this.flush());
    }
  }
  flush(): void {
    this.timer?.cancel();
    this.timer = null;
    const { waiting } = this;
    if (waiting.length === 0) return;
    this.waiting = [];
    this.size = 0;
    if (this.sock.closed) return;
    // The end mark tells a reader of several that it has them all.
    if (waiting.length > 1) waiting.push(encode({ type: NLMSG_DONE, body: Uint8Array.of(0, 0, 0, 0) }, 0, 0));
    if (this.sock.hear(waiting.length === 1 ? waiting[0]! : join(waiting), 0, 0) < 0) this.sock.setError(ENOBUFS);
  }
  drop(): void {
    this.waiting = [];
    this.flush();
  }
  /** Its line in /proc/net/netfilter/nfnetlink_log. */
  describe(): string {
    const n = (v: number, width: number): string => String(v).padStart(width);
    return `${n(this.group, 5)} ${n(this.sock.port, 6)} ${n(this.waiting.length, 5)} ${this.mode} ${n(this.range, 5)} ${n(this.patience, 6)} ${n(1, 2)}\n`;
  }
}
function join(parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

export class LogWatchers {
  private readonly groups = new Map<number, Watcher>();
  private total = 0;

  get(group: number): Watcher | undefined {
    const g = this.groups.get(group);
    if (!g?.sock.closed) return g;
    this.unbind(group);
    return undefined;
  }
  bind(group: number, sock: NetlinkSocket): void {
    this.groups.set(group, new Watcher(sock, group));
  }
  unbind(group: number): void {
    this.groups.get(group)?.drop();
    this.groups.delete(group);
  }
  list(): string {
    return [...this.groups.keys()].map((g) => this.get(g)?.describe() ?? '').join('');
  }

  /** `snapLength` is -1 when the rule leaves it to the program. */
  send(e: Eval, group: number, prefix: ByteString, snapLength: number, threshold: number): void {
    const g = this.get(group);
    if (!g) return;
    const { p, input, output } = e;
    const w = new Writer();
    w.b(e.family).b(0).n(group);
    w.bytes(1, Uint8Array.of(p.protocol >> 8, p.protocol & 255, e.hook, 0)).text(10, prefix);
    if (input) w.be32(4, input.index);
    if (output) w.be32(5, output.index);
    if (p.mark) w.be32(2, p.mark);
    if (input?.framed && p.mac >= 0 && p.net - p.mac >= 14) {
      const mac = new Uint8Array(12);
      mac[1] = 6;
      mac.set(p.buf.subarray(p.mac + 6, p.mac + 12), 4);
      w.bytes(8, mac).be16(15, input.type).be16(17, p.net - p.mac).bytes(16, p.buf.slice(p.mac, p.net));
    }
    if (input && e.hook <= HOOK_FORWARD) {
      const time = new DataView(new ArrayBuffer(16));
      const now = p.stamp || g.sock.ns.kernel.realtime();
      time.setBigUint64(0, now / 1_000_000_000n);
      time.setBigUint64(8, (now % 1_000_000_000n) / 1000n);
      w.bytes(3, new Uint8Array(time.buffer));
    }
    const from = sender(e);
    if (from) w.be32(11, from.creator.uid).be32(14, from.creator.gid);
    if (g.flags & 1) w.be32(12, g.sequence++);
    if (g.flags & 2) w.be32(13, ++this.total);
    if (g.mode === COPY_PACKET && snapLength !== 0) {
      const all = p.view();
      w.bytes(9, all.slice(0, Math.min(all.length, g.range, snapLength < 0 ? FULL_RANGE : snapLength)));
    }
    g.add(encode({ type: NFULNL_MSG_PACKET, body: w.finish() }, 0, 0), threshold);
  }
}
