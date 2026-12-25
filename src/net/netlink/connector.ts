/**
 * NETLINK_CONNECTOR: messages with an address for parts of the kernel, see
 * Documentation/driver-api/connector.rst. One part answers here, the one that
 * tells what processes do: they start, run another program, change who they
 * are, end. Layouts as in the Apache-licensed Go package vishvananda/netlink.
 */
import type { TaskContext } from '../../kernel/context.ts';
import { CAP_NET_ADMIN } from '../../kernel/cred.ts';
import { EINVAL } from '../../kernel/errno.ts';
import type { ProcessEvent } from '../../kernel/processes.ts';
import type { Kernel } from '../../kernel/kernel.ts';
import type { Task } from '../../kernel/task.ts';
import { StructWriter } from '../../lib/struct.ts';
import { NetStack } from '../stack.ts';
import type { NetlinkSocket, Protocol } from './socket.ts';

export const NETLINK_CONNECTOR = 11;
/** Number and group of the process events. */
const PROCESSES = 1;
const NLMSG_DONE = 3;
const HEADERS = 36;

const [LISTEN, IGNORE] = [1, 2];
const BITS: Record<ProcessEvent, number> = {
  answer: 0, fork: 1, exec: 2, uid: 4, gid: 0x40, sid: 0x80, ptrace: 0x100, comm: 0x200, coredump: 0x4000_0000, exit: 0x8000_0000,
};
/** Only the ends of processes that did not go well. */
const FAILED = 0x2000_0000;
const EVERYTHING = Object.values(BITS).reduce((all, bit) => all + bit, FAILED);

class ProcessNews {
  private readonly kernel: Kernel;
  /** What the sockets want to hear that asked for it, 0 for nothing. */
  private readonly wishes = new Map<NetlinkSocket, number>();
  private sent = 0;

  constructor(kernel: Kernel) {
    this.kernel = kernel;
  }
  private static readonly all = new WeakMap<Kernel, ProcessNews>();
  static of(kernel: Kernel): ProcessNews {
    let news = this.all.get(kernel);
    if (!news) this.all.set(kernel, (news = new ProcessNews(kernel)));
    return news;
  }

  wish(sock: NetlinkSocket, mask: number | null): void {
    if (mask === null) this.wishes.delete(sock);
    else this.wishes.set(sock, mask);
    // Nothing is told as long as nobody listens.
    const wanted = [...this.wishes.values()].some((m) => m !== 0);
    this.kernel.processes.onEvent = wanted ? (what, t, numbers, name) => this.tell(what, t, numbers, name) : null;
  }

  private tell(what: ProcessEvent, t: Task, numbers: number[], name = ''): void {
    const w = new StructWriter(24).u32(t.tid).u32(t.pid);
    for (const n of numbers) w.u32(n >>> 0);
    if (name) w.str(name, 16);
    this.send(what, w.bytes, what === 'exit' && numbers[0] !== 0 ? BITS.exit + FAILED : BITS[what]);
  }
  /** The answer to a request, which all listeners get. */
  answer(ack: number, errno: number): void {
    this.send('answer', new StructWriter(24).u32(errno).bytes, 0, ack + 1);
  }

  private send(what: ProcessEvent, data: Uint8Array, bits: number, ack = 0): void {
    const number = this.sent++;
    const w = new StructWriter(HEADERS + 40);
    w.u32(HEADERS + 40).u16(NLMSG_DONE).u16(0).u32(number).u32(0);
    w.u32(PROCESSES).u32(PROCESSES).u32(number).u32(ack >>> 0).u16(40).u16(0);
    w.u32(BITS[what]).u32(0).u64(BigInt(Math.round(this.kernel.now()))).raw(data);
    NetStack.of(this.kernel).first?.netlink?.publish(NETLINK_CONNECTOR, PROCESSES, w.bytes, 0, (sock) => {
      const wish = this.wishes.get(sock) ?? EVERYTHING;
      return wish !== EVERYTHING && (wish & bits) === 0;
    });
  }
}

/** Requests count that come from the initial namespaces, with privileges. All others stay without an answer. */
function request(sock: NetlinkSocket, task: TaskContext, data: Uint8Array): void {
  const v = new DataView(data.buffer, data.byteOffset, data.length);
  if (data.length < HEADERS || v.getUint32(0, true) > data.length || v.getUint32(0, true) < HEADERS) return;
  const size = v.getUint16(32, true);
  const room = v.getUint32(0, true) - HEADERS;
  if (v.getUint32(16, true) !== PROCESSES || v.getUint32(20, true) !== PROCESSES || size > room || (size !== 4 && size !== 8)) return;
  if ((task as Task).pidRef.ns.parent || !task.capable(CAP_NET_ADMIN)) return;

  const news = ProcessNews.of((task as Task).kernel);
  const ack = v.getUint32(28, true);
  const op = v.getUint32(HEADERS, true);
  if (op === LISTEN) {
    const asked = size === 8 ? (v.getUint32(HEADERS + 4, true) & EVERYTHING) >>> 0 : 0;
    news.wish(sock, asked || EVERYTHING);
  } else if (op === IGNORE) news.wish(sock, 0);
  news.answer(ack, op === LISTEN || op === IGNORE ? 0 : EINVAL);
}

export const connectorProtocol: Protocol = {
  groups: 32,
  open: false,
  chat: false,
  onlyFirst: true,
  request: () => {},
  batch(sock, task, data) {
    request(sock, task, data);
    return true;
  },
  closed: (sock) => ProcessNews.of(sock.ns.kernel as Kernel).wish(sock, null),
};
