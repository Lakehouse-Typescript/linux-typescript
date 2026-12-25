/** What all network namespaces of one kernel share: the queue of arriving packets, and numbers that are handed out. */
import type { OpenFile } from '../fs/vfs.ts';
import type { KernelServices } from '../kernel/services.ts';
import { NeighbourConf } from './conf.ts';
import type { NetNamespace } from './namespace.ts';
import type { Packet } from './packet.ts';
import { SocketFs } from './sockfs.ts';
import { UnixSocket } from './unix.ts';

const stacks = new WeakMap<KernelServices, NetStack>();

/** Packets handled in one go before other deferred work gets a turn. */
const BATCH = 300;

export class NetStack {
  readonly kernel: KernelServices;
  readonly sockfs: SocketFs;
  /** The namespace that exists since boot. Hardware returns here when its namespace ends. */
  first: NetNamespace | null = null;
  readonly namespaces = new Set<NetNamespace>();
  /** What new devices of all namespaces start with, and the limits of the tables. */
  readonly neigh4 = new NeighbourConf();
  readonly neigh6 = new NeighbourConf({ locktime: 0 });
  private queue: Packet[] = [];
  private scheduled = false;
  /** Number of the last event about a device, /sys/kernel/uevent_seqnum. */
  ueventNumber = 0;
  private cookies = 0;
  /** Unix sockets that are on their way inside of messages, and how often. See unix-gc.ts. */
  readonly inFlight = new Map<OpenFile, number>();
  /** The collector is scheduled. */
  collecting = false;
  private filesUnderWay = 0;

  constructor(kernel: KernelServices) {
    this.kernel = kernel;
    this.sockfs = new SocketFs();
  }
  static of(kernel: KernelServices): NetStack {
    let s = stacks.get(kernel);
    if (!s) stacks.set(kernel, (s = new NetStack(kernel)));
    return s;
  }

  nextCookie(): number {
    return ++this.cookies;
  }

  /** Files go into a message. */
  sendAway(files: readonly OpenFile[]): void {
    this.filesUnderWay += files.length;
    for (const f of files) if (f instanceof UnixSocket) this.inFlight.set(f, (this.inFlight.get(f) ?? 0) + 1);
  }
  /** Files left a message, for whatever reason. */
  arrive(files: readonly OpenFile[]): void {
    this.filesUnderWay -= files.length;
    for (const f of files) {
      const n = this.inFlight.get(f);
      if (n === undefined) continue;
      if (n > 1) this.inFlight.set(f, n - 1);
      else this.inFlight.delete(f);
    }
  }
  get travelling(): number {
    return this.filesUnderWay;
  }

  /** Have a packet handled soon. Its device says where it arrived. */
  enqueue(p: Packet): void {
    this.queue.push(p);
    if (this.scheduled) return;
    this.scheduled = true;
    this.kernel.defer(this.drain);
  }

  private readonly drain = (): void => {
    let left = BATCH;
    while (this.queue.length > 0 && left > 0) {
      // Whatever arrives meanwhile goes to the next round, which keeps the order.
      const batch = this.queue;
      this.queue = [];
      left -= batch.length;
      for (const p of batch) {
        const dev = p.dev!;
        dev.ns.input(dev, p);
      }
    }
    this.scheduled = false;
    if (this.queue.length > 0) {
      this.scheduled = true;
      this.kernel.defer(this.drain);
    }
  };
}
