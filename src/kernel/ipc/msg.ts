/** Message queues: msgget(2), msgsnd(2), msgrcv(2), msgctl(2). */
import { Heap } from '../../lib/heap.ts';
import { StructReader, StructWriter } from '../../lib/struct.ts';
import { CAP_SYS_RESOURCE } from '../cred.ts';
import { E2BIG, EAGAIN, EIDRM, EINTR, EINVAL, ENOMSG, EPERM, fail } from '../errno.ts';
import type { Pid } from '../pid.ts';
import type { Task } from '../task.ts';
import { WaitQueue } from '../wait.ts';
import type { Blocking, Maybe } from '../wait.ts';
import type { IpcNamespace } from './namespace.ts';
import { IPC_INFO, IPC_NOWAIT, IPC_RMID, IPC_SET, IPC_STAT, IpcObject, seconds, showPid } from './table.ts';

const MSG_NOERROR = 0o10000;
const MSG_EXCEPT = 0o20000;
const MSG_COPY = 0o40000;
const [MSG_STAT, MSG_INFO, MSG_STAT_ANY] = [11, 12, 13];

interface Message {
  type: bigint;
  data: Uint8Array;
  prev: Message | null;
  next: Message | null;
  nextOfType: Message | null;
}

interface TypeQueue {
  heapIndex: number;
  first: Message;
  last: Message;
}

export class MsgQueue extends IpcObject {
  private first: Message | null = null;
  private last: Message | null = null;
  private readonly byType = new Map<bigint, TypeQueue>();
  private readonly lowest = new Heap<TypeQueue>((a, b) => a.first.type < b.first.type);
  private readonly positions: Message[] = [];
  count = 0;
  bytes = 0;
  maxBytes: number;
  sent = 0;
  received = 0;
  sender: Pid | null = null;
  receiver: Pid | null = null;
  readonly room = new WaitQueue();
  readonly arrived = new WaitQueue();

  constructor(t: Task, key: number, mode: number) {
    super(t, key, mode);
    this.maxBytes = t.ns.ipc.msgMnb;
  }
  fits(length: number): boolean {
    return this.bytes + length <= this.maxBytes && this.count + 1 <= this.maxBytes;
  }
  put(type: bigint, data: Uint8Array): void {
    const m: Message = { type, data, prev: this.last, next: null, nextOfType: null };
    if (this.last) this.last.next = m;
    else this.first = m;
    this.last = m;
    if (this.byType.size) this.index(m);
    this.count++;
    this.bytes += data.length;
  }
  private index(m: Message): void {
    const group = this.byType.get(m.type);
    if (group) {
      group.last.nextOfType = m;
      group.last = m;
    } else {
      const added = { heapIndex: -1, first: m, last: m };
      this.byType.set(m.type, added);
      this.lowest.push(added);
    }
  }
  pick(type: bigint, flags: number): Message | null {
    if (flags & MSG_COPY) {
      if (type < 0n || type >= BigInt(this.count)) return null;
      // A sequence of positional copies should only walk the queue once.
      const i = Number(type);
      const seen = this.positions;
      while (seen.length <= i) seen.push(seen.length ? seen[seen.length - 1]!.next! : this.first!);
      return seen[i]!;
    }
    if (type === 0n) return this.first;
    if (type > 0n && flags & MSG_EXCEPT) {
      let m = this.first;
      while (m && m.type === type) m = m.next;
      return m;
    }
    // FIFO needs no index. For short queues a scan is cheaper than building one.
    if (!this.byType.size) {
      if (this.count <= 16) {
        let best: Message | null = null;
        for (let m = this.first; m; m = m.next) {
          if (m.type === type) return m;
          if (m.type <= -type && (!best || m.type < best.type)) best = m;
        }
        return best;
      }
      for (let m = this.first; m; m = m.next) this.index(m);
    }
    if (type > 0n) return this.byType.get(type)?.first ?? null;
    const m = this.lowest.top?.first;
    return m && m.type <= -type ? m : null;
  }
  remove(m: Message): void {
    if (m.prev) m.prev.next = m.next;
    else this.first = m.next;
    if (m.next) m.next.prev = m.prev;
    else this.last = m.prev;
    if (this.byType.size) {
      // Every consuming selector takes the oldest message of its chosen type.
      const group = this.byType.get(m.type)!;
      if (m.nextOfType) group.first = m.nextOfType;
      else {
        this.byType.delete(m.type);
        this.lowest.remove(group);
      }
    }
    if (this.positions.length) this.positions.length = 0;
    this.count--;
    this.bytes -= m.data.length;
  }
  struct(t: Task): Uint8Array {
    const w = this.writePerm(t, new StructWriter(120)).u64(this.sent).u64(this.received).u64(this.changed);
    return w.u64(this.bytes).u64(this.count).u64(this.maxBytes).u32(showPid(t, this.sender)).u32(showPid(t, this.receiver)).bytes;
  }
}

export function msgget(t: Task, key: number, flags: number): number {
  const ns = t.ns.ipc;
  return ns.msgs.open(t, key, flags, ns.msgMni, () => new MsgQueue(t, key, flags), () => {});
}

export function msgsnd(t: Task, id: number, at: number, size: number, flags: number): Maybe<number> {
  const ns = t.ns.ipc;
  if (size < 0 || size > ns.msgMax || id < 0) fail(EINVAL);
  const type = BigInt.asIntN(64, t.mem.readBig(at));
  if (type < 1n) fail(EINVAL);
  const data = t.mem.read(at + 8, size);
  const q = ns.msgs.get(id);
  q.demand(t, 2);
  const put = (): number => {
    q.put(type, data);
    q.sender = t.process.pid;
    q.sent = seconds(t);
    q.arrived.wakeAll();
    return 0;
  };
  if (q.fits(size)) return put();
  if (flags & IPC_NOWAIT) return fail(EAGAIN);
  return (function* (): Blocking<number> {
    for (;;) {
      const why = yield* t.sleep(q.room);
      if (q.removed) return -EIDRM;
      if (q.fits(size)) return put();
      if (why === 'signal') return -EINTR;
    }
  })();
}

export function msgrcv(t: Task, id: number, at: number, size: number, type: bigint, flags: number): Maybe<number> {
  if (id < 0 || size < 0) fail(EINVAL);
  if (flags & MSG_COPY && (flags & MSG_EXCEPT || !(flags & IPC_NOWAIT))) fail(EINVAL);
  const q = t.ns.ipc.msgs.get(id);
  q.demand(t, 4);
  const take = (): number | null => {
    const m = q.pick(type, flags);
    if (!m) return null;
    if (m.data.length > size && !(flags & MSG_NOERROR)) fail(E2BIG);
    if (!(flags & MSG_COPY)) {
      q.remove(m);
      q.receiver = t.process.pid;
      q.received = seconds(t);
      q.room.wakeAll();
    }
    const data = m.data.subarray(0, size);
    t.mem.write(at, new StructWriter(8).u64(BigInt.asUintN(64, m.type)).bytes);
    t.mem.write(at + 8, data);
    return data.length;
  };
  const now = take();
  if (now !== null) return now;
  if (flags & IPC_NOWAIT) return fail(ENOMSG);
  return (function* (): Blocking<number> {
    for (;;) {
      const why = yield* t.sleep(q.arrived);
      if (q.removed) return -EIDRM;
      const got = take();
      if (got !== null) return got;
      if (why === 'signal') return -EINTR;
    }
  })();
}

export function removeQueue(ns: IpcNamespace, q: MsgQueue): void {
  ns.msgs.remove(q);
  q.room.wakeAll();
  q.arrived.wakeAll();
}

export function msgctl(t: Task, id: number, cmd: number, buf: number): number {
  const ns = t.ns.ipc;
  if (id < 0) fail(EINVAL);
  switch (cmd) {
    case IPC_INFO:
    case MSG_INFO: {
      const all = ns.msgs.all();
      const info = cmd === MSG_INFO;
      const w = new StructWriter(32);
      w.u32(info ? all.length : Math.floor((ns.msgMni * ns.msgMnb) / 1024)).u32(info ? all.reduce((n, q) => n + q.count, 0) : ns.msgMnb);
      w.u32(ns.msgMax).u32(ns.msgMnb).u32(ns.msgMni).u32(16).u32(info ? all.reduce((n, q) => n + q.bytes, 0) : ns.msgMnb).u16(0xffff);
      t.mem.write(buf, w.bytes);
      return ns.msgs.highest;
    }
    case IPC_STAT:
    case MSG_STAT:
    case MSG_STAT_ANY: {
      const q = cmd === IPC_STAT ? ns.msgs.get(id) : ns.msgs.at(id);
      if (cmd !== MSG_STAT_ANY) q.demand(t, 4);
      t.mem.write(buf, q.struct(t));
      return cmd === IPC_STAT ? 0 : q.id;
    }
    case IPC_SET: {
      const bytes = t.mem.read(buf, 120);
      const q = ns.msgs.get(id);
      q.demandOwner(t);
      const maxBytes = new StructReader(bytes).at(48 + 40).u64();
      if (maxBytes > ns.msgMnb && !t.capable(CAP_SYS_RESOURCE, ns.userns)) fail(EPERM);
      q.setPerm(t, bytes);
      q.maxBytes = maxBytes;
      q.room.wakeAll();
      return 0;
    }
    case IPC_RMID: {
      const q = ns.msgs.get(id);
      q.demandOwner(t);
      removeQueue(ns, q);
      return 0;
    }
    default:
      return fail(EINVAL);
  }
}

export function msgTable(t: Task): string {
  const p = (v: string | number, n: number): string => String(v).padStart(n);
  const u = t.cred.userns;
  return (
    '       key      msqid perms      cbytes       qnum lspid lrpid   uid   gid  cuid  cgid      stime      rtime      ctime\n' +
    t.ns.ipc.msgs.all().map((q) =>
      `${p(q.key | 0, 10)} ${p(q.id, 10)}  ${p(q.mode.toString(8), 4)}  ${p(q.bytes, 10)} ${p(q.count, 10)} ${p(showPid(t, q.sender), 5)} ${p(showPid(t, q.receiver), 5)} ` +
      `${p(u.showUid(q.uid), 5)} ${p(u.showGid(q.gid), 5)} ${p(u.showUid(q.cuid), 5)} ${p(u.showGid(q.cgid), 5)} ${p(q.sent, 10)} ${p(q.received, 10)} ${p(q.changed, 10)}\n`).join('')
  );
}
