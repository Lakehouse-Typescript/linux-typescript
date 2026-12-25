/** The descriptor of an io_uring instance. */
import { PAGE_SIZE } from '../../cpu/layout.ts';
import { AnonFile, FixedInode } from '../../fs/anon.ts';
import { O_RDWR } from '../../fs/vfs.ts';
import type { Mappable } from '../../fs/vfs.ts';
import type { TaskContext } from '../context.ts';
import { ENOMEM, ESPIPE, fail } from '../errno.ts';
import type { Kernel } from '../kernel.ts';
import { POLLIN, POLLOUT, POLLRDNORM, POLLWRNORM } from '../wait.ts';
import type { WaitQueue } from '../wait.ts';
import { OFF_PBUF_RING, OFF_REGION, OFF_SQES, OPS } from './abi.ts';
import { BufferRing } from './buffers.ts';
import type { Ring } from './ring.ts';
import { KernelPages } from './rings.ts';
import type { Shared } from './rings.ts';

export class UringFile extends AnonFile {
  readonly ring: Ring;
  constructor(kernel: Kernel, ring: Ring) {
    super(new FixedInode(kernel.filesystems.anonFs, 0o600, kernel.realtime()), '[io_uring]', O_RDWR);
    this.ring = ring;
  }
  override seek(): number {
    return fail(ESPIPE);
  }
  /** A ring in a message could be all that keeps the message alive. */
  override get travels(): boolean {
    return false;
  }
  /** What lies at an offset, and where that begins. */
  private area(offset: number): [memory: Shared | null, start: number] {
    const { rings } = this.ring;
    if (offset >= OFF_PBUF_RING) {
      const id = Math.floor((offset - OFF_PBUF_RING) / 65536);
      const group = this.ring.groups.get(id);
      return [group instanceof BufferRing ? group.pages : null, OFF_PBUF_RING + id * 65536];
    }
    const start = Math.floor(offset / AREA) * AREA;
    if (start === OFF_REGION) return [this.ring.region?.pages ?? null, start];
    return [start < OFF_SQES ? rings.head : start === OFF_SQES ? rings.entries : null, start];
  }
  /** An area always shows from its beginning. Any length will do, behind the end there is nothing to see. */
  override mappable(_task: TaskContext, _shared: boolean, _writable: boolean, offset = 0): Mappable {
    const [area, start] = this.area(offset % 2 ** 32);
    return area instanceof KernelPages ? { pages: area.pages, offset: start } : fail(ENOMEM);
  }
  override poll(): number {
    const { ring } = this;
    let mask = 0;
    if (ring.rings.submitted < ring.rings.shape.sqEntries) mask |= POLLOUT | POLLWRNORM;
    if (ring.rings.ready > 0 || ring.overflow.length > 0 || ring.hasWork) mask |= POLLIN | POLLRDNORM;
    return mask;
  }
  override pollQueues(): readonly WaitQueue[] {
    return [this.ring.arrived];
  }
  override fdInfo(): string {
    const { ring } = this;
    const { rings } = ring;
    const { sqEntries, cqEntries } = rings.shape;
    const hex = (n: number): string => `0x${(n >>> 0).toString(16)}`;
    let s = `SqMask:\t${hex(sqEntries - 1)}\nSqHead:\t${rings.taken}\nSqTail:\t${rings.sqTail}\nCachedSqHead:\t${rings.taken}\n`;
    s += `CqMask:\t${hex(cqEntries - 1)}\nCqHead:\t${rings.cqHead}\nCqTail:\t${rings.posted}\nCachedCqTail:\t${rings.posted}\n`;
    s += `SQEs:\t${rings.submitted}\n`;
    for (let i = 0; i < rings.submitted; i++) {
      const at = (rings.taken + i) >>> 0;
      const v = new DataView(rings.peekEntry(at).buffer);
      s += `${String(at & (sqEntries - 1)).padStart(5)}: opcode:${OPS[v.getUint8(0)] ?? 'INVALID'}, fd:${v.getInt32(4, true)}, flags:${v.getUint8(1).toString(16)}, off:${v.getBigUint64(8, true)}, `;
      s += `addr:0x${v.getBigUint64(16, true).toString(16)}, rw_flags:0x${v.getUint32(28, true).toString(16)}, buf_index:${v.getUint16(40, true)} user_data:${v.getBigUint64(32, true)}\n`;
    }
    s += `CQEs:\t${rings.ready}\n`;
    for (let i = 0; i < rings.ready; i++) {
      const at = (rings.cqHead + i) >>> 0;
      const v = new DataView(rings.peek(at).buffer);
      s += `${String(at & (cqEntries - 1)).padStart(5)}: user_data:${v.getBigUint64(0, true)}, res:${v.getInt32(8, true)}, flag:${v.getUint32(12, true).toString(16)}\n`;
    }
    s += `SqThread:\t-1\nSqThreadCpu:\t-1\nSqTotalTime:\t0\nSqWorkTime:\t0\n`;
    s += `UserFiles:\t${ring.files?.length ?? 0}\n`;
    for (const [i, node] of (ring.files ?? []).entries()) if (node) s += `${String(i).padStart(5)}: ${node.value!.path?.dentry.name ?? node.value!.label}\n`;
    s += `UserBufs:\t${ring.buffers?.length ?? 0}\n`;
    for (const [i, node] of (ring.buffers ?? []).entries()) s += node?.value ? `${String(i).padStart(5)}: 0x${node.value.addr.toString(16)}/${node.value.length}\n` : `${String(i).padStart(5)}: <none>\n`;
    s += 'PollList:\n';
    for (const r of ring.active) if (r.name === 'POLL_ADD') s += `  op=${r.sqe.op}, task_works=0\n`;
    s += `CqOverflowList:\n`;
    for (const c of ring.overflow) s += `  user_data=${c.data}, res=${c.result}, flags=${c.flags.toString(16)}\n`;
    return `${s}NAPI:\tdisabled\n`;
  }
  protected override release(): void {
    const { ring } = this;
    const { groups } = ring;
    for (const g of groups.values()) if (g instanceof BufferRing) g.pages?.free();
    ring.close();
    for (const area of [ring.rings.head, ring.rings.entries, ring.region?.pages]) if (area instanceof KernelPages) area.free();
  }
}
/** Pages that belong to an area lie at the same places behind each of its offsets. */
export const pagesOfArea = (index: number): number => index % (AREA / PAGE_SIZE);
const AREA = OFF_SQES / 2;
