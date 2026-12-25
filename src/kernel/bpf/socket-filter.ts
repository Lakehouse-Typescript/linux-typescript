/** SO_ATTACH_BPF: a program looks at each packet of a socket, see socket(7). */
import { EINVAL, fail } from '../errno.ts';
import type { FilterContext } from '../../net/bpf.ts';
import type { Task } from '../task.ts';
import { ProgramFile } from './files.ts';
import { SOCKET_FILTER, TYPES } from './programs.ts';
import type { Bpf, Program } from './programs.ts';

export class SocketProgram {
  /** There is no classic program to show. */
  readonly raw = new Uint8Array(0);
  private readonly bpf: Bpf;
  private readonly program: Program;

  private constructor(bpf: Bpf, program: Program) {
    this.bpf = bpf;
    this.program = program.hold();
  }
  /** The program behind a descriptor. */
  static of(t: Task, fd: number): SocketProgram {
    const f = t.files.get(fd);
    if (!(f instanceof ProgramFile) || f.program.type !== SOCKET_FILTER) return fail(EINVAL);
    return new SocketProgram(t.kernel.bpf, f.program);
  }
  /** The socket has another filter now, or is gone. */
  drop(): void {
    this.program.drop();
  }

  /** How many bytes of the packet to keep. 0 drops it. */
  run(c: FilterContext): number {
    const context = new Uint8Array(TYPES[SOCKET_FILTER]!.contextSize);
    const view = new DataView(context.buffer);
    const protocol = c.protocol ?? 0;
    view.setUint32(0, c.length, true);
    view.setUint32(4, c.kind ?? 0, true);
    view.setUint32(8, c.mark ?? 0, true);
    // Protocols are as in the packet.
    view.setUint32(16, ((protocol & 0xff) << 8) | (protocol >> 8), true);
    if (c.vlan !== undefined && c.vlan >= 0) {
      view.setUint32(20, 1, true);
      view.setUint32(24, c.vlan, true);
      view.setUint16(28, c.vlanType ?? 0);
    }
    view.setUint32(40, c.ifindex ?? 0, true);
    const bytes = c.whole ?? c.data;
    const data = bytes.length - c.data.length;
    return this.bpf.run(this.program, { context, packet: { bytes, data, network: data + (c.net ?? 0), link: c.link === undefined ? -1 : data + c.link } });
  }
}
