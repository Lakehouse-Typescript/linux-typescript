/**
 * Programs that sockets run for what they receive, see socket(7): filters
 * (SO_ATTACH_FILTER, SO_ATTACH_BPF), and the choice between sockets that share
 * an address with SO_REUSEPORT.
 */
import type { FilterContext } from './bpf.ts';
import type { Packet } from './packet.ts';

/** A classic program, or one that came from bpf(2). */
export interface PacketProgram {
  /** The instructions of a classic program. */
  readonly raw: Uint8Array;
  /** How many bytes to keep, 0 for none, or the number of a socket. */
  run(c: FilterContext): number;
  /** Nobody uses it here any more. */
  drop?(): void;
}

/** The filter of a socket. Accepted sockets share it with their listener. */
export class SocketFilter {
  readonly program: PacketProgram;
  private users = 1;

  constructor(program: PacketProgram) {
    this.program = program;
  }
  hold(): this {
    this.users++;
    return this;
  }
  drop(): void {
    if (--this.users === 0) this.program.drop?.();
  }
}

/** What a program can ask about a packet. Its data starts at `from`, normally with the header that comes next. */
export function contextOf(p: Packet, payload = 0, from = p.off): FilterContext {
  p.flatten();
  const data = p.buf.subarray(from, p.end);
  const first = p.mac >= 0 ? p.mac : p.net;
  return {
    data, length: data.length, whole: p.buf.subarray(first, p.end), net: p.net - from, link: first - from, payload,
    protocol: p.protocol, kind: p.kind, ifindex: p.dev?.index, hatype: p.dev?.type, mark: p.mark, vlan: p.vlan, vlanType: p.vlanType,
  };
}
/** For messages between sockets, which have no headers and no device. */
export const contextOfMessage = (data: Uint8Array): FilterContext => ({ data, length: data.length, net: 0 });

interface Member {
  team: Team | null;
}
/** Sockets that share an address with SO_REUSEPORT. The program says which one gets a packet. */
export class Team {
  private readonly members: Member[] = [];
  program: PacketProgram | null = null;

  /** The team of a socket, which is alone in a new one if it had none. */
  static of(s: Member): Team {
    if (s.team === null) new Team().join(s);
    return s.team!;
  }
  join(s: Member): void {
    s.team = this;
    this.members.push(s);
  }
  /** The last one moves to the place that becomes free. */
  leave(s: Member): void {
    const last = this.members.pop();
    if (last !== undefined && last !== s) this.members[this.members.indexOf(s)] = last;
    s.team = null;
    if (this.members.length === 0) this.use(null);
  }
  use(program: PacketProgram | null): void {
    this.program?.drop?.();
    this.program = program;
  }

  /** The choice of the program, if it is one of those that could get the packet. */
  choose<S extends Member>(among: readonly S[], packet: FilterContext): S | null {
    const chosen = this.program && this.members[this.program.run(packet)];
    return among.find((s) => s === chosen) ?? null;
  }
}
