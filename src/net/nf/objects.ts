/** Things with a name that several rules share: counters, quotas, limits, and settings for connection tracking. */
import { EINVAL, EOPNOTSUPP, fail } from '../../kernel/errno.ts';
import type { ByteString } from '../../lib/bytes.ts';
import { IPPROTO_TCP, IPPROTO_UDP } from '../constants.ts';
import type { Attributes, Writer } from '../netlink/attributes.ts';
import type { Builder } from './build.ts';
import type { Eval } from './eval.ts';
import { ConnectionLimit } from './expr-flow.ts';
import { Counter, Limit, Quota } from './expr-basic.ts';
import type { Table } from './ruleset.ts';

export const OBJECT_COUNTER = 1;
export const OBJECT_QUOTA = 2;
export const OBJECT_CT_HELPER = 3;
export const OBJECT_LIMIT = 4;
export const OBJECT_CONNLIMIT = 5;
export const OBJECT_CT_TIMEOUT = 7;
export const OBJECT_SECMARK = 8;
export const OBJECT_CT_EXPECT = 9;
export const OBJECT_SYNPROXY = 10;

/** What an object does when a rule refers to it. */
export interface Behaviour {
  run(e: Eval): void;
  describe(w: Writer): void;
  reset?(): void;
}

export const objectKey = (type: number, name: ByteString): string => `${type}:${name}`;

export class NftObject {
  readonly table: Table;
  readonly type: number;
  readonly name: ByteString;
  readonly handle: number;
  behaviour: Behaviour;
  userdata: Uint8Array | null = null;
  uses = 0;

  constructor(table: Table, type: number, name: ByteString, handle: number, behaviour: Behaviour) {
    this.table = table;
    this.type = type;
    this.name = name;
    this.handle = handle;
    this.behaviour = behaviour;
  }
}

/**
 * Names the helper of a connection. Helpers look into protocols like FTP for
 * addresses of further connections. None is implemented, so this is only shown.
 */
class Helper implements Behaviour {
  private readonly helper: string;
  private readonly l3: number;
  private readonly l4: number;
  constructor(a: Attributes, b: Builder) {
    this.helper = a.need(1).text;
    this.l4 = a.need(3).u8;
    if (this.l4 === 0) fail(EINVAL);
    this.l3 = a.get(2)?.be16 ?? b.family;
  }
  run(e: Eval): void {
    const { flow } = e.p;
    if (flow && !flow.confirmed && flow.original.proto === this.l4) flow.helper = this.helper;
  }
  describe(w: Writer): void {
    w.text(1, this.helper).u8(3, this.l4).be16(2, this.l3);
  }
}

const TCP_TIMEOUTS = ['syn_sent', 'syn_recv', 'established', 'fin_wait', 'close_wait', 'last_ack', 'time_wait', 'close', 'syn_sent2', 'retrans', 'unack'];
const UDP_TIMEOUTS = ['unreplied', 'replied'];

/** Other timeouts for some connections. */
class Timeouts implements Behaviour {
  private readonly l3: number;
  private readonly l4: number;
  private readonly seconds = new Map<number, number>();
  private readonly policy = new Map<string, number>();
  constructor(a: Attributes, b: Builder) {
    this.l3 = a.get(1)?.be16 ?? b.family;
    this.l4 = a.need(2).u8;
    const names = this.l4 === IPPROTO_TCP ? TCP_TIMEOUTS : this.l4 === IPPROTO_UDP ? UDP_TIMEOUTS : fail(EOPNOTSUPP);
    for (const x of a.need(3).nested.list) {
      this.seconds.set(x.type, x.be32);
      const name = names[x.type - 1];
      if (name) this.policy.set(name, x.be32);
    }
  }
  run(e: Eval): void {
    const { flow } = e.p;
    if (!flow || flow.confirmed || flow.original.proto !== this.l4) return;
    flow.policy = this.policy;
    const first = this.policy.get(flow.tcp ? flow.tcp.timeoutName : 'unreplied');
    if (first !== undefined) flow.expires = e.now + first * 1e9;
  }
  describe(w: Writer): void {
    w.u8(2, this.l4).be16(1, this.l3).nest(3, () => {
      for (const [type, seconds] of this.seconds) w.be32(type, seconds);
    });
  }
}

/** Announces a further connection in advance. Kept, but without effect. */
class Expectation implements Behaviour {
  private readonly values: [number, number, number, number, number];
  constructor(a: Attributes, b: Builder) {
    this.values = [a.get(1)?.be16 ?? b.family, a.need(2).u8, a.need(3).be16, a.need(4).u32, a.need(5).u8];
  }
  run(): void {}
  describe(w: Writer): void {
    const [l3, l4, port, timeout, size] = this.values;
    w.be16(1, l3).u8(2, l4).be16(3, port).u32(4, timeout).u8(5, size);
  }
}

export function makeBehaviour(type: number, a: Attributes, b: Builder): Behaviour {
  switch (type) {
    case OBJECT_COUNTER: return Counter.make(a, b) as Counter;
    case OBJECT_QUOTA: return Quota.make(a, b) as Quota;
    case OBJECT_LIMIT: return Limit.make(a, b) as Limit;
    case OBJECT_CONNLIMIT: return ConnectionLimit.make(a, b) as ConnectionLimit;
    case OBJECT_CT_HELPER: return new Helper(a, b);
    case OBJECT_CT_TIMEOUT: return new Timeouts(a, b);
    case OBJECT_CT_EXPECT: return new Expectation(a, b);
    default: return fail(EOPNOTSUPP);
  }
}
