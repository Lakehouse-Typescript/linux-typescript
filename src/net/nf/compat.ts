/** Extensions of iptables(8) as expressions, the way iptables-nft uses them. */
import { EINVAL, ENOENT, fail } from '../../kernel/errno.ts';
import type { Attributes, Writer } from '../netlink/attributes.ts';
import type { Builder, Make } from './build.ts';
import { BREAK, CONTINUE } from './eval.ts';
import type { Eval, Expression, Place } from './eval.ts';
import type { PacketFilter } from './filter.ts';
import { Blob, matches } from './xt-match.ts';
import type { Match, Test } from './xt-match.ts';
import { targets } from './xt-target.ts';
import type { Act, Target } from './xt-target.ts';

/** Newest revision first, for programs that ask what there is. */
export const hasExtension = (target: boolean, name: string, revision: number): boolean => `${name}/${revision}` in (target ? targets : matches);

class Extension implements Expression {
  readonly name: 'match' | 'target';
  private readonly filter: PacketFilter;
  private readonly extension: string;
  private readonly revision: number;
  private readonly info: Uint8Array;
  private readonly kind: Match | Target;
  private readonly test: Test | null = null;
  private readonly act: Act | null = null;

  constructor(a: Attributes, b: Builder, name: 'match' | 'target') {
    this.name = name;
    this.filter = b.filter;
    this.extension = a.need(1).text;
    this.revision = a.need(2).be32;
    this.info = a.need(3).bytes.slice();
    const key = `${this.extension}/${this.revision}`;
    const kind = (name === 'match' ? matches : targets)[key] ?? fail(ENOENT);
    if (this.info.length < kind.size) fail(EINVAL);
    this.kind = kind;
    const blob = new Blob(this.info);
    if (name === 'match') this.test = matches[key]!.make(blob, b);
    else this.act = targets[key]!.make(blob, b);
  }
  attach(): void {
    if (this.kind.tracks) this.filter.useTracking(1);
  }
  detach(): void {
    if (this.kind.tracks) this.filter.useTracking(-1);
  }
  check(at: Place): void {
    if (this.kind.hooks && !this.kind.hooks.includes(at.hook)) fail(EINVAL);
    if ('nat' in this.kind && this.kind.nat && at.type !== 'nat') fail(EINVAL);
  }
  run(e: Eval): void {
    if (this.test) {
      if (!this.test(e)) e.code = BREAK;
      return;
    }
    const v = this.act!(e);
    if (v !== CONTINUE) e.code = v;
  }
  describe(w: Writer): void {
    w.text(1, this.extension).be32(2, this.revision).bytes(3, this.info);
  }
}

export const compatExpressions: Record<string, Make> = {
  match: (a, b) => new Extension(a, b, 'match'), target: (a, b) => new Extension(a, b, 'target'),
};
