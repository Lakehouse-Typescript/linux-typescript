/**
 * Numbers that a batch gives to things it creates, so that later messages of
 * the same batch can refer to them before the kernel has told their handles.
 * A number only leads to things of the right table that are still there.
 */
import type { Attribute } from '../netlink/attributes.ts';
import type { Chain, Table } from './ruleset.ts';
import type { NftSet } from './sets.ts';

export class Numbered<T> {
  private readonly things = new Map<number, T[]>();
  add(number: Attribute, thing: T): void {
    const same = this.things.get(number.be32);
    if (same) same.push(thing);
    else this.things.set(number.be32, [thing]);
  }
  /** Nothing stops a program from using a number twice. The oldest that fits is meant. */
  find(number: Attribute, fits: (thing: T) => boolean): T | undefined {
    return this.things.get(number.be32)?.find(fits);
  }
}

export class BatchNames {
  readonly chains = new Numbered<Chain>();
  readonly sets = new Numbered<NftSet>();
  chain(table: Table, number: Attribute): Chain | undefined {
    return this.chains.find(number, (c) => table.chains.get(c.name) === c);
  }
  set(table: Table, number: Attribute): NftSet | undefined {
    return this.sets.find(number, (s) => table.sets.get(s.name) === s);
  }
}
