/** Placeholder until the network lands: one instance per network namespace. */
export class NetNamespace {
  readonly inum: number;
  constructor(inum: number) {
    this.inum = inum;
  }
}
