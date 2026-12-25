/**
 * What the gateway needs from the machine that runs this kernel. Implemented in
 * src/host/net-node.ts and src/host/net-browser.ts. Calls and events may come at
 * any time, the gateway brings them into the kernel itself.
 *
 * Addresses are text, like "192.0.2.1" or "2001:db8::1". Error numbers are
 * those of Linux, positive, with 0 for none.
 */

/** One end of a connection with the outside. */
export interface HostStream {
  /** The array must not change afterwards. False means: no more until `drain`. */
  write(data: Uint8Array): boolean;
  /** Nothing more to send. */
  end(): void;
  /** Give up at once, with a reset if possible. */
  abort(): void;
  /** Stop and restart the flow of `data` events. A few may still come after a stop. */
  pause(): void;
  resume(): void;
}
export interface StreamEvents {
  /** The connection is up. Not called for connections that come in. */
  open(): void;
  /** The array belongs to the receiver. */
  data(bytes: Uint8Array): void;
  /** The other end has nothing more to send. */
  end(): void;
  /** Writing may go on. */
  drain(): void;
  /** The connection is gone, or never came to be. Always the last event. */
  close(errno: number): void;
}

export interface HostDatagrams {
  send(data: Uint8Array, address: string, port: number): void;
  close(): void;
}
export interface DatagramEvents {
  message(data: Uint8Array, address: string, port: number): void;
  /** A datagram to this address was refused or could not be sent, if the host can tell. */
  error?(errno: number, address: string, port: number): void;
}

export interface HostListener {
  /** The port that is really in use, when 0 was asked for. */
  readonly port: number;
  close(): void;
}

/** A DNS record. What `value` holds depends on the type, see dns.ts. */
export interface HostRecord {
  type: string;
  ttl: number;
  value: unknown;
}

export interface HostNetwork {
  /** Whether an address is one of this computer itself, whatever its spelling. Left out where nobody can tell. */
  isOwn?(address: string): boolean;
  connectTcp(address: string, port: number, events: StreamEvents): HostStream;
  /** A UDP port of the host from which datagrams go to any address of one family. */
  openUdp(v6: boolean, events: DatagramEvents): HostDatagrams;
  /** Look up a name. Rejects with a `code` like "ENOTFOUND" or "ENODATA". */
  resolve(name: string, type: string): Promise<HostRecord[]>;
  /** Wait for connections from outside. `accept` gets each of them and returns who listens to it. */
  listen(address: string, port: number, accept: (stream: HostStream, from: { address: string; port: number }) => StreamEvents): Promise<HostListener>;
  /** Same for datagrams. `from` says who sent one, and `reply` goes back there. */
  listenUdp(address: string, port: number, events: DatagramEvents): Promise<HostListener & HostDatagrams>;
}
