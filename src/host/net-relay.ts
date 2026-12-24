/**
 * Lets a kernel in a browser use the network of this machine: the other end of
 * `BrowserNetwork`. It has no server of its own, so that one HTTP server can
 * serve a page and its network. tools/net-relay.ts is a server with nothing else.
 */
import { createHash, timingSafeEqual } from 'node:crypto';
import type { IncomingMessage } from 'node:http';
import { BlockList, isIP } from 'node:net';
import type { Duplex } from 'node:stream';
import type { DatagramEvents, HostDatagrams, HostNetwork, HostStream, StreamEvents } from '../net/gateway/host.ts';
import { Credit, datagram, Frame, frame, json, OP, PROTOCOL, readJson } from '../net/gateway/relay-protocol.ts';
import { acceptWebSocket, refuseUpgrade, wantsWebSocket } from './net-websocket.ts';

/** Addresses that lead to this machine itself. Also finds them when written as IPv6, like ::ffff:127.0.0.1. */
const HERE = new BlockList();
HERE.addSubnet('127.0.0.0', 8);
HERE.addSubnet('0.0.0.0', 8);
HERE.addAddress('::1', 'ipv6');
HERE.addAddress('::', 'ipv6');

interface Channel {
  take?(f: Frame): void;
  close(): void;
}

/** What one browser has open. */
class Session {
  private readonly send: (b: Uint8Array) => void;
  private readonly host: HostNetwork;
  private readonly loopback: boolean;
  private readonly channels = new Map<number, Channel>();
  private next = 0x80000000;

  constructor(host: HostNetwork, loopback: boolean, send: (b: Uint8Array) => void) {
    this.host = host;
    this.loopback = loopback;
    this.send = send;
  }
  close(): void {
    for (const c of this.channels.values()) c.close();
    this.channels.clear();
  }
  private allowed(address: string): boolean {
    // Only addresses: a name like "localhost" or "127.1" would be looked up after this check.
    const family = isIP(address);
    return family !== 0 && (this.loopback || !HERE.check(address, family === 6 ? 'ipv6' : 'ipv4'));
  }

  private stream(id: number, open: (events: StreamEvents) => HostStream): void {
    let hostPaused = false;
    let ending = false;
    let taken = 0;
    const credit = new Credit((data) => this.send(frame(OP.DATA, id, data)));
    const events: StreamEvents = {
      open: () => this.send(frame(OP.OPENED, id)),
      data: (bytes) => {
        if (!credit.write(bytes) && !hostPaused) {
          hostPaused = true;
          stream.pause();
        }
      },
      end: () => {
        if (credit.empty) this.send(frame(OP.END, id));
        else ending = true;
      },
      drain: () => give(),
      close: (errno) => {
        if (!this.channels.delete(id)) return;
        this.send(frame(OP.CLOSED, id, [2, errno]));
      },
    };
    const give = (): void => {
      const n = credit.took(taken);
      taken = 0;
      if (n > 0) this.send(frame(OP.CREDIT, id, [4, n]));
    };
    const stream = open(events);
    this.channels.set(id, {
      take: (f) => {
        if (f.op === OP.DATA) {
          const data = f.rest();
          taken += data.length;
          // No credit before the host has room again.
          if (stream.write(data)) give();
        } else if (f.op === OP.END) stream.end();
        else if (f.op === OP.ABORT) stream.abort();
        else if (f.op === OP.CREDIT) {
          credit.grant(f.u32());
          if (!credit.empty) return;
          if (hostPaused) {
            hostPaused = false;
            stream.resume();
          }
          if (ending) {
            ending = false;
            this.send(frame(OP.END, id));
          }
        }
      },
      close: () => stream.abort(),
    });
  }

  private useDatagrams(id: number, port: HostDatagrams): void {
    this.channels.set(id, {
      take: (f) => {
        if (f.op === OP.DATAGRAM) {
          const to = f.u16();
          const address = f.text(f.u8());
          if (this.allowed(address)) port.send(f.rest(), address, to);
        } else if (f.op === OP.ABORT) {
          port.close();
          this.channels.delete(id);
        }
      },
      close: () => port.close(),
    });
  }
  private readonly toBrowser = (id: number): DatagramEvents => ({
    message: (data, address, port) => this.send(datagram(id, data, address, port)),
    error: (errno, address, port) => this.send(frame(OP.UNDELIVERED, id, [2, errno], [2, port], address)),
  });

  take(f: Frame): void {
    const id = f.channel;
    const known = this.channels.get(id);
    if (known) return known.take?.(f);
    switch (f.op) {
      case OP.CONNECT: {
        const port = f.u16();
        const address = f.text();
        if (!this.allowed(address)) this.send(frame(OP.CLOSED, id, [2, 111]));
        else this.stream(id, (events) => this.host.connectTcp(address, port, events));
        return;
      }
      case OP.UDP: return this.useDatagrams(id, this.host.openUdp(f.u8() === 1, this.toBrowser(id)));
      case OP.RESOLVE: {
        const { name, type } = readJson(f) as { name: string; type: string };
        this.host.resolve(String(name), String(type)).then(
          (records) => this.send(json(OP.RESOLVED, id, { records })),
          (e: { code?: string }) => this.send(json(OP.RESOLVED, id, { code: e.code ?? 'ESERVFAIL' })),
        );
        return;
      }
      case OP.LISTEN: return void this.listen(id, f.u8() === 1, f.u16(), f.text());
    }
  }

  private async listen(id: number, udp: boolean, port: number, address: string): Promise<void> {
    try {
      if (udp) {
        const l = await this.host.listenUdp(address, port, this.toBrowser(id));
        this.useDatagrams(id, l);
        this.send(frame(OP.LISTENING, id, [2, l.port]));
        return;
      }
      const l = await this.host.listen(address, port, (stream, from) => {
        const mine = this.next++;
        this.send(frame(OP.ACCEPTED, id, [4, mine], [2, from.port], from.address));
        let events!: StreamEvents;
        this.stream(mine, (e) => {
          events = e;
          return stream;
        });
        stream.resume();
        return events;
      });
      this.channels.set(id, {
        take: (f) => {
          if (f.op !== OP.ABORT) return;
          l.close();
          this.channels.delete(id);
        },
        close: () => l.close(),
      });
      this.send(frame(OP.LISTENING, id, [2, l.port]));
    } catch (e) {
      const errno = { EADDRINUSE: 98, EACCES: 13, EADDRNOTAVAIL: 99 }[(e as { code?: string }).code ?? ''] ?? 22;
      this.send(frame(OP.CLOSED, id, [2, errno]));
    }
  }
}

export interface RelayOptions {
  /** The last part of the path has to be this. Without a secret every page that the browser opens could use the relay. */
  token: string;
  /** Whether connections to the loopback device of this machine are allowed. Off unless switched on. */
  loopback?: boolean;
  /** Pages that may use the relay, like "http://localhost:8080". All that know the secret when left out. */
  origins?: readonly string[];
}

const digest = (s: string): Buffer => createHash('sha256').update(s).digest();

export class Relay {
  private readonly host: HostNetwork;
  private readonly options: RelayOptions;
  private readonly secret: Buffer;
  private readonly open = new Set<Duplex>();
  private closed = false;

  constructor(host: HostNetwork, options: RelayOptions) {
    if (options.token === '') throw new Error('the relay needs a token');
    this.host = host;
    this.options = options;
    this.secret = digest(options.token);
  }

  /** For the `upgrade` event of an HTTP server. The socket belongs to the relay from now on. */
  upgrade(request: IncomingMessage, socket: Duplex, head: Buffer): void {
    if (this.closed) return refuseUpgrade(socket, 503);
    if (!wantsWebSocket(request, PROTOCOL)) return refuseUpgrade(socket, 400);
    if (!this.admits(request)) return refuseUpgrade(socket, 403);
    this.open.add(socket);
    const take = (b: Uint8Array): void => {
      try {
        session.take(new Frame(b));
      } catch {
        // Nonsense. Whoever sends it does not speak our language.
        socket.destroy();
      }
    };
    const send = acceptWebSocket(request, socket, head, PROTOCOL, take, () => {
      this.open.delete(socket);
      session.close();
    });
    const session = new Session(this.host, this.options.loopback ?? false, send);
  }

  /** End all connections. The server itself is the business of its owner. */
  close(): void {
    this.closed = true;
    for (const s of this.open) s.destroy();
  }

  private admits(request: IncomingMessage): boolean {
    const path = (request.url ?? '').replace(/[?#].*$/s, '');
    // Digests have the same length, so the comparison takes the same time whatever was sent.
    if (!timingSafeEqual(digest(path.slice(path.lastIndexOf('/') + 1)), this.secret)) return false;
    const { origin } = request.headers;
    // Browsers always say which page asks. Other programs could claim anything, so nothing is lost if they are silent.
    return origin === undefined || this.options.origins === undefined || this.options.origins.includes(origin);
  }
}
