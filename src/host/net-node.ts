/** The network of the machine that runs Node, for the gateway in src/net/gateway.ts. */
import dgram from 'node:dgram';
import dns from 'node:dns';
import net from 'node:net';
import os from 'node:os';
import type { DatagramEvents, HostDatagrams, HostListener, HostNetwork, HostRecord, HostStream, StreamEvents } from '../net/gateway/host.ts';

/** Numbers of Linux for the errors that connections have. Other systems use other numbers, but the same names. */
const ERRNO: Record<string, number> = {
  EPERM: 1, EACCES: 13, EPIPE: 32, EAFNOSUPPORT: 97, EADDRINUSE: 98, EADDRNOTAVAIL: 99, ENETDOWN: 100, ENETUNREACH: 101, ECONNABORTED: 103, ECONNRESET: 104,
  ETIMEDOUT: 110, ECONNREFUSED: 111, EHOSTDOWN: 112, EHOSTUNREACH: 113,
};
const EIO = 5;
const numberOf = (e: Error | null): number => (e === null ? 0 : (ERRNO[(e as NodeJS.ErrnoException).code ?? ''] ?? EIO));
/** A Buffer without the methods that behave in another way. */
const plain = (b: Buffer): Uint8Array => new Uint8Array(b.buffer, b.byteOffset, b.length);

class NodeStream implements HostStream {
  private readonly socket: net.Socket;
  constructor(socket: net.Socket) {
    this.socket = socket;
  }
  listen(events: StreamEvents): void {
    const { socket } = this;
    let failure: Error | null = null;
    socket.on('data', (b) => events.data(plain(b as Buffer)));
    socket.on('end', () => events.end());
    socket.on('drain', () => events.drain());
    socket.on('error', (e) => (failure = e));
    socket.on('close', () => events.close(numberOf(failure)));
  }
  write(data: Uint8Array): boolean {
    return this.socket.destroyed || this.socket.writableEnded || this.socket.write(data);
  }
  end(): void {
    this.socket.end();
  }
  abort(): void {
    if (this.socket.connecting) this.socket.destroy();
    else this.socket.resetAndDestroy();
  }
  pause(): void {
    this.socket.pause();
  }
  resume(): void {
    this.socket.resume();
  }
}

function datagrams(socket: dgram.Socket, events: DatagramEvents): HostDatagrams {
  let closed = false;
  let last: [address: string, port: number] = ['', 0];
  const failed = (e: Error | null): void => {
    if (e) events.error?.(numberOf(e), ...last);
  };
  socket.on('message', (b, from) => events.message(plain(b), from.address, from.port));
  // An error of one datagram is no reason to stop.
  socket.on('error', failed);
  return {
    send: (data, address, port) => {
      if (closed) return;
      last = [address, port];
      socket.send(data, port, address, failed);
    },
    close: () => {
      if (!closed) socket.close();
      closed = true;
    },
  };
}

/** Addresses that lead to this computer on every computer. Also finds them when written as IPv6, like ::ffff:127.0.0.1. */
function usualAddresses(): net.BlockList {
  const list = new net.BlockList();
  list.addSubnet('127.0.0.0', 8);
  list.addSubnet('0.0.0.0', 8);
  list.addAddress('::1', 'ipv6');
  list.addAddress('::', 'ipv6');
  return list;
}

export class NodeNetwork implements HostNetwork {
  private own = usualAddresses();
  /** When to ask again, since networks come and go. */
  private ownUntil = 0;
  /** Both kinds of address come from one question, and programs ask for both. */
  private readonly lookups = new Map<string, Promise<dns.LookupAddress[]>>();
  /** Gives up while whoever asked is still waiting. */
  private readonly resolver = new dns.promises.Resolver({ timeout: 1000, tries: 2 });

  isOwn(address: string): boolean {
    const now = Date.now();
    if (now >= this.ownUntil) {
      this.ownUntil = now + 5000;
      this.own = usualAddresses();
      for (const a of Object.values(os.networkInterfaces()).flat()) if (a) this.own.addAddress(a.address, a.family === 'IPv6' ? 'ipv6' : 'ipv4');
    }
    return this.own.check(address, net.isIPv6(address) ? 'ipv6' : 'ipv4');
  }

  connectTcp(address: string, port: number, events: StreamEvents): HostStream {
    const socket = net.connect({ host: address, port, noDelay: true, allowHalfOpen: true });
    const stream = new NodeStream(socket);
    socket.once('connect', () => events.open());
    stream.listen(events);
    return stream;
  }

  openUdp(v6: boolean, events: DatagramEvents): HostDatagrams {
    return datagrams(dgram.createSocket({ type: v6 ? 'udp6' : 'udp4', ipv6Only: v6 }), events);
  }

  async resolve(name: string, type: string): Promise<HostRecord[]> {
    if (type === 'A' || type === 'AAAA') {
      const family = type === 'A' ? 4 : 6;
      const found = (await this.lookup(name)).filter((a) => a.family === family);
      if (found.length === 0) throw Object.assign(new Error('no such record'), { code: 'ENODATA' });
      return found.map((a) => ({ type, ttl: 60, value: a.address }));
    }
    const answer: unknown = await this.resolver.resolve(name, type);
    return (Array.isArray(answer) ? answer : [answer]).map((value: unknown) => ({ type, ttl: 60, value }));
  }
  /** The way of the operating system, which also knows /etc/hosts and the like. */
  private lookup(name: string): Promise<dns.LookupAddress[]> {
    let p = this.lookups.get(name);
    if (!p) {
      p = dns.promises.lookup(name, { all: true, order: 'verbatim' });
      this.lookups.set(name, p);
      const forget = (): void => void setTimeout(() => this.lookups.delete(name), 2000).unref();
      p.then(forget, forget);
    }
    return p;
  }

  listen(address: string, port: number, accept: (stream: HostStream, from: { address: string; port: number }) => StreamEvents): Promise<HostListener> {
    const open = new Set<net.Socket>();
    const server = net.createServer({ allowHalfOpen: true, pauseOnConnect: true, noDelay: true }, (socket) => {
      open.add(socket);
      socket.once('close', () => open.delete(socket));
      const stream = new NodeStream(socket);
      stream.listen(accept(stream, { address: socket.remoteAddress ?? '', port: socket.remotePort ?? 0 }));
    });
    return new Promise((done, failed) => {
      server.once('error', failed);
      server.listen(port, address, () => {
        server.off('error', failed);
        done({ port: (server.address() as net.AddressInfo).port, close: () => void server.close() });
      });
    });
  }

  listenUdp(address: string, port: number, events: DatagramEvents): Promise<HostListener & HostDatagrams> {
    const socket = dgram.createSocket({ type: address.includes(':') ? 'udp6' : 'udp4' });
    return new Promise((done, failed) => {
      socket.once('error', failed);
      socket.bind(port, address, () => {
        socket.off('error', failed);
        done({ port: socket.address().port, ...datagrams(socket, events) });
      });
    });
  }
}
