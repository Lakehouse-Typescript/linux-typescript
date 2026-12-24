/**
 * Lets a kernel in a browser use the network of this machine.
 *
 *   node tools/net-relay.ts [--port 8086] [--address 127.0.0.1] [--token SECRET] [--no-loopback]
 *
 * Prints the address to give to `BrowserNetwork`. It holds a secret, since
 * otherwise every page that the browser opens could use the relay.
 */
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { createServer } from 'node:http';
import type { IncomingMessage } from 'node:http';
import type { Duplex } from 'node:stream';
import { pathToFileURL } from 'node:url';
import { NodeNetwork } from '../src/host/net-node.ts';
import type { HostDatagrams, HostNetwork, HostStream, StreamEvents } from '../src/net/gateway/host.ts';
import { Credit, datagram, Frame, frame, json, OP, PROTOCOL, readJson } from '../src/net/gateway/relay-protocol.ts';

// ---- the relay itself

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
    return this.loopback || !/^(127\.|::1$|0\.0\.0\.0$|::$|localhost$)/i.test(address);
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
  private readonly toBrowser = (id: number) => (data: Uint8Array, address: string, port: number): void => this.send(datagram(id, data, address, port));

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
      case OP.UDP: return this.useDatagrams(id, this.host.openUdp(f.u8() === 1, { message: this.toBrowser(id) }));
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
        const l = await this.host.listenUdp(address, port, { message: this.toBrowser(id) });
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

// ---- the server's side of a WebSocket, RFC 6455

const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const BINARY = 2;
const CLOSE = 8;
const PING = 9;
const PONG = 10;
/** Nothing that we expect is bigger. */
const LIMIT = 16 << 20;

function head(op: number, length: number): Buffer {
  const b = Buffer.alloc(length < 126 ? 2 : length < 65536 ? 4 : 10);
  b[0] = 0x80 | op;
  if (length < 126) b[1] = length;
  else if (length < 65536) {
    b[1] = 126;
    b.writeUInt16BE(length, 2);
  } else {
    b[1] = 127;
    b.writeBigUInt64BE(BigInt(length), 2);
  }
  return b;
}

/** Four bytes at a time, because this is where the relay spends its time. */
function unmask(b: Uint8Array, mask: Uint8Array): Buffer {
  const words = new Uint32Array((b.length + 3) >> 2);
  const out = Buffer.from(words.buffer, 0, b.length);
  out.set(b);
  const key = new Uint32Array(Uint8Array.from(mask).buffer)[0]!;
  for (let i = 0; i < words.length; i++) words[i]! ^= key;
  return out;
}

function webSocket(socket: Duplex, message: (b: Uint8Array) => void, closed: () => void): (b: Uint8Array) => void {
  let buffered: Buffer = Buffer.alloc(0);
  let parts: Buffer[] = [];
  const write = (op: number, b: Uint8Array): void => {
    if (socket.destroyed) return;
    socket.cork();
    socket.write(head(op, b.length));
    socket.write(b);
    socket.uncork();
  };
  socket.on('data', (chunk: Buffer) => {
    buffered = buffered.length > 0 ? Buffer.concat([buffered, chunk]) : chunk;
    for (;;) {
      if (buffered.length < 2) return;
      const op = buffered[0]! & 15;
      let length = buffered[1]! & 127;
      let at = 2;
      if (length === 126) {
        if (buffered.length < 4) return;
        length = buffered.readUInt16BE(2);
        at = 4;
      } else if (length === 127) {
        if (buffered.length < 10) return;
        length = Number(buffered.readBigUInt64BE(2));
        at = 10;
      }
      // Clients have to mask what they send.
      if (!(buffered[1]! & 0x80) || length > LIMIT) return void socket.destroy();
      if (buffered.length < at + 4 + length) return;
      const data = unmask(buffered.subarray(at + 4, at + 4 + length), buffered.subarray(at, at + 4));
      const last = (buffered[0]! & 0x80) !== 0;
      buffered = buffered.subarray(at + 4 + length);
      if (op === CLOSE) {
        write(CLOSE, data);
        socket.end();
        return;
      }
      if (op === PING) write(PONG, data);
      else if (op <= BINARY) {
        parts.push(data);
        if (!last) continue;
        const whole = parts.length === 1 ? data : Buffer.concat(parts);
        parts = [];
        message(new Uint8Array(whole.buffer, whole.byteOffset, whole.length));
      }
    }
  });
  socket.on('error', () => {});
  socket.on('close', closed);
  return (b) => write(BINARY, b);
}

export interface RelayOptions {
  port?: number;
  address?: string;
  token?: string;
  loopback?: boolean;
  host?: HostNetwork;
}
/** Start a relay. Resolves with the address to give to `BrowserNetwork`. */
export function startRelay(options: RelayOptions = {}): Promise<{ url: string; close(): void }> {
  const { port = 0, address = '127.0.0.1', token = randomBytes(16).toString('hex'), loopback = true, host = new NodeNetwork() } = options;
  const digest = (s: string): Buffer => createHash('sha256').update(s).digest();
  const secret = digest(`/${token}`);
  const server = createServer((_request, response) => {
    response.writeHead(426, { 'content-type': 'text/plain' }).end('This is a relay for linux-typescript. It speaks WebSocket.\n');
  });
  const open = new Set<Duplex>();
  server.on('upgrade', (request: IncomingMessage, socket: Duplex) => {
    const key = request.headers['sec-websocket-key'];
    const offered = String(request.headers['sec-websocket-protocol'] ?? '').split(/, */);
    if (!key || !offered.includes(PROTOCOL) || !timingSafeEqual(digest(request.url ?? ''), secret)) {
      socket.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
      return;
    }
    const accept = createHash('sha1').update(key + GUID).digest('base64');
    socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\nSec-WebSocket-Protocol: ${PROTOCOL}\r\n\r\n`);
    open.add(socket);
    const send = webSocket(
      socket,
      (b) => {
        try {
          session.take(new Frame(b));
        } catch {
          // Nonsense. Whoever sends it does not speak our language.
          socket.destroy();
        }
      },
      () => {
        open.delete(socket);
        session.close();
      },
    );
    const session = new Session(host, loopback, send);
  });
  return new Promise((done, failed) => {
    server.once('error', failed);
    server.listen(port, address, () => {
      const a = server.address() as { port: number };
      done({
        url: `ws://${address.includes(':') ? `[${address}]` : address}:${a.port}/${token}`,
        close: () => {
          server.close();
          for (const s of open) s.destroy();
        },
      });
    });
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const value = (name: string): string | undefined => {
    const i = process.argv.indexOf(`--${name}`);
    return i < 0 ? undefined : process.argv[i + 1];
  };
  const { url } = await startRelay({
    port: Number(value('port') ?? 8086), address: value('address'), token: value('token'), loopback: !process.argv.includes('--no-loopback'),
  });
  console.log(url);
}
