/** The outside world for a browser: everything goes over one WebSocket to a relay, see src/net/gateway/relay-protocol.ts. */
import type { DatagramEvents, HostDatagrams, HostListener, HostNetwork, HostRecord, HostStream, StreamEvents } from '../net/gateway/host.ts';
import { Credit, datagram, Frame, frame, json, OP, PROTOCOL, readJson } from '../net/gateway/relay-protocol.ts';

const ENETUNREACH = 101;
const ECONNRESET = 104;

interface Channel {
  /** A message for this channel. Returns true when the channel is finished. */
  take(f: Frame): boolean;
  /** The relay is gone. */
  lost(errno: number): void;
}

class RelayStream implements HostStream, Channel {
  events!: StreamEvents;
  private readonly send: (b: Uint8Array) => void;
  private readonly id: number;
  private readonly credit: Credit;
  private paused = false;
  /** Bytes that we got while paused, for which no credit was given yet. */
  private owed = 0;
  private ending = false;

  constructor(id: number, send: (b: Uint8Array) => void) {
    this.id = id;
    this.send = send;
    this.credit = new Credit((data) => send(frame(OP.DATA, id, data)));
  }
  write(data: Uint8Array): boolean {
    return this.credit.write(data);
  }
  end(): void {
    if (!this.credit.empty) this.ending = true;
    else this.send(frame(OP.END, this.id));
  }
  abort(): void {
    this.send(frame(OP.ABORT, this.id));
  }
  pause(): void {
    this.paused = true;
  }
  resume(): void {
    this.paused = false;
    this.settle();
  }
  private settle(): void {
    const n = this.credit.took(this.owed);
    this.owed = 0;
    if (n > 0) this.send(frame(OP.CREDIT, this.id, [4, n]));
  }
  take(f: Frame): boolean {
    switch (f.op) {
      case OP.OPENED: this.events.open(); break;
      case OP.DATA: {
        const data = f.rest();
        this.owed += data.length;
        this.events.data(data);
        if (!this.paused) this.settle();
        break;
      }
      case OP.END: this.events.end(); break;
      case OP.CREDIT:
        this.credit.grant(f.u32());
        if (!this.credit.empty) break;
        if (this.ending) {
          this.ending = false;
          this.send(frame(OP.END, this.id));
        } else this.events.drain();
        break;
      case OP.CLOSED:
        this.events.close(f.u16());
        return true;
    }
    return false;
  }
  lost(errno: number): void {
    this.events.close(errno);
  }
}

export class BrowserNetwork implements HostNetwork {
  private readonly url: string;
  private socket: WebSocket | null = null;
  /** Messages for a relay that is not connected yet. */
  private early: Uint8Array[] = [];
  private readonly channels = new Map<number, Channel>();
  private next = 1;

  /** `url` is what the relay prints when it starts, with its secret. */
  constructor(url: string) {
    this.url = url;
  }

  private readonly send = (b: Uint8Array): void => {
    const { socket } = this;
    if (socket?.readyState === WebSocket.OPEN) socket.send(b as Uint8Array<ArrayBuffer>);
    else {
      this.early.push(b);
      if (!socket) this.open();
    }
  };
  /** Connects when first needed, and again when the connection broke and somebody asks. */
  private open(): void {
    const socket = new WebSocket(this.url, PROTOCOL);
    let worked = false;
    this.socket = socket;
    socket.binaryType = 'arraybuffer';
    socket.onopen = () => {
      worked = true;
      for (const b of this.early.splice(0)) socket.send(b as Uint8Array<ArrayBuffer>);
    };
    socket.onmessage = (e: MessageEvent<ArrayBuffer>) => this.take(new Frame(new Uint8Array(e.data)));
    socket.onclose = () => {
      this.socket = null;
      this.early = [];
      const all = [...this.channels.values()];
      this.channels.clear();
      for (const c of all) c.lost(worked ? ECONNRESET : ENETUNREACH);
    };
  }
  close(): void {
    this.socket?.close();
  }

  private take(f: Frame): void {
    const { channel } = f;
    if (this.channels.get(channel)?.take(f)) this.channels.delete(channel);
  }
  private channel(c: Channel): number {
    const id = this.next++ & 0x7fffffff;
    this.channels.set(id, c);
    return id;
  }

  connectTcp(address: string, port: number, events: StreamEvents): HostStream {
    const id = this.next++ & 0x7fffffff;
    const s = new RelayStream(id, this.send);
    s.events = events;
    this.channels.set(id, s);
    this.send(frame(OP.CONNECT, id, [2, port], address));
    return s;
  }

  private datagrams(id: number): HostDatagrams {
    return {
      send: (data, address, port) => this.send(datagram(id, data, address, port)),
      close: () => {
        if (this.channels.delete(id)) this.send(frame(OP.ABORT, id));
      },
    };
  }
  openUdp(v6: boolean, events: DatagramEvents): HostDatagrams {
    const id = this.channel({ take: (f) => takeDatagram(f, events), lost: () => {} });
    this.send(frame(OP.UDP, id, [1, v6 ? 1 : 0]));
    return this.datagrams(id);
  }

  resolve(name: string, type: string): Promise<HostRecord[]> {
    return new Promise((done, failed) => {
      const fail = (code: string): void => failed(Object.assign(new Error(`cannot resolve ${name}`), { code }));
      const id = this.channel({
        take: (f) => {
          const r = readJson(f) as { records?: HostRecord[]; code?: string };
          if (r.records) done(r.records);
          else fail(r.code ?? 'ESERVFAIL');
          return true;
        },
        lost: () => fail('ESERVFAIL'),
      });
      this.send(json(OP.RESOLVE, id, { name, type }));
    });
  }

  private ask<T>(udp: boolean, address: string, port: number, made: (port: number, id: number) => T, use: (f: Frame) => void): Promise<T> {
    return new Promise((done, failed) => {
      const no = (errno: number): void => failed(Object.assign(new Error(`cannot listen on ${address}:${port}`), { errno }));
      const id = this.channel({
        take: (f) => {
          if (f.op === OP.LISTENING) done(made(f.u16(), id));
          else if (f.op === OP.CLOSED) {
            no(f.u16());
            return true;
          } else use(f);
          return false;
        },
        lost: no,
      });
      this.send(frame(OP.LISTEN, id, [1, udp ? 1 : 0], [2, port], address));
    });
  }
  listen(address: string, port: number, accept: (stream: HostStream, from: { address: string; port: number }) => StreamEvents): Promise<HostListener> {
    return this.ask(false, address, port, (real, id) => ({ port: real, close: this.datagrams(id).close }), (f) => {
      if (f.op !== OP.ACCEPTED) return;
      const id = f.u32();
      const s = new RelayStream(id, this.send);
      this.channels.set(id, s);
      const from = { port: f.u16(), address: f.text() };
      s.events = accept(s, from);
    });
  }
  listenUdp(address: string, port: number, events: DatagramEvents): Promise<HostListener & HostDatagrams> {
    return this.ask(true, address, port, (real, id) => ({ port: real, ...this.datagrams(id) }), (f) => void takeDatagram(f, events));
  }
}

function takeDatagram(f: Frame, events: DatagramEvents): boolean {
  if (f.op === OP.CLOSED) return true;
  if (f.op === OP.UNDELIVERED) {
    const [errno, port] = [f.u16(), f.u16()];
    events.error?.(errno, f.text(), port);
  }
  if (f.op !== OP.DATAGRAM) return false;
  const port = f.u16();
  const address = f.text(f.u8());
  events.message(f.rest(), address, port);
  return false;
}
