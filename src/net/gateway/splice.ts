/** Joins a TCP connection of the guest with one of the host, with back pressure in both directions. */
import type { KernelServices } from '../../kernel/services.ts';
import type { Waiter } from '../../kernel/wait.ts';
import { SHUT_WR } from '../constants.ts';
import type { TcpSocket } from '../tcp/socket.ts';
import { CLOSE } from '../tcp/states.ts';
import type { HostStream, StreamEvents } from './host.ts';

/** Until there is a stream. */
const NOBODY: HostStream = { write: () => true, end() {}, abort() {}, pause() {}, resume() {} };

export class Splice implements Waiter {
  private readonly kernel: KernelServices;
  stream: HostStream = NOBODY;
  /** The end inside of the kernel, once there is one. */
  private sock: TcpSocket | null = null;
  /** The host is connected, or could not. Only for connections that the guest opens. */
  opened: () => void = () => {};
  refused: (errno: number) => void = () => {};
  /** Data from the host for which the guest has no room yet. */
  private waiting: Uint8Array[] = [];
  private hostFull = false;
  private hostPaused = false;
  private hostEnded = false;
  private endToHost = false;
  private endToGuest = false;
  private scheduled = false;
  private over = false;

  constructor(kernel: KernelServices) {
    this.kernel = kernel;
  }

  // ---- the side of the host

  private on<A extends unknown[]>(fn: (...args: A) => void): (...args: A) => void {
    return (...args) =>
      this.kernel.post(() => {
        if (!this.over) fn(...args);
      });
  }
  readonly events: StreamEvents = {
    open: this.on(() => this.opened()),
    data: this.on((bytes: Uint8Array) => {
      this.waiting.push(bytes);
      this.run();
    }),
    end: this.on(() => {
      this.hostEnded = true;
      this.run();
    }),
    drain: this.on(() => {
      this.hostFull = false;
      this.run();
    }),
    close: this.on((errno: number) => {
      if (this.sock === null) {
        this.over = true;
        this.refused(errno);
      } else if (errno !== 0) {
        this.sock.conn?.abort();
        this.finish();
      } else {
        this.hostEnded = true;
        this.run();
      }
    }),
  };

  // ---- the side of the guest

  /** From now on, data flows. */
  attach(sock: TcpSocket): void {
    this.sock = sock;
    sock.noDelay = true;
    sock.incoming.add(this);
    sock.outgoing.add(this);
    this.run();
  }
  /** The guest gave up before the connection was complete. */
  cancel(): void {
    if (this.over) return;
    this.over = true;
    this.stream.abort();
  }
  notify(): boolean {
    // Called from the middle of TCP, so do the work a little later.
    if (this.scheduled || this.over) return false;
    this.scheduled = true;
    this.kernel.defer(() => {
      this.scheduled = false;
      this.run();
    });
    return false;
  }

  private run(): void {
    const { sock, stream } = this;
    const conn = sock?.conn;
    if (this.over || !sock || !conn || conn.handshaking) return;
    while (!this.hostFull && conn.in.unread > 0) {
      const data = conn.in.front()!;
      if (!stream.write(data)) this.hostFull = true;
      conn.consumed(data.length);
    }
    if (conn.in.ended && conn.in.unread === 0 && !this.endToHost) {
      this.endToHost = true;
      stream.end();
    }
    if (conn.state === CLOSE && !(this.endToHost && this.endToGuest)) {
      stream.abort();
      this.finish();
      return;
    }
    while (this.waiting.length > 0 && sock.hasRoom) sock.feed(this.waiting.shift()!);
    const full = this.waiting.length > 0 || !sock.hasRoom;
    if (full !== this.hostPaused) {
      this.hostPaused = full;
      if (full) stream.pause();
      else stream.resume();
    }
    if (this.hostEnded && this.waiting.length === 0 && !this.endToGuest) {
      this.endToGuest = true;
      sock.shutdown(SHUT_WR);
    }
    // TCP brings the rest to its end alone.
    if (this.endToHost && this.endToGuest) this.finish();
  }
  private finish(): void {
    if (this.over) return;
    this.over = true;
    this.waiting = [];
    this.sock!.incoming.remove(this);
    this.sock!.outgoing.remove(this);
    this.sock!.drop();
  }
  /** The gateway goes away. */
  destroy(): void {
    if (this.over) return;
    this.stream.abort();
    if (this.sock) this.finish();
    this.over = true;
  }
  get done(): boolean {
    return this.over;
  }
}
