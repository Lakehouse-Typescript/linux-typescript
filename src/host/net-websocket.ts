/** The server's side of a WebSocket (RFC 6455), as far as the relay needs it: binary messages, no extensions. */
import { createHash } from 'node:crypto';
import type { IncomingMessage } from 'node:http';
import type { Duplex } from 'node:stream';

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

/** Speak WebSocket on a connection whose handshake is over. Returns how to send a message. */
function speak(socket: Duplex, message: (b: Uint8Array) => void, closed: () => void): (b: Uint8Array) => void {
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

const REASONS = { 400: 'Bad Request', 403: 'Forbidden', 503: 'Service Unavailable' } as const;
/** Answer a request to upgrade with an ordinary error. */
export function refuseUpgrade(socket: Duplex, status: keyof typeof REASONS): void {
  // Whoever asked may be gone already, which is no reason for the server to fall over.
  socket.on('error', () => {});
  socket.end(`HTTP/1.1 ${status} ${REASONS[status]}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
}

/** Whether this asks for a WebSocket that speaks `protocol`. */
export function wantsWebSocket(request: IncomingMessage, protocol: string): boolean {
  const { headers } = request;
  const offered = String(headers['sec-websocket-protocol'] ?? '').split(/, */);
  return request.method === 'GET' && headers.upgrade?.toLowerCase() === 'websocket' && headers['sec-websocket-version'] === '13'
    && headers['sec-websocket-key'] !== undefined && offered.includes(protocol);
}

/** Finish the handshake. `early` is what the client sent along with its request. Returns how to send a message. */
export function acceptWebSocket(
  request: IncomingMessage, socket: Duplex, early: Buffer, protocol: string, message: (b: Uint8Array) => void, closed: () => void,
): (b: Uint8Array) => void {
  const accept = createHash('sha1').update(request.headers['sec-websocket-key']! + GUID).digest('base64');
  socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\nSec-WebSocket-Protocol: ${protocol}\r\n\r\n`);
  if (early.length > 0) socket.unshift(early);
  return speak(socket, message, closed);
}
