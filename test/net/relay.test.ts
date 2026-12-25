/** Who may use the relay, and what it lets them reach. */
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import net from 'node:net';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import { test } from 'node:test';
import { BrowserNetwork } from '../../src/host/net-browser.ts';
import { NodeNetwork } from '../../src/host/net-node.ts';
import { Relay } from '../../src/host/net-relay.ts';
import type { RelayOptions } from '../../src/host/net-relay.ts';
import type { HostStream, StreamEvents } from '../../src/net/gateway/host.ts';
import { Frame, frame, OP, PROTOCOL, WINDOW } from '../../src/net/gateway/relay-protocol.ts';

const TOKEN = 'a secret';
const PATH = `/net/${encodeURIComponent(TOKEN)}`;

/** A server with a page and the relay, as an application would have it. */
async function serve(options: Partial<RelayOptions>, use: (port: number, relay: Relay) => Promise<void>, host = new NodeNetwork()): Promise<void> {
  const relay = new Relay(host, { token: encodeURIComponent(TOKEN), ...options });
  const server = createServer((_request, response) => void response.end('a page'));
  server.on('upgrade', (request, socket, head) => relay.upgrade(request, socket, head));
  await new Promise<void>((done) => server.listen(0, '127.0.0.1', done));
  try {
    await use((server.address() as AddressInfo).port, relay);
  } finally {
    relay.close();
    server.close();
  }
}

/** Send a request by hand and wait until the answer holds `enough` bytes, or ends. */
function ask(port: number, path: string, headers: Record<string, string> = {}, after: Uint8Array = new Uint8Array(0), enough = Infinity): Promise<Buffer> {
  const all = {
    Host: `127.0.0.1:${port}`, Connection: 'Upgrade', Upgrade: 'websocket', 'Sec-WebSocket-Version': '13', 'Sec-WebSocket-Key': 'dGhlIHNhbXBsZSBub25jZQ==',
    'Sec-WebSocket-Protocol': PROTOCOL, ...headers,
  };
  const text = `GET ${path} HTTP/1.1\r\n${Object.entries(all).map(([k, v]) => `${k}: ${v}\r\n`).join('')}\r\n`;
  return new Promise((done, failed) => {
    let got = Buffer.alloc(0);
    const c = net.connect(port, '127.0.0.1', () => c.write(Buffer.concat([Buffer.from(text), after])));
    c.on('data', (b: Buffer) => {
      got = Buffer.concat([got, b]);
      if (got.length >= enough) c.destroy();
    });
    c.on('error', failed);
    c.on('close', () => done(got));
  });
}
const status = async (port: number, path: string, headers?: Record<string, string>): Promise<number> =>
  Number((await ask(port, path, headers, undefined, 12)).toString('latin1', 9, 12));

/** What the relay answers to a wish to connect. */
function connect(port: number, to: string, toPort: number): Promise<[op: number, errno: number]> {
  const ws = new WebSocket(`ws://127.0.0.1:${port}${PATH}`, PROTOCOL);
  ws.binaryType = 'arraybuffer';
  return new Promise((done, failed) => {
    ws.onopen = () => ws.send(frame(OP.CONNECT, 1, [2, toPort], to) as Uint8Array<ArrayBuffer>);
    ws.onerror = () => failed(new Error('no relay'));
    ws.onmessage = (e: MessageEvent<ArrayBuffer>) => {
      const f = new Frame(new Uint8Array(e.data));
      done([f.op, f.op === OP.CLOSED ? f.u16() : 0]);
      ws.close();
    };
  });
}

test('only with the secret, and as a WebSocket', () => serve({}, async (port, relay) => {
  assert.equal(await (await fetch(`http://127.0.0.1:${port}/`)).text(), 'a page');
  assert.equal(await status(port, PATH), 101);
  assert.equal(await status(port, `${PATH}?x=1`), 101);
  for (const path of ['/', '/net/', '/net/wrong', `${PATH}/`, `${PATH}x`, `/?${TOKEN}`]) assert.equal(await status(port, path.replace(/ /g, '%20')), 403, path);
  assert.equal(await status(port, PATH, { 'Sec-WebSocket-Protocol': 'other' }), 400);
  assert.equal(await status(port, PATH, { 'Sec-WebSocket-Version': '8' }), 400);
  assert.equal(await status(port, PATH, { Upgrade: 'h2c' }), 400);
  relay.close();
  assert.equal(await status(port, PATH), 503);
  assert.throws(() => new Relay(new NodeNetwork(), { token: '' }));
}));

test('only for the pages that were named', () => serve({ origins: ['http://localhost:8080'] }, async (port) => {
  assert.equal(await status(port, PATH, { Origin: 'http://localhost:8080' }), 101);
  assert.equal(await status(port, PATH), 101);
  for (const Origin of ['http://localhost:8081', 'https://localhost:8080', 'http://localhost:8080.example.com', 'null']) assert.equal(await status(port, PATH, { Origin }), 403, Origin);
}));

test('what came along with the request is not lost', () => serve({}, async (port) => {
  // A ping of three bytes, masked with zeros.
  const ping = Uint8Array.of(0x89, 0x83, 0, 0, 0, 0, 1, 2, 3);
  const headers = await ask(port, PATH, {}, undefined, 100);
  const got = await ask(port, PATH, {}, ping, headers.length + 5);
  assert.deepEqual([...got.subarray(headers.length)], [0x8a, 3, 1, 2, 3]);
}));

test('the host itself is out of reach unless allowed', async () => {
  const target = net.createServer((c) => void c.on('error', () => {}).end());
  await new Promise<void>((done) => target.listen(0, '0.0.0.0', done));
  const mine = Object.values(os.networkInterfaces()).flatMap((all) => all ?? []).map((a) => a.address);
  const { port: open } = target.address() as AddressInfo;
  try {
    await serve({}, async (port) => {
      for (const to of ['127.0.0.1', '127.1.2.3', '0.0.0.0', '::1', '0:0:0:0:0:0:0:1', '::', '::ffff:127.0.0.1', '::ffff:7f00:1', 'localhost', '127.1', '2130706433', ...mine]) {
        assert.deepEqual(await connect(port, to, open), [OP.CLOSED, 111], to);
      }
    });
    await serve({ loopback: true }, async (port) => {
      assert.deepEqual(await connect(port, '127.0.0.1', open), [OP.OPENED, 0]);
      assert.deepEqual(await connect(port, 'localhost', open), [OP.CLOSED, 111]);
    });
  } finally {
    target.close();
  }
});

test('a datagram that cannot be sent comes back as an error', () => serve({}, async (port) => {
  const network = new BrowserNetwork(`ws://127.0.0.1:${port}${PATH}`);
  try {
    // Broadcasts need a permission that nobody asked for.
    const error = await new Promise((done) => {
      network.openUdp(false, { message() {}, error: (...what) => done(what) }).send(new Uint8Array(3), '255.255.255.255', 9);
    });
    assert.deepEqual(error, [13, '255.255.255.255', 9]);
  } finally {
    network.close();
  }
}));

test('all data arrives, even when the connection is over long before', async () => {
  const size = 3 * WINDOW;
  class Hasty extends NodeNetwork {
    override connectTcp(_address: string, _port: number, events: StreamEvents): HostStream {
      setImmediate(() => {
        events.open();
        events.data(new Uint8Array(size));
        events.end();
        events.close(0);
      });
      return { write: () => true, end() {}, abort() {}, pause() {}, resume() {} };
    }
  }
  await serve({}, async (port) => {
    const network = new BrowserNetwork(`ws://127.0.0.1:${port}${PATH}`);
    try {
      let got = 0;
      let ended = false;
      const errno = await new Promise<number>((done) => {
        network.connectTcp('192.0.2.1', 80, { open() {}, data: (b) => void (got += b.length), end: () => void (ended = true), drain() {}, close: done });
      });
      assert.deepEqual([got, ended, errno], [size, true, 0]);
    } finally {
      network.close();
    }
  }, new Hasty());
});
