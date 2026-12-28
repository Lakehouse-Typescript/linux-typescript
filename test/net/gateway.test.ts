import assert from 'node:assert/strict';
import dgram from 'node:dgram';
import net from 'node:net';
import { test } from 'node:test';
import { BrowserNetwork } from '../../src/host/net-browser.ts';
import { NodeNetwork } from '../../src/host/net-node.ts';
import { StructReader, StructWriter } from '../../src/lib/struct.ts';
import { formatIp } from '../../src/net/addr.ts';
import { DhcpServer } from '../../src/net/gateway/dhcp.ts';
import { answer, readQuery } from '../../src/net/gateway/dns.ts';
import type { DatagramEvents, HostNetwork, HostRecord, HostStream, StreamEvents } from '../../src/net/gateway/host.ts';
import { Gateway } from '../../src/net/gateway.ts';
import type { GatewayOptions } from '../../src/net/gateway.ts';
import { startRelay } from '../../tools/net-relay.ts';
import type { Job } from '../support/fake.ts';
import { inet, nameOf, World } from './support/program.ts';

/** A host whose streams the test plays by hand. */
class PaperHost implements HostNetwork {
  readonly streams: { address: string; port: number; events: StreamEvents; got: Uint8Array[]; log: string[]; full: boolean }[] = [];
  readonly sent: string[] = [];
  udp: DatagramEvents[] = [];
  connectTcp(address: string, port: number, events: StreamEvents): HostStream {
    const s = { address, port, events, got: [] as Uint8Array[], log: [] as string[], full: false };
    this.streams.push(s);
    return {
      write: (d) => (s.got.push(d), !s.full),
      end: () => void s.log.push('end'),
      abort: () => void s.log.push('abort'),
      pause: () => void s.log.push('pause'),
      resume: () => void s.log.push('resume'),
    };
  }
  openUdp(_v6: boolean, events: DatagramEvents) {
    this.udp.push(events);
    return { send: (d: Uint8Array, address: string, port: number) => void this.sent.push(`${address}:${port} ${d.length}`), close: () => void this.sent.push('close') };
  }
  isOwn(address: string): boolean {
    return address === '203.0.113.5';
  }
  readonly asked: string[] = [];
  resolve(name: string, type: string): Promise<HostRecord[]> {
    this.asked.push(`${name} ${type}`);
    if (name === 'silent.test') return new Promise(() => {});
    if (name === 'nowhere.test') return Promise.reject(Object.assign(new Error(), { code: 'ENOTFOUND' }));
    if (type === 'MX') return Promise.resolve([{ type, ttl: 9, value: { priority: 10, exchange: 'mail.test' } }]);
    if (type === 'TXT') return Promise.resolve(Array.from({ length: 40 }, () => ({ type, ttl: 9, value: ['x'.repeat(60)] })));
    return Promise.resolve([{ type, ttl: 9, value: '192.0.2.7' }]);
  }
  listen(): never {
    throw new Error('not here');
  }
  listenUdp(): never {
    throw new Error('not here');
  }
}

function setup(options: GatewayOptions = {}) {
  const w = new World();
  const host = new PaperHost();
  const g = new Gateway(w.ns, host, options);
  g.configureGuest();
  w.pass(2);
  return { w, host, g, p: w.program() };
}
const size = (parts: Uint8Array[]): number => parts.reduce((n, b) => n + b.length, 0);

test('a listener that finishes binding after shutdown closes immediately', async () => {
  const { g, host } = setup();
  const network: HostNetwork = host;
  const bound = Promise.withResolvers<void>();
  const closed: string[] = [];
  network.listen = async () => {
    await bound.promise;
    return { port: 80, close: () => closed.push('tcp') };
  };
  network.listenUdp = async () => {
    await bound.promise;
    return { port: 53, send() {}, close: () => closed.push('udp') };
  };
  const tcp = g.forwardTcp('127.0.0.1', 0, 80);
  const udp = g.forwardUdp('127.0.0.1', 0, 53);
  g.close();
  bound.resolve();
  await Promise.all([tcp, udp].map((p) => assert.rejects(p, { name: 'ENETDOWN' })));
  assert.deepEqual(closed.sort(), ['tcp', 'udp']);
});

test('shutdown closes a TCP connection accepted before its first guest turn', async () => {
  const { g, host } = setup();
  const network: HostNetwork = host;
  let connect!: Parameters<HostNetwork['listen']>[2];
  let closed = 0;
  network.listen = async (_, port, accept) => {
    connect = accept;
    return { port, close() { closed++; } };
  };
  const forward = await g.forwardTcp('127.0.0.1', 80, 80);
  let aborted = 0;
  connect({ abort() { aborted++; }, pause() {}, resume() {}, end() {}, write: () => true }, { address: '127.0.0.1', port: 40000 });
  g.close();
  forward.close();
  assert.equal(closed, 1);
  assert.equal(aborted, 1);
});

test('closing a UDP forward releases replies and discards queued datagrams', async () => {
  const { w, g, host, p } = setup({ loopback: false });
  const network: HostNetwork = host;
  let incoming!: DatagramEvents;
  let closed = 0;
  const replies: string[] = [];
  network.listenUdp = async (_, port, events) => {
    incoming = events;
    return { port, send: (data) => replies.push(Buffer.from(data).toString()), close() { closed++; } };
  };
  const fd = p.socket(2, 2);
  p.bind(fd, inet('0.0.0.0', 8000));
  const forward = await g.forwardUdp('127.0.0.1', 8000, 8000);
  incoming.message(Uint8Array.of(65), '127.0.0.1', 12345);
  w.settle();
  const received = p.recvmsg(fd);
  assert.ok(typeof received !== 'string');
  assert.equal(received.text, 'A');
  const peer = inet('10.0.2.2', Number(received.from.split(':').at(-1)));
  p.send(fd, 'first', 0, peer);
  w.settle();
  incoming.message(Uint8Array.of(66), '127.0.0.1', 12346);
  forward.close();
  forward.close();
  p.send(fd, 'late', 0, peer);
  w.settle();
  assert.deepEqual(replies, ['first']);
  assert.equal(closed, 1);
  p.nonBlocking(fd);
  assert.equal(p.recv(fd), 'EAGAIN');
  g.close();
});

test('a connection is answered only when the host has one', () => {
  const { w, host, p } = setup();
  const fd = p.socket(2, 1);
  const job = p.start('connect', fd, inet('192.0.2.1', 80), 16);
  w.pass(3);
  assert.equal(job.done, false);
  const [s] = host.streams;
  assert.equal(host.streams.length, 1);
  assert.deepEqual([s!.address, s!.port], ['192.0.2.1', 80]);
  s!.events.open();
  w.pass(0.1);
  assert.equal(job.value, 0);
  p.send(fd, 'hello');
  w.settle();
  assert.equal(Buffer.concat(s!.got).toString(), 'hello');
  s!.events.data(new Uint8Array([104, 105]));
  assert.equal(p.recv(fd), 'hi');
  p.call('shutdown', fd, 1);
  w.settle();
  assert.deepEqual(s!.log, ['end']);
  s!.events.end();
  assert.equal(p.recv(fd), '');
});

test('refusals and unreachable networks are passed on', () => {
  const { w, host, p } = setup();
  // The last ones are what hosts without IPv6 say.
  for (const [errno, name] of [[111, 'ECONNREFUSED'], [101, 'ENETUNREACH'], [113, 'EHOSTUNREACH'], [112, 'EHOSTUNREACH'], [97, 'ENETUNREACH'], [99, 'ENETUNREACH']] as const) {
    const fd = p.socket(2, 1);
    const job = p.start('connect', fd, inet('192.0.2.1', 80), 16);
    w.pass(0.1);
    host.streams.at(-1)!.events.close(errno);
    w.pass(0.1);
    assert.equal(nameOf(job.value!), name);
  }
});

test('back pressure from the host reaches the program', () => {
  const { w, host, p } = setup();
  const fd = p.socket(2, 1);
  const job = p.start('connect', fd, inet('192.0.2.1', 80), 16);
  w.pass(0.1);
  const s = host.streams[0]!;
  s.events.open();
  s.full = true;
  w.pass(0.1);
  assert.equal(job.value, 0);
  p.nonBlocking(fd);
  const piece = new Uint8Array(100000);
  let sent = 0;
  for (let i = 0; i < 200; i++) {
    const n = p.send(fd, piece);
    if (n > 0) sent += n;
    w.pass(0.01);
  }
  assert.ok(sent > size(s.got) && sent < 12e6, `${sent}`);
  assert.ok(size(s.got) <= 200000);
  s.full = false;
  s.events.drain();
  w.pass(5);
  assert.equal(size(s.got), sent);
});

test('back pressure from the program reaches the host', () => {
  const { w, host, p } = setup();
  const fd = p.socket(2, 1);
  p.start('connect', fd, inet('192.0.2.1', 80), 16);
  w.pass(0.1);
  const s = host.streams[0]!;
  s.events.open();
  w.pass(0.1);
  let given = 0;
  let ended = false;
  while (!s.log.includes('pause') && given < 50e6) {
    s.events.data(new Uint8Array(65536).fill(given / 65536));
    given += 65536;
    w.pass(0.001);
  }
  assert.ok(given < 20e6, `${given}`);
  let got = 0;
  for (;;) {
    if (got > given / 2 && !ended) {
      ended = true;
      s.events.end();
      s.events.close(0);
    }
    const b = p.recvBytes(fd, 200000);
    if (b.length === 0) break;
    for (let i = 0; i < b.length; i += 997) assert.equal(b[i], Math.floor((got + i) / 65536) & 255);
    got += b.length;
  }
  assert.equal(got, given);
  assert.ok(s.log.includes('resume'));
});

test('a reset on either side ends the other', () => {
  const { w, host, p } = setup();
  const open = (): number => {
    const fd = p.socket(2, 1);
    p.start('connect', fd, inet('192.0.2.1', 80), 16);
    w.pass(0.1);
    host.streams.at(-1)!.events.open();
    w.pass(0.1);
    return fd;
  };
  const a = open();
  host.streams[0]!.events.close(104);
  w.settle();
  assert.equal(p.recv(a), 'ECONNRESET');
  const b = open();
  p.setsockopt(b, 1, 13, new StructWriter(8).u32(1).u32(0).bytes);
  p.close(b);
  w.settle();
  assert.deepEqual(host.streams[1]!.log, ['abort']);
});

test('datagrams go out and come back, and old mappings end', () => {
  const { w, host, p } = setup();
  const fd = p.socket(2, 2);
  p.send(fd, 'hello', 0, inet('192.0.2.9', 1234));
  p.send(fd, 'x', 0, inet('10.0.2.2', 1234));
  w.settle();
  assert.deepEqual(host.sent, ['192.0.2.9:1234 5', '127.0.0.1:1234 1']);
  host.udp[0]!.message(new Uint8Array([65]), '192.0.2.9', 1234);
  host.udp[0]!.message(new Uint8Array([66]), '127.0.0.1', 1234);
  w.settle();
  for (const from of ['192.0.2.9:1234', '10.0.2.2:1234']) {
    const m = p.recvmsg(fd);
    assert.ok(typeof m === 'object' && m.from === from);
  }
  // What the host could not send. Programs hear about it if they ask for such errors.
  p.connect(fd, inet('192.0.2.9', 1234));
  p.setsockopt(fd, 0, 11, 1);
  p.nonBlocking(fd);
  for (const [errno, name] of [[97, 'ENETUNREACH'], [113, 'EHOSTUNREACH'], [111, 'ECONNREFUSED'], [90, 'EAGAIN']] as const) {
    p.send(fd, 'x');
    w.settle();
    host.udp[0]!.error!(errno, '192.0.2.9', 1234);
    w.settle();
    assert.equal(p.recv(fd), name);
  }
  w.pass(300);
  assert.equal(host.sent.at(-1), 'close');
});

const question = (name: string, type: number, edns = 0): Uint8Array => {
  const w = new StructWriter(200);
  const be = (v: number): void => void w.u8(v >> 8).u8(v & 255);
  for (const v of [0x1234, 0x0100, 1, 0, 0, edns ? 1 : 0]) be(v);
  for (const label of name.split('.')) w.u8(label.length).raw(Buffer.from(label));
  w.u8(0);
  be(type);
  be(1);
  if (edns) {
    w.u8(0);
    be(41);
    be(edns);
    w.u32(0).u16(0);
  }
  return w.bytes.slice(0, w.pos);
};

test('the DNS server', async () => {
  const ask = async (b: Uint8Array): Promise<Buffer> => {
    const q = readQuery(b)!;
    return Buffer.from(await answer(new PaperHost(), q, q.limit));
  };
  const a = await ask(question('host.test', 1));
  assert.equal(a.toString('hex'), '1234818000010001000000000' + '4686f737404746573740000010001c00c0001000100000009' + '0004c0000207');
  assert.equal((await ask(question('nowhere.test', 1)))[3]! & 15, 3);
  const mx = await ask(question('host.test', 15));
  assert.equal(mx.subarray(-13).toString('latin1'), '\0\x0a\x04mail\x04test\0'.slice(-13));
  // Too long for a datagram.
  const long = await ask(question('host.test', 16));
  assert.ok(long.length <= 512 && long[2]! & 2);
  const longer = await ask(question('host.test', 16, 4096));
  assert.ok(longer.length > 512 && longer.length <= 1232);
});

test('the DNS server answers over UDP and TCP', async () => {
  const { w, p } = setup();
  const u = p.socket(2, 2);
  p.connect(u, inet('10.0.2.3', 53));
  p.send(u, question('host.test', 1));
  w.settle();
  await new Promise(setImmediate);
  assert.equal(p.recv(u).slice(-4), '\xc0\0\x02\x07');
  const t = p.socket(2, 1);
  assert.equal(p.connect(t, inet('10.0.2.3', 53)), 0);
  const q = question('host.test', 1);
  p.send(t, new Uint8Array([0, q.length]));
  p.send(t, q);
  w.settle();
  await new Promise(setImmediate);
  w.settle();
  assert.equal(p.recv(t).slice(-4), '\xc0\0\x02\x07');
});

/** Asks the gateway over UDP. Gives the code of the answer, and the end of its first record. */
async function lookUp({ w, p }: ReturnType<typeof setup>, name: string, type: number, seconds = 0): Promise<string> {
  const u = p.socket(2, 2);
  p.send(u, question(name, type), 0, inet('10.0.2.3', 53));
  w.pass(seconds);
  // Promises of the host come in between.
  for (let i = 0; i < 3; i++) await new Promise(setImmediate);
  w.settle();
  const b = Buffer.from(p.recv(u, 512, 0x40), 'latin1');
  p.close(u);
  if (b.length < 12) return 'nothing';
  const code = b[3]! & 15;
  if (code !== 0 || b[7] === 0) return ['empty', 'format', 'failed', 'unknown'][code]!;
  const value = b.subarray(b.lastIndexOf(Buffer.from([0xc0, 12])) + 12);
  return type === 1 ? value.join('.') : type === 28 ? value.toString('hex') : value.toString('latin1').replace(/[\0-\x1f]/g, '.');
}

test('names and addresses that mean nothing outside', async () => {
  const [A, PTR, AAAA] = [1, 12, 28];
  const s = setup({ hostname: 'box', domain: 'example.org' });
  const digits = (low: string, high: string): string => `${[...high.padEnd(31, '0').slice(0, 32 - low.length)].concat([...low]).reverse().join('.')}.ip6.arpa`;
  assert.equal(await lookUp(s, '0.0.0.0.in-addr.arpa', PTR), 'unknown');
  assert.equal(await lookUp(s, '1.0.0.127.in-addr.arpa', PTR), 'unknown');
  assert.equal(await lookUp(s, '127.in-addr.arpa', PTR), 'empty');
  assert.equal(await lookUp(s, '7.7.254.169.IN-ADDR.arpa', PTR), 'unknown');
  assert.equal(await lookUp(s, '255.255.255.255.in-addr.arpa', PTR), 'empty');
  assert.equal(await lookUp(s, digits('0', '0'), PTR), 'empty');
  assert.equal(await lookUp(s, digits('1', '0'), PTR), 'empty');
  assert.equal(await lookUp(s, digits('9', 'fe80'), PTR), 'unknown');
  assert.equal(await lookUp(s, digits('9', 'fec0'), PTR), 'unknown');
  assert.equal(await lookUp(s, digits('2', 'fec0'), PTR), '.host.internal.');
  assert.equal(await lookUp(s, '2.2.0.10.in-addr.arpa', PTR), '.host.internal.');
  assert.equal(await lookUp(s, '3.2.0.10.in-addr.arpa', PTR), 'unknown');
  assert.equal(await lookUp(s, '15.2.0.10.in-addr.arpa', PTR), '.box.example.org.');
  assert.equal(await lookUp(s, 'Box', A), '10.0.2.15');
  assert.equal(await lookUp(s, 'host.internal', A), '10.0.2.2');
  assert.equal(await lookUp(s, 'host.internal', AAAA), 'fec00000000000000000000000000002');
  assert.equal(await lookUp(s, 'host.internal', PTR), 'empty');
  assert.equal(await lookUp(s, 'some.localhost', A), '127.0.0.1');
  assert.deepEqual(s.host.asked, []);
  // Other private networks may have names.
  await lookUp(s, '9.1.168.192.in-addr.arpa', PTR);
  await lookUp(s, '9.3.0.10.in-addr.arpa', PTR);
  assert.deepEqual(s.host.asked, ['9.1.168.192.in-addr.arpa PTR', '9.3.0.10.in-addr.arpa PTR']);

  const closed = setup({ loopback: false });
  assert.equal(await lookUp(closed, '2.2.0.10.in-addr.arpa', PTR), 'unknown');
  await lookUp(closed, 'host.internal', A);
  assert.deepEqual(closed.host.asked, ['host.internal A']);
});

test('an answer even when the host has none', async () => {
  const s = setup();
  assert.equal(await lookUp(s, 'silent.test', 1, 2), 'nothing');
  assert.equal(await lookUp(s, 'silent.test', 1, 3.1), 'failed');
  assert.equal(await lookUp(s, 'host.test', 1), '192.0.2.7');
});

test('the DHCP server gives everyone an address of their own', () => {
  const n = (text: string): number => new StructReader(new Uint8Array(text.split('.').reverse().map(Number))).u32();
  const s = new DhcpServer({ router: n('10.0.2.2'), mask: n('255.255.255.0'), dns: n('10.0.2.3'), first: n('10.0.2.15'), last: n('10.0.2.16'), mtu: 1500, lease: 60 });
  const message = (mac: number, type: number, ...options: number[]): Uint8Array => {
    const b = new Uint8Array(400);
    b.set([1, 1, 6]);
    b[33] = mac;
    b.set([0x63, 0x82, 0x53, 0x63, 53, 1, type, ...options, 255], 236);
    return b;
  };
  const got = (b: ReturnType<DhcpServer['handle']>): [number, string] | null => (b ? [b.reply[242]!, formatIp(new DataView(b.reply.buffer).getUint32(16))] : null);
  assert.deepEqual(got(s.handle(message(1, 1))), [2, '10.0.2.15']);
  assert.deepEqual(got(s.handle(message(1, 3, 50, 4, 10, 0, 2, 15))), [5, '10.0.2.15']);
  assert.deepEqual(got(s.handle(message(2, 1, 50, 4, 10, 0, 2, 15))), [2, '10.0.2.16']);
  assert.equal(s.handle(message(3, 1)), null);
  assert.deepEqual(got(s.handle(message(2, 3, 50, 4, 10, 0, 2, 99))), [6, '0.0.0.0']);
  assert.equal(s.handle(message(2, 3, 54, 4, 10, 0, 2, 9)), null);
});

test('no answer to pings of others', () => {
  const { w, p } = setup();
  const fd = p.socket(2, 3, 1);
  const echo = new Uint8Array([8, 0, 0xf7, 0xff, 0, 0, 0, 0]);
  p.send(fd, echo, 0, inet('10.0.2.2', 0));
  assert.equal(p.recvBytes(fd)[20], 0);
  p.send(fd, echo, 0, inet('192.0.2.1', 0));
  w.settle();
  assert.deepEqual([...p.recvBytes(fd).subarray(20, 22)], [3, 13]);
});

for (const kind of ['node', 'browser'] as const) {
  test(`real sockets, ${kind}`, async () => {
    const echo = net.createServer({ allowHalfOpen: true }, (c) => void c.pipe(c));
    await new Promise<void>((done) => echo.listen(0, '127.0.0.1', done));
    const { port } = echo.address() as net.AddressInfo;
    const datagrams = dgram.createSocket('udp4', (b, from) => datagrams.send(b, from.port, from.address));
    await new Promise<void>((done) => datagrams.bind(port, '127.0.0.1', done));
    const relay = kind === 'browser' ? await startRelay() : null;
    const host = relay ? new BrowserNetwork(relay.url) : new NodeNetwork();
    const w = new World();
    const g = new Gateway(w.ns, host);
    g.configureGuest();
    const p = w.program();
    const wait = async (job: Job<number>): Promise<number> => {
      while (!job.done) {
        w.pass(0.001);
        await new Promise((r) => setTimeout(r, 1));
      }
      return job.value!;
    };
    try {
      const fd = p.socket(2, 1);
      assert.equal(await wait(p.start('connect', fd, inet('10.0.2.2', port), 16)), 0);
      const data = new Uint8Array(3e5).map((_, i) => (i * 7) >> 3);
      let sent = 0;
      let got = 0;
      p.nonBlocking(fd);
      while (got < 3e6) {
        if (sent < 3e6) {
          const n = p.send(fd, data.subarray(sent % data.length));
          if (n > 0) sent += n;
          if (sent === 3e6) p.call('shutdown', fd, 1);
        }
        w.pass(0.001);
        await new Promise(setImmediate);
        const at = p.room(65536);
        const n = p.call('recvfrom', fd, at, 65536, 0, 0, 0);
        if (n === 0) break;
        if (n < 0) continue;
        const b = p.task.mem.read(at, n);
        for (let i = 0; i < n; i += 101) assert.equal(b[i], data[(got + i) % data.length]);
        got += n;
      }
      assert.equal(got, 3e6);
      const u = p.socket(2, 2);
      p.connect(u, inet('10.0.2.2', port));
      p.send(u, 'ping');
      const at = p.room(99);
      assert.equal(await wait(p.start('recvfrom', u, at, 99, 0, 0, 0)), 4);
      const refused = p.socket(2, 1);
      const free = net.createServer();
      await new Promise<void>((done) => free.listen(0, '127.0.0.1', done));
      const unused = (free.address() as net.AddressInfo).port;
      await new Promise((done) => free.close(done));
      assert.equal(nameOf(await wait(p.start('connect', refused, inet('10.0.2.2', unused), 16))), 'ECONNREFUSED');

      // From outside to the guest.
      const l = p.listen(inet('0.0.0.0', 80));
      const forward = await g.forwardTcp('127.0.0.1', 0, 80);
      const answer = new Promise<string>((done) => {
        const c = net.connect(forward.port, '127.0.0.1', () => c.write('from outside'));
        c.on('data', (b) => (done(b.toString()), c.destroy()));
      });
      const a = await wait(p.start('accept', l, 0, 0));
      const n = await wait(p.start('recvfrom', a, at, 99, 0, 0, 0));
      assert.equal(n, 12);
      p.send(a, 'from inside');
      w.settle();
      assert.equal(await answer, 'from inside');
      forward.close();
    } finally {
      g.close();
      if (host instanceof BrowserNetwork) host.close();
      relay?.close();
      echo.close();
      datagrams.close();
    }
  });
}

test('no spelling of an address leads to the host itself', () => {
  const w = new World();
  const host = new PaperHost();
  const g = new Gateway(w.ns, host, { loopback: false });
  g.configureGuest();
  w.pass(2);
  const p = w.program();
  const fd = p.socket(17, 3, 0);
  const index = [...w.ns.devices.values()].find((d) => d.name !== 'lo')!.index;
  /** A UDP datagram or a SYN in a frame made by hand, since no socket would send these. */
  const send = (from: Uint8Array, to: Uint8Array, tcp: boolean): void => {
    const v6 = to.length === 16;
    const body = new StructWriter(tcp ? 20 : 12);
    body.bytes.set(tcp ? [0x30, 0x39, 0, 80, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 2, 0xff, 0xff] : [0x30, 0x39, 0, 80, 0, 12]);
    const proto = tcp ? 6 : 17;
    let sum = proto + body.bytes.length;
    const add = (b: Uint8Array): void => b.forEach((x, i) => void (sum += i & 1 ? x : x << 8));
    [from, to, body.bytes].forEach(add);
    while (sum > 0xffff) sum = (sum & 0xffff) + (sum >>> 16);
    body.bytes.set([(~sum >>> 8) & 255, ~sum & 255], tcp ? 16 : 6);
    const head = v6 ? [0x60, 0, 0, 0, 0, body.bytes.length, proto, 64] : [0x45, 0, 0, 20 + body.bytes.length, 0, 0, 0, 0, 64, proto, 0, 0];
    if (!v6) {
      let h = 0;
      [...head, ...from, ...to].forEach((x, i) => (h += i & 1 ? x : x << 8));
      while (h > 0xffff) h = (h & 0xffff) + (h >>> 16);
      head[10] = (~h >>> 8) & 255;
      head[11] = ~h & 255;
    }
    const frame = Uint8Array.from([0x52, 0x55, 10, 0, 2, 2, 2, 0, 0, 0, 0, 1, ...(v6 ? [0x86, 0xdd] : [8, 0]), ...head, ...from, ...to, ...body.bytes]);
    const sll = new StructWriter(20);
    sll.bytes.set([17, 0, frame[12]!, frame[13]!, index]);
    assert.equal(p.send(fd, frame, 0, sll.bytes), frame.length);
    w.settle();
  };
  const me4 = Uint8Array.of(10, 0, 2, 15);
  const me6 = Uint8Array.from([0xfe, 0xc0, ...new Array<number>(13).fill(0), 0x15]);
  const six = (...end: number[]): Uint8Array => Uint8Array.from([...new Array<number>(16 - end.length).fill(0), ...end]);
  // To be sure that these packets do arrive.
  send(me4, Uint8Array.of(192, 0, 2, 1), false);
  assert.equal(host.sent.length, 1);
  for (const tcp of [false, true]) {
    for (const to of [Uint8Array.of(127, 0, 0, 1), Uint8Array.of(0, 0, 0, 1), Uint8Array.of(10, 0, 2, 2), Uint8Array.of(203, 0, 113, 5)]) send(me4, to, tcp);
    for (const to of [six(1), six(0), six(0xff, 0xff, 127, 0, 0, 1), six(127, 0, 0, 1), six(0xff, 0xff, 0, 0, 0, 0)]) send(me6, to, tcp);
  }
  assert.deepEqual([host.sent.slice(1), host.streams.map((s) => s.address)], [[], []]);
});
