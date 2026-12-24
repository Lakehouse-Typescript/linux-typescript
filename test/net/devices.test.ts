/** Networks built from several namespaces and all kinds of devices. */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { UserBuf } from '../../src/kernel/iobuf.ts';
import { fromBytes } from '../../src/lib/bytes.ts';
import { StructWriter } from '../../src/lib/struct.ts';
import { Bridge } from '../../src/net/bridge.ts';
import { Dummy, Vlan } from '../../src/net/device.ts';
import { Macvlan, MACVLAN_BRIDGE, MACVLAN_PRIVATE } from '../../src/net/macvlan.ts';
import { openTun } from '../../src/net/tun.ts';
import { SocketInode } from '../../src/net/sockfs.ts';
import { inet, World } from './support/program.ts';
import type { Program } from './support/program.ts';
import { ping, plug, route, wire } from './support/topology.ts';

/** a -- r -- b, with routes through the middle. */
function threeInARow(w: World): { a: Program; r: Program; b: Program } {
  const [na, nr, nb] = [w.ns, w.namespace(), w.namespace()] as const;
  const [a0, r0] = wire(na, 'eth0', nr, 'eth0');
  const [b0, r1] = wire(nb, 'eth0', nr, 'eth1');
  plug(a0, '10.0.0.2/24', 'fd00::2/64');
  plug(r0, '10.0.0.1/24', 'fd00::1/64');
  plug(r1, '10.0.1.1/24', 'fd01::1/64');
  plug(b0, '10.0.1.2/24', 'fd01::2/64');
  route(na, '0.0.0.0/0', '10.0.0.1', a0);
  route(nb, '0.0.0.0/0', '10.0.1.1', b0);
  route(na, '::/0', 'fd00::1', a0);
  route(nb, '::/0', 'fd01::1', b0);
  for (const dev of nr.devices.values()) dev.conf4.forwarding = dev.conf6.forwarding = 1;
  nr.sysctl.all6.forwarding = 1;
  return { a: w.program(), r: w.program({ netns: nr }), b: w.program({ netns: nb }) };
}

test('routers forward, count hops and report errors', () => {
  const { a } = threeInARow(new World());
  assert.equal(ping(a, inet('10.0.1.2', 0)), '10.0.1.2 0/0 16');
  assert.equal(ping(a, inet('10.0.1.2', 0), 8, 1), '10.0.0.1 11/0 44');
  assert.equal(ping(a, inet('10.0.1.77', 0)), '10.0.0.1 3/1 44');
  assert.equal(ping(a, inet('99.0.0.1', 0)), '10.0.0.1 3/0 44');
  assert.equal(ping(a, inet('fd01::2', 0)), 'fd01::2 129/0 16');
  assert.equal(ping(a, inet('fd01::2', 0), 8, 1), 'fd00::1 3/0 64');
});

test('large packets travel in fragments', () => {
  const { a, b } = threeInARow(new World());
  assert.equal(ping(a, inet('10.0.1.2', 0), 9000), '10.0.1.2 0/0 9008');
  assert.equal(ping(a, inet('fd01::2', 0), 9000), 'fd01::2 129/0 9008');
  const s = b.socket(2, 2);
  b.bind(s, inet('0.0.0.0', 5));
  const big = new Uint8Array(65507).map((_, i) => (i * 7) & 255);
  assert.equal(a.send(a.socket(2, 2), big, 0, inet('10.0.1.2', 5)), big.length);
  assert.deepEqual(b.recvBytes(s, 70000), big);
});

test('a small MTU on the way is found out', () => {
  const w = new World();
  const { a, r, b } = threeInARow(w);
  r.task.netns.byName('eth1')!.setMtu(1000);
  b.task.netns.byName('eth0')!.setMtu(1000);
  for (const ip of ['10.0.1.2', 'fd01::2']) {
    const l = b.listen(inet(ip, 80));
    // Segments have to be told apart on the wire, so nothing may be put together.
    const c = a.socket(ip.includes(':') ? 10 : 2, 1);
    assert.equal(a.connect(c, inet(ip, 80)), 0);
    const s = b.call('accept', l, 0, 0);
    const text = 'x'.repeat(20000);
    assert.equal(a.send(c, text), 20000);
    a.close(c);
    let got = '';
    for (let part = b.recv(s); part !== ''; part = b.recv(s)) got += part;
    assert.equal(got, text);
    b.close(s);
  }
});

test('a bridge learns where everybody is', () => {
  const w = new World();
  const bridge = plug(new Bridge(w.ns, 'br0'), '10.0.0.1/24');
  const hosts = [2, 3, 4].map((n) => {
    const ns = w.namespace();
    const [inside, outside] = wire(ns, 'eth0', w.ns, `port${n}`);
    plug(outside);
    bridge.addPort(outside);
    plug(inside, `10.0.0.${n}/24`);
    return { p: w.program({ netns: ns }), inside, outside };
  });
  const [x, y, z] = hosts as [(typeof hosts)[0], (typeof hosts)[0], (typeof hosts)[0]];
  assert.equal(ping(x.p, inet('10.0.0.3', 0)), '10.0.0.3 0/0 16');
  assert.equal(ping(y.p, inet('10.0.0.1', 0)), '10.0.0.1 0/0 16');
  // The third one saw the questions to everybody, and nothing else.
  const before = z.inside.stats.rxPackets;
  assert.equal(ping(x.p, inet('10.0.0.3', 0)), '10.0.0.3 0/0 16');
  assert.equal(z.inside.stats.rxPackets, before);
  assert.equal(bridge.entry(fromBytes(x.inside.address), 0)?.port?.dev, x.outside);
  // Without its port the bridge forgets.
  bridge.removePort(x.outside);
  assert.equal(bridge.entry(fromBytes(x.inside.address), 0), undefined);
  // The neighbour is still trusted at first. Then nobody answers for it any more.
  assert.equal(ping(y.p, inet('10.0.0.2', 0)), 'EAGAIN');
  w.pass(60);
  assert.equal(ping(y.p, inet('10.0.0.2', 0)), '10.0.0.3 3/1 44');
});

test('VLANs keep to themselves', () => {
  const w = new World();
  const other = w.namespace();
  const [a, b] = wire(w.ns, 'eth0', other, 'eth0');
  plug(a);
  plug(b);
  plug(new Vlan(w.ns, 'eth0.5', a, 5), '10.5.0.1/24');
  plug(new Vlan(other, 'eth0.5', b, 5), '10.5.0.2/24');
  plug(new Vlan(w.ns, 'eth0.6', a, 6), '10.6.0.1/24');
  plug(new Vlan(other, 'eth0.7', b, 7), '10.6.0.2/24');
  assert.equal(ping(w.program(), inet('10.5.0.2', 0)), '10.5.0.2 0/0 16');
  assert.equal(ping(w.program(), inet('10.6.0.2', 0)), '10.6.0.1 3/1 44');
  // The same number with the tag of 802.1ad is another VLAN, which may carry some itself.
  const outer = plug(new Vlan(w.ns, 'outer', a, 5, 0x88a8), '10.8.0.1/24');
  const far = plug(new Vlan(other, 'outer', b, 5, 0x88a8), '10.8.0.2/24');
  assert.equal(ping(w.program(), inet('10.8.0.2', 0)), '10.8.0.2 0/0 16');
  plug(new Vlan(w.ns, 'inner', outer, 9), '10.9.0.1/24');
  plug(new Vlan(other, 'inner', far, 9), '10.9.0.2/24');
  assert.equal(ping(w.program(), inet('10.9.0.2', 0)), '10.9.0.2 0/0 16');
});

test('macvlan devices see each other only as a bridge', () => {
  for (const mode of [MACVLAN_BRIDGE, MACVLAN_PRIVATE]) {
    const w = new World();
    const lower = plug(new Dummy(w.ns, 'dummy0'));
    const [n1, n2] = [w.namespace(), w.namespace()];
    for (const [ns, ip] of [[n1, '10.0.0.1/24'], [n2, '10.0.0.2/24']] as const) {
      const dev = new Macvlan(w.ns, 'm0', lower, mode);
      w.ns.addDevice(dev);
      w.ns.moveDevice(dev, ns, null);
      plug(dev, ip);
    }
    assert.equal(ping(w.program({ netns: n1 }), inet('10.0.0.2', 0)), mode === MACVLAN_BRIDGE ? '10.0.0.2 0/0 16' : '10.0.0.1 3/1 44');
  }
});

test('a program is the other end of a tun device', () => {
  const w = new World();
  const p = w.program();
  const file = openTun(p.task, new SocketInode(w.ns.stack.sockfs, 5, 0o20666), null);
  const fd = p.task.files.install(file, false);
  const ifr = p.place(new StructWriter(40).str('tun%d', 16).u16(1 | 0x1000).bytes);
  assert.equal(p.world.kernel.complete(file.ioctl(p.task, 0x400454ca, ifr)), 0);
  assert.equal(p.task.mem.readString(ifr), 'tun0');
  plug(w.ns.byName('tun0')!, '10.0.0.1/24');
  assert.equal(p.poll(fd) & 1, 0);
  const u = p.socket(2, 2);
  p.bind(u, inet('10.0.0.1', 7));
  assert.equal(p.send(u, 'over', 0, inet('10.0.0.9', 9)), 4);
  const { bytes } = p.task.mem;
  const at = p.room(2000);
  const read = (n = 2000): number => p.world.kernel.complete(file.read(p.task, UserBuf.of(p.task.mem, at, n), 0, true));
  // Announcements of groups come first.
  let n = read();
  while (bytes[at] !== 0x45) n = read();
  assert.equal(n, 32);
  assert.equal(fromBytes(bytes, at + 28, at + 32), 'over');
  // Send it back with both ends exchanged. The checksums stay right.
  const packet = bytes.slice(at, at + n);
  const reply = packet.slice();
  reply.set(packet.subarray(12, 16), 16);
  reply.set(packet.subarray(16, 20), 12);
  reply.set(packet.subarray(20, 22), 22);
  reply.set(packet.subarray(22, 24), 20);
  assert.equal(p.world.kernel.complete(file.write(p.task, UserBuf.of(p.task.mem, p.place(reply), n), 0, true)), n);
  assert.equal(p.recv(u), 'over');
  p.close(fd);
  assert.equal(w.ns.byName('tun0'), undefined);
});

test('a namespace that ends takes its devices along', () => {
  const w = new World();
  const inner = w.namespace();
  const [outside] = wire(w.ns, 'veth0', inner, 'eth0');
  const real = new Dummy(inner, 'card0');
  inner.addDevice(real);
  const p = w.program({ netns: inner });
  const s = p.socket(2, 1);
  assert.equal(w.ns.byName('veth0'), outside);
  inner.drop();
  w.settle();
  // A socket is reason enough to stay.
  assert.equal(w.ns.byName('veth0'), outside);
  p.close(s);
  w.pass(1);
  assert.equal(w.ns.byName('veth0'), undefined);
});

test('multicast reaches the members', () => {
  const w = new World();
  const other = w.namespace();
  const [a, b] = wire(w.ns, 'eth0', other, 'eth0');
  plug(a, '10.0.0.1/24');
  plug(b, '10.0.0.2/24');
  const [p, q] = [w.program(), w.program({ netns: other })];
  const s = q.socket(2, 2);
  q.bind(s, inet('0.0.0.0', 5000));
  q.nonBlocking(s);
  const c = p.socket(2, 2);
  p.bind(c, inet('10.0.0.1', 0));
  assert.equal(p.setsockopt(c, 0, 32, inet('10.0.0.1', 0).slice(4, 8)), 0);
  const group = inet('239.1.2.3', 5000);
  p.send(c, 'nobody', 0, group);
  w.settle();
  assert.equal(q.recv(s), 'EAGAIN');
  assert.equal(q.setsockopt(s, 0, 35, new StructWriter(8).raw(group.slice(4, 8)).raw(inet('10.0.0.2', 0).slice(4, 8)).bytes), 0);
  p.send(c, 'members', 0, group);
  w.settle();
  assert.equal(q.recv(s), 'members');
});
