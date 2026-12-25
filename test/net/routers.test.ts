/** Routers: asking for them, what hosts believe, and redirects. RFC 4861, 4862, 4191, 7559 and 8981. Times as measured on Linux. */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { formatIp, parseIp, readIp6, writeIp } from '../../src/net/addr.ts';
import type { Ip } from '../../src/net/addr.ts';
import { checksum, get16, get32, put16, put32 } from '../../src/net/checksum.ts';
import { Ethernet } from '../../src/net/device.ts';
import { RT_TABLE_MAIN } from '../../src/net/fib.ts';
import type { Route } from '../../src/net/fib.ts';
import { Packet } from '../../src/net/packet.ts';
import { query } from '../../src/net/routing.ts';
import { inet, World } from './support/program.ts';
import { plug, route } from './support/topology.ts';

const [SOLICIT, ADVERTISE, REDIRECT] = [133, 134, 137];
const [TENTATIVE, TEMPORARY, DEPRECATED, DADFAILED] = [0x40, 0x01, 0x20, 0x08];
const mac = (n: number): number[] => [2, 0, 0, 0, 0, n];
const address = (s: string): number[] => {
  const b = new Uint8Array(16);
  writeIp(b, 0, parseIp(s)!);
  return [...b];
};
const u32 = (n: number): number[] => {
  const b = new Uint8Array(4);
  put32(b, 0, n);
  return [...b];
};

interface Advert {
  life?: number;
  flags?: number;
  hops?: number;
}
const advert = ({ life = 1800, flags = 0, hops = 0 }: Advert, ...options: number[][]): number[] => [hops, flags, life >> 8, life & 255, ...u32(0), ...u32(0), ...options.flat()];
const prefix = (net: string, valid = 1000, preferred = 500, flags = 0xc0): number[] => [3, 4, 64, flags, ...u32(valid), ...u32(preferred), ...u32(0), ...address(net)];
const more = (net: string, length: number, preference: number, life = 600): number[] => [24, 3, length, preference << 3, ...u32(life), ...address(net)];
const size = (mtu: number): number[] => [5, 1, 0, 0, ...u32(mtu)];

/** A machine on a cable, whose other end is the test. */
class Host {
  readonly world = new World();
  readonly ns = this.world.ns;
  readonly dev = new Ethernet(this.ns, 'eth0', new Uint8Array(mac(1)));
  readonly started: number;
  sent: { at: number; to: number; type: number; b: Uint8Array }[] = [];

  constructor(prepare: (h: Host) => void = () => {}) {
    this.dev.onFrame = (b) => {
      if (get16(b, 12) === 0x86dd) this.sent.push({ at: (this.world.kernel.now() - this.started) / 1e9, to: b[5]!, type: b[20] === 58 ? b[54]! : 0, b });
    };
    this.ns.addDevice(this.dev);
    prepare(this);
    this.started = this.world.kernel.now();
    this.ns.setUp(this.dev, true);
  }
  /** An ICMPv6 message comes in. */
  hear(type: number, rest: number[], from = 0x99, to = 'ff02::1', src = `fe80::${from.toString(16)}`): void {
    const body = [type, 0, 0, 0, ...rest];
    const b = new Uint8Array([0x33, 0x33, 0, 0, 0, 1, ...mac(from), 0x86, 0xdd, 0x60, 0, 0, 0, 0, body.length, 58, 255, ...address(src), ...address(to), ...body]);
    put16(b, 56, checksum(new Uint8Array([...b.subarray(22, 54), 0, 0, 0, body.length, 0, 0, 0, 58, ...body]), 0, 40 + body.length));
    this.dev.deliver(new Packet(b));
    this.world.settle();
  }
  pass(seconds: number): void {
    this.world.pass(seconds);
  }
  /** Main table, without the network of link-local addresses. */
  get routes(): string[] {
    const { fib6 } = this.ns.routes;
    const left = (r: Route): string => (r.expires === 0 ? '' : ` for ${Math.round((r.expires - this.world.kernel.now()) / 1e9)}`);
    return [...fib6.table(RT_TABLE_MAIN).all()].filter((r) => r.dst !== parseIp('fe80::'))
      .map((r) => `${formatIp(r.dst)}/${r.prefix}${r.hops[0]?.gateway == null ? '' : ` via ${formatIp(r.hops[0].gateway)}`}${left(r)}`);
  }
  get addresses(): { ip: string; flags: number; valid: number; preferred: number }[] {
    const left = (t: number): number => Math.round((t - this.world.kernel.now()) / 1e9);
    return this.dev.addresses6.filter((a) => !formatIp(a.ip).startsWith('fe80'))
      .map((a) => ({ ip: formatIp(a.ip), flags: a.flags, valid: left(a.validUntil), preferred: left(a.preferredUntil) }));
  }
  via(to: string): string {
    const path = this.ns.routes.output(query(parseIp(to)!));
    return typeof path === 'number' ? 'nowhere' : formatIp(path.hop as Ip);
  }
}

test('asking for routers takes longer and longer', () => {
  const h = new Host();
  h.pass(120);
  const times = h.sent.filter((m) => m.type === SOLICIT).map((m) => m.at);
  assert.ok(times.length >= 5, `${times}`);
  // Within a second of random delay and a second of making sure that the address is free.
  assert.ok(times[0]! >= 1 && times[0]! < 2.1, `${times}`);
  let gap = 4;
  for (let i = 1; i < times.length; i++) {
    const now = times[i]! - times[i - 1]!;
    if (i === 1) assert.ok(now > 3.5 && now < 4.5);
    else assert.ok(now > gap * 1.8 && now < gap * 2.2, `${gap} then ${now}`);
    gap = now;
  }
});

test('an answer ends the questions', () => {
  const h = new Host();
  h.pass(3);
  h.hear(ADVERTISE, advert({}));
  h.sent = [];
  h.pass(100);
  assert.deepEqual(h.sent.filter((m) => m.type === SOLICIT), []);
});

test('some devices ask a few times, others never', () => {
  for (const [times, forwarding, expected] of [[3, 0, 3], [0, 0, 0], [-1, 1, 0]] as const) {
    const h = new Host(({ dev }) => Object.assign(dev.conf6, { router_solicitations: times, forwarding }));
    h.pass(200);
    assert.equal(h.sent.filter((m) => m.type === SOLICIT).length, expected);
  }
});

test('a router says how to reach the world', () => {
  const h = new Host();
  h.pass(3);
  h.hear(ADVERTISE, advert({ hops: 33 }, prefix('2001:db8:1::'), size(1400)));
  h.pass(3);
  assert.deepEqual(h.routes, ['2001:db8:1::/64 for 997', '::/0 via fe80::99 for 1797']);
  assert.deepEqual(h.addresses, [{ ip: '2001:db8:1::ff:fe00:1', flags: 0x100, valid: 997, preferred: 497 }]);
  assert.equal(h.dev.conf6.hop_limit, 33);
  assert.equal(h.dev.conf6.mtu, 1400);
  // A new lifetime counts from now, and none at all takes the router away.
  h.hear(ADVERTISE, advert({ life: 60 }));
  assert.equal(h.routes[1], '::/0 via fe80::99 for 60');
  h.hear(ADVERTISE, advert({ life: 0 }));
  assert.deepEqual(h.routes, ['2001:db8:1::/64 for 997']);
  // Switched off and on again, the device starts from the beginning.
  h.ns.setUp(h.dev, false);
  assert.deepEqual([h.routes, h.addresses], [[], []]);
  h.ns.setUp(h.dev, true);
  assert.equal(h.dev.conf6.mtu, 1500);
});

test('routes and addresses that nobody renews end', () => {
  const h = new Host();
  h.pass(3);
  h.hear(ADVERTISE, advert({ life: 20 }, prefix('2001:db8:1::', 40, 10)));
  h.pass(12);
  assert.equal(h.addresses[0]!.flags & DEPRECATED, DEPRECATED);
  assert.equal(h.via('2001:db8:f::1'), 'fe80::99');
  h.pass(10);
  assert.equal(h.via('2001:db8:f::1'), 'nowhere');
  h.pass(20);
  assert.deepEqual(h.addresses, []);
  // Ended routes are collected now and then.
  h.pass(40);
  assert.deepEqual(h.routes, []);
});

test('nobody can end an address by saying so', () => {
  const h = new Host();
  h.pass(3);
  h.hear(ADVERTISE, advert({}, prefix('2001:db8:1::', 100000, 50000)));
  h.hear(ADVERTISE, advert({}, prefix('2001:db8:1::', 60, 30)));
  assert.deepEqual(h.addresses.map((a) => [a.valid, a.preferred]), [[7200, 30]]);
  h.hear(ADVERTISE, advert({}, prefix('2001:db8:1::', 8000, 30)));
  assert.equal(h.addresses[0]!.valid, 8000);
});

test('the better router is used, and the other one when it does not answer', () => {
  const h = new Host(({ dev }) => Object.assign(dev.conf6, { accept_ra_rt_info_max_plen: 64 }));
  h.pass(3);
  h.hear(ADVERTISE, advert({ flags: 3 << 3 }), 0x91);
  h.hear(ADVERTISE, advert({ flags: 1 << 3 }, more('2001:db8:9::', 48, 3)), 0x92);
  h.hear(ADVERTISE, advert({}, more('2001:db8:9::', 48, 1)), 0x93);
  assert.equal(h.via('2001:db8:f::1'), 'fe80::92');
  assert.equal(h.via('2001:db8:9::1'), 'fe80::93');
  const p = h.world.program();
  const s = p.socket(10, 2);
  h.hear(ADVERTISE, advert({ life: 0 }, prefix('2001:db8:1::')), 0x94);
  h.pass(3);
  p.send(s, 'x', 0, inet('2001:db8:f::1', 9));
  h.pass(10);
  assert.equal(h.via('2001:db8:f::1'), 'fe80::93');
});

test('temporary addresses follow one another', () => {
  const h = new Host(({ dev }) => Object.assign(dev.conf6, { use_tempaddr: 2, temp_prefered_lft: 100, temp_valid_lft: 200, max_desync_factor: 0 }));
  const temporary = () => h.addresses.filter((a) => a.flags & TEMPORARY);
  h.pass(3);
  const renew = (): void => h.hear(ADVERTISE, advert({}, prefix('2001:db8:1::', 1000, 500)));
  renew();
  h.pass(2);
  const [first] = temporary();
  assert.deepEqual([first!.valid, first!.preferred], [198, 98]);
  assert.match(first!.ip, /^2001:db8:1:/);
  assert.equal(formatIp(h.ns.routes.source6(h.dev, parseIp('2001:db8:f::1') as string)!), first!.ip);
  // The next one is there 5 seconds before it is needed: 2 to find out about it, and 3 tries of a second.
  h.pass(92);
  assert.equal(temporary().length, 1);
  h.pass(3);
  assert.equal(temporary().length, 2);
  renew();
  // An address keeps the time at which it began.
  assert.ok(temporary().some((a) => a.ip === first!.ip && a.valid < 110));
});

test('somebody has the address already', () => {
  const h = new Host(({ dev }) => (dev.conf6.addr_gen_mode = 3));
  while (!h.sent.some((m) => m.type === 135)) h.pass(0.05);
  const [first] = h.dev.addresses6;
  h.hear(136, [0x20, 0, 0, 0, ...address(formatIp(first!.ip))], 0x55, 'ff02::1', formatIp(first!.ip));
  // It stays to be seen, and another one is tried after a pause.
  assert.ok(first!.flags & DADFAILED);
  const second = h.dev.addresses6.find((a) => a !== first)!;
  assert.ok(second.flags & TENTATIVE);
  h.pass(0.9);
  assert.ok(second.flags & TENTATIVE);
  h.pass(3);
  assert.equal(second.flags & TENTATIVE, 0);
});

test('a router knows a better one', () => {
  const h = new Host();
  h.pass(3);
  h.hear(ADVERTISE, advert({}, prefix('2001:db8:1::')));
  h.pass(3);
  const p = h.world.program();
  const s = p.socket(10, 2);
  const reach = (to: string): void => void p.send(s, 'x', 0, inet(to, 9));
  reach('2001:db8:f::1');
  const redirect = (to: string, target: string, from = 0x99): void =>
    h.hear(REDIRECT, [0, 0, 0, 0, ...address(target), ...address(to), 2, 1, ...mac(0x77)], from, '2001:db8:1::ff:fe00:1');
  redirect('2001:db8:f::1', 'fe80::77');
  assert.equal(h.via('2001:db8:f::1'), 'fe80::77');
  assert.equal(h.via('2001:db8:f::2'), 'fe80::99');
  h.sent = [];
  reach('2001:db8:f::1');
  assert.deepEqual(h.sent.map((m) => m.to), [0x77]);
  // Only the router that we use may say so.
  redirect('2001:db8:f::2', 'fe80::77', 0x98);
  assert.equal(h.via('2001:db8:f::2'), 'fe80::99');
  // The lesson is forgotten after a while.
  h.pass(61);
  assert.equal(h.via('2001:db8:f::1'), 'fe80::99');
});

test('we know a better router than us', () => {
  const h = new Host(({ ns, dev }) => {
    ns.sysctl.all6.forwarding = dev.conf6.forwarding = 1;
  });
  plug(h.dev, '2001:db8:1::1/64');
  h.pass(3);
  route(h.ns, '2001:db8:a::/48', 'fe80::22', h.dev);
  h.sent = [];
  const packet = new Uint8Array([...mac(1), ...mac(5), 0x86, 0xdd, 0x60, 0, 0, 0, 0, 8, 17, 64, ...address('2001:db8:1::5'), ...address('2001:db8:a::1'), 0, 1, 0, 9, 0, 8, 0, 0]);
  h.dev.deliver(new Packet(packet.slice()));
  h.world.settle();
  h.hear(136, [0x60, 0, 0, 0, ...address('2001:db8:1::5'), 2, 1, ...mac(5)], 5, 'fe80::ff:fe00:1', '2001:db8:1::5');
  const told = h.sent.find((m) => m.type === REDIRECT)!.b;
  assert.equal(formatIp(readIp6(told, 38)), '2001:db8:1::5');
  assert.deepEqual([formatIp(readIp6(told, 62)), formatIp(readIp6(told, 78))], ['fe80::22', '2001:db8:a::1']);
  // The packet itself is quoted.
  assert.equal(told[94], 4);
  assert.deepEqual([...told.subarray(102, 102 + 48)].slice(8), [...packet.subarray(22)]);
  assert.equal(get32(told, 58), 0);
});

test('an entry for an IPv4 neighbour does not flip', () => {
  const h = new Host();
  plug(h.dev, '10.0.0.1/24');
  const arp = (operation: number, n: number, target: number): void => {
    h.dev.deliver(new Packet(new Uint8Array([
      ...mac(1), ...mac(n), 8, 6, 0, 1, 8, 0, 6, 4, 0, operation, ...mac(n), 10, 0, 0, 5, ...(operation === 2 ? mac(1) : [0, 0, 0, 0, 0, 0]), 10, 0, 0, target,
    ])));
    h.world.settle();
  };
  const known = () => h.ns.ip4.neighbours.find(h.dev, 0x0a000005)?.mac?.[5];
  arp(1, 0x20, 1);
  assert.equal(known(), 0x20);
  arp(2, 0x30, 1);
  assert.equal(known(), 0x20);
  // Who announces itself is believed at once, and anybody after a second.
  arp(1, 0x31, 5);
  assert.equal(known(), 0x31);
  h.pass(1.1);
  arp(2, 0x32, 1);
  assert.equal(known(), 0x32);
});
