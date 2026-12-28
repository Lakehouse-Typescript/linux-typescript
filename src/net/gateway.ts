/**
 * The way out: a router at the far end of a network device. It speaks ARP, DHCP
 * and DNS with the guest, ends the guest's TCP connections with a TCP of its own
 * and passes the data on to the host network. It lives in a network namespace
 * that nobody else sees, and in which every address counts as local.
 *
 * Addresses are those that QEMU users know: network 10.0.2.0/24, gateway
 * 10.0.2.2 (which is the host itself), DNS server 10.0.2.3, first guest 10.0.2.15.
 */
import { ECONNREFUSED, ENETDOWN, fail } from '../kernel/errno.ts';
import type { KernelServices } from '../kernel/services.ts';
import { formatIp, ip, isLoopback4, network, parseIp } from './addr.ts';
import type { Ip, Ip4 } from './addr.ts';
import { makeAddress } from './addresses.ts';
import { get16 } from './checksum.ts';
import { AF_INET, AF_INET6, ETH_P_IP, ETH_P_IPV6, IPPROTO_ICMP, IPPROTO_ICMPV6 } from './constants.ts';
import { Patch } from './device.ts';
import { makeRoute, RT_SCOPE_HOST, RT_SCOPE_UNIVERSE, RT_TABLE_MAIN, RTN_LOCAL, RTN_UNICAST } from './fib.ts';
import type { Hop } from './fib.ts';
import { DhcpServer } from './gateway/dhcp.ts';
import { answer, readQuery, splitMessages, withLength } from './gateway/dns.ts';
import type { HostListener, HostNetwork, HostStream, StreamEvents } from './gateway/host.ts';
import { Splice } from './gateway/splice.ts';
import { Names } from './gateway/names.ts';
import { refusePacket } from './gateway/refusal.ts';
import { sendDatagram, UdpRelay } from './gateway/udp-relay.ts';
import { NetNamespace } from './namespace.ts';
import type { Packet } from './packet.ts';
import { inetAddress } from './sockaddr.ts';
import type { Conn } from './tcp/conn.ts';
import { TcpSocket } from './tcp/socket.ts';

const HOST4 = ip('10.0.2.2') as Ip4;
const DNS4 = ip('10.0.2.3') as Ip4;
const GUEST4 = ip('10.0.2.15') as Ip4;
const LAST4 = ip('10.0.2.254') as Ip4;
const HOST6 = ip('fec0::2');
const DNS6 = ip('fec0::3');
const GUEST6 = ip('fec0::15');
const MASK = 0xffffff00;

const DNS_PORT = 53;
const DHCP_SERVER_PORT = 67;
const DHCP_CLIENT_PORT = 68;
const FIRST_REPLY_PORT = 20000;
const LAST_REPLY_PORT = 60000;

/** A closed handle can outlive the gateway and its guest memory. */
function forwardHandle(port: number, release: (() => void) | null): HostListener {
  return {
    port,
    close() {
      const close = release;
      release = null;
      close?.();
    },
  };
}

export interface GatewayOptions {
  /** Name of the device that the guest sees. */
  name?: string;
  mac?: Uint8Array;
  /** Whether 10.0.2.2 leads to the loopback device of the host, and other addresses of the host to it as well. On unless switched off. */
  loopback?: boolean;
  /** Given to the guest over DHCP, and known to the DNS server. */
  hostname?: string;
  domain?: string;
}

/** Takes the connections of the guest, whatever address they are for. */
class Door extends TcpSocket {
  readonly waiting = new Map<Conn, (sock: TcpSocket | null) => void>();

  override completed(c: Conn): void {
    super.completed(c);
    // TCP is in the middle of a segment here, which may carry data.
    this.ns.kernel.defer(() => {
      const i = this.ready.indexOf(c);
      if (i < 0) return;
      this.ready.splice(i, 1);
      const use = this.waiting.get(c);
      this.waiting.delete(c);
      use?.(this.adopt(null, c));
    });
  }
  override ended(c: Conn): void {
    super.ended(c);
    const use = this.waiting.get(c);
    this.waiting.delete(c);
    use?.(null);
  }
}

export class Gateway {
  /** The device of the guest. It starts down and without an address, like any other. */
  readonly device: Patch;
  private readonly guest: NetNamespace;
  private readonly ns: NetNamespace;
  private readonly port: Patch;
  private readonly host: HostNetwork;
  private readonly kernel: KernelServices;
  private readonly loopback: boolean;
  private readonly door: Door;
  private readonly udp: UdpRelay;
  private readonly dhcp: DhcpServer;
  private readonly names: Names;
  private readonly splices = new Set<Splice>();
  private readonly listeners = new Set<HostListener>();
  private closed = false;

  constructor(guest: NetNamespace, host: HostNetwork, options: GatewayOptions = {}) {
    const { kernel } = guest;
    this.kernel = kernel;
    this.host = host;
    this.guest = guest;
    this.loopback = options.loopback ?? true;
    const ns = new NetNamespace(0, kernel, guest.owner);
    this.ns = ns;
    ns.setUp(ns.lo, true);
    const mac = options.mac ?? new Uint8Array([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
    this.device = new Patch(guest, options.name ?? 'eth0', mac);
    this.port = new Patch(ns, 'guest', new Uint8Array([0x52, 0x55, 10, 0, 2, 2]));
    Patch.join(this.device, this.port);
    ns.addDevice(this.port);
    this.port.intercept = (p) => this.inspect(p);
    ns.setUp(this.port, true);
    for (const a of [HOST4, DNS4]) ns.addresses.add4(this.port, makeAddress(ns, a, 24, { broadcast: (a | ~MASK) >>> 0 }));
    for (const a of [HOST6, DNS6]) ns.addresses.add6(this.port, makeAddress(ns, a, 64));
    // Whatever is not on the link is ours as well.
    for (const any of [0, '\0'.repeat(16)]) {
      const r = makeRoute(any, 0, RT_TABLE_MAIN, RTN_LOCAL, { scope: RT_SCOPE_HOST, hops: [{ dev: ns.lo, gateway: null, weight: 1, flags: 0 }] });
      ns.routes.fib(typeof any === 'number' ? AF_INET : AF_INET6).table(RT_TABLE_MAIN).insert(r);
    }
    ns.routes.changed();

    this.door = new Door(null, ns, AF_INET6);
    this.door.gatekeeper = (c, syn) => this.knock(c, syn);
    this.door.listen(null, 4096);
    ns.tcp.listenToAll(this.door);

    const inside = (address: string): Ip | null => (this.loopback && isLoopback(address) ? (address.includes(':') ? HOST6 : HOST4) : parseIp(address));
    this.udp = new UdpRelay(ns, host, (a) => this.outside(a)!, inside);
    ns.udp.takeAll = (p, sport, dport) => this.datagram(p, sport, dport);
    this.dhcp = new DhcpServer({
      router: HOST4, mask: MASK >>> 0, dns: DNS4, first: GUEST4, last: LAST4, mtu: 1500, lease: 86400, hostname: options.hostname, domain: options.domain,
    });
    this.names = new Names(host, kernel, [[HOST4, 3], [HOST6, 8]]);
    if (this.loopback) this.names.add('host.internal', [HOST4, HOST6]);
    const { hostname, domain } = options;
    if (hostname && domain) this.names.add(`${hostname}.${domain}`, [GUEST4, GUEST6]);
    if (hostname) this.names.add(hostname, [GUEST4, GUEST6]);
    guest.addDevice(this.device);
  }

  /** Give the guest its address and routes without DHCP. */
  configureGuest(): void {
    const { guest, device } = this;
    guest.setUp(device, true);
    guest.addresses.add4(device, makeAddress(guest, GUEST4, 24, { label: device.name, broadcast: (GUEST4 | ~MASK) >>> 0 }));
    const hop: Hop = { dev: device, gateway: HOST4, weight: 1, flags: 0 };
    const r = makeRoute(0, 0, RT_TABLE_MAIN, RTN_UNICAST, { scope: RT_SCOPE_UNIVERSE, hops: [hop] });
    guest.routes.fib(AF_INET).add(r, { create: true, exclusive: false, replace: true, append: false });
    guest.routes.changed();
    if (device.conf6.disable_ipv6) return;
    guest.addresses.add6(device, makeAddress(guest, GUEST6, 64));
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    for (const l of this.listeners) l.close();
    for (const s of this.splices) s.destroy();
    this.udp.close();
    this.door.drop();
    if (!this.device.dead) this.device.ns.removeDevice(this.device);
    this.ns.drop();
  }

  /** What the host calls an address that the guest uses, or null when it must not go there. */
  private outside(a: Ip): string | null {
    if (a === HOST4) return this.loopback ? '127.0.0.1' : null;
    if (a === HOST6) return this.loopback ? '::1' : null;
    if (isHost(a)) return null;
    const address = formatIp(a);
    return !this.loopback && this.host.isOwn?.(address) ? null : address;
  }
  private get address4(): Ip4 {
    return (this.device.addresses4[0]?.ip as Ip4 | undefined) ?? GUEST4;
  }
  private track(s: Splice): Splice {
    for (const old of this.splices) if (old.done) this.splices.delete(old);
    this.splices.add(s);
    return s;
  }

  // ---- connections of the guest

  /** The guest wants to connect to somewhere. Answer once the host knows whether that works. */
  private knock(c: Conn, syn: Packet): boolean {
    const { door } = this;
    // Only the guest itself is on the other side, everything else could not be answered.
    if (!this.onLink(c.remoteIp)) {
      c.finish();
      return false;
    }
    const s = this.track(new Splice(this.kernel));
    const packet = syn.copy();
    door.waiting.set(c, (sock) => (sock ? s.attach(sock) : s.cancel()));
    s.opened = () => door.letIn(c);
    s.refused = (errno) => {
      door.waiting.delete(c);
      this.refuse(c, packet, errno);
    };
    const isDns = (c.localIp === DNS4 || c.localIp === DNS6) && c.localPort === DNS_PORT;
    const address = this.outside(c.localIp);
    if (isDns) s.stream = new DnsStream(this.names, s.events);
    else if (address === null || c.localIp === DNS4 || c.localIp === DNS6) s.events.close(ECONNREFUSED);
    else s.stream = this.host.connectTcp(address, c.localPort, s.events);
    return false;
  }
  private refuse(c: Conn, syn: Packet, errno: number): void {
    if (errno === ECONNREFUSED) {
      c.abort();
      return;
    }
    // About other errors it hears nothing, tries again, and so do we.
    refusePacket(this.ns, syn, errno);
    c.finish();
  }
  private onLink(a: Ip): boolean {
    return typeof a === 'number' ? network(a, 24) === network(HOST4, 24) : network(a, 64) === network(HOST6, 64);
  }

  // ---- datagrams and pings

  private datagram(p: Packet, sport: number, dport: number): boolean {
    const { dst, src } = p;
    const data = p.payload(8);
    if (dport === DHCP_SERVER_PORT && sport === DHCP_CLIENT_PORT) {
      const r = this.dhcp.handle(data);
      if (r) sendDatagram(this.ns, HOST4, DHCP_SERVER_PORT, r.to ?? 0xffffffff, DHCP_CLIENT_PORT, r.reply, this.port.index);
      return true;
    }
    if (typeof dst === 'number' ? dst >= 0xe0000000 || dst === (HOST4 | 255) >>> 0 : dst.startsWith('\xff')) return true;
    if (!this.onLink(src)) return true;
    if (dst === DNS4 || dst === DNS6) {
      if (dport !== DNS_PORT) return false;
      const q = readQuery(data);
      if (q) void answer(this.names, q, q.limit).then((b) => this.kernel.post(() => sendDatagram(this.ns, dst, DNS_PORT, src, sport, b)));
      return true;
    }
    const reply = dst === HOST4 ? this.replies.get(dport) : undefined;
    if (reply) {
      reply(data.slice());
      return true;
    }
    if (this.outside(dst) === null) return false;
    this.udp.send(p, sport, dport);
    return true;
  }

  /**
   * Hosts have no way to send pings for others, so only the gateway itself
   * answers them. Better to say so than to pretend that the whole world is there.
   */
  private inspect(p: Packet): boolean {
    if (p.protocol !== ETH_P_IP && p.protocol !== ETH_P_IPV6) return false;
    p.flatten();
    const { buf: b, off } = p;
    if (p.protocol === ETH_P_IP) {
      if (p.length < 28 || b[off + 9] !== IPPROTO_ICMP || get16(b, off + 6) & 0x1fff || b[off + (b[off]! & 15) * 4] !== 8) return false;
      const dst = ((b[off + 16]! << 24) | (b[off + 17]! << 16) | (b[off + 18]! << 8) | b[off + 19]!) >>> 0;
      if (this.ns.routes.isLocal(dst) || dst >= 0xe0000000 || network(dst, 24) === network(HOST4, 24)) return false;
      p.net = off;
      p.src = ((b[off + 12]! << 24) | (b[off + 13]! << 16) | (b[off + 14]! << 8) | b[off + 15]!) >>> 0;
      p.dst = dst;
      p.proto = IPPROTO_ICMP;
      p.transport = off + (b[off]! & 15) * 4;
      this.ns.ip4.icmp.error(p, 3, 13, 0);
      return true;
    }
    if (p.length < 48 || b[off + 6] !== IPPROTO_ICMPV6 || b[off + 40] !== 128) return false;
    const at = (from: number): Ip => String.fromCharCode(...b.subarray(off + from, off + from + 16));
    p.dst = at(24);
    if (this.ns.routes.isLocal(p.dst) || p.dst.toString().startsWith('\xff') || p.dst.toString().startsWith('\xfe')) return false;
    p.net = off;
    p.src = at(8);
    p.proto = IPPROTO_ICMPV6;
    p.transport = off + 40;
    this.ns.ip6.icmp.error(p, 1, 1, 0);
    return true;
  }

  // ---- connections from outside

  /** Let programs outside connect to a port of the guest. */
  async forwardTcp(address: string, port: number, guestPort: number): Promise<HostListener> {
    const l = await this.host.listen(address, port, (stream) => {
      const s = new Splice(this.kernel);
      s.stream = stream;
      if (this.closed) {
        s.destroy();
        return s.events;
      }
      // Shutdown can arrive before the guest gets its first turn.
      this.track(s);
      stream.pause();
      this.kernel.post(() => {
        if (!s.done) this.dial(s, guestPort);
      });
      return s.events;
    });
    return this.keep(l);
  }
  private dial(s: Splice, port: number): void {
    const sock = new TcpSocket(null, this.ns, AF_INET);
    try {
      sock.localIp = HOST4;
      sock.open(inetAddress(AF_INET, { ip: this.address4, port, scope: 0 }));
    } catch {
      sock.drop();
      s.cancel();
      return;
    }
    s.attach(sock);
    s.stream.resume();
  }

  /** Same for datagrams. Every sender outside gets a port of 10.0.2.2, to which the guest can answer. */
  async forwardUdp(address: string, port: number, guestPort: number): Promise<HostListener> {
    const { kernel, ns } = this;
    const senders = new Map<string, number>();
    let closed = false;
    let next = FIRST_REPLY_PORT;
    const l = await this.host.listenUdp(address, port, {
      message: (data, from, fromPort) =>
        kernel.post(() => {
          if (closed) return;
          const key = `${from} ${fromPort}`;
          let mine = senders.get(key);
          if (mine === undefined) {
            // Forget the oldest when there are too many.
            if (senders.size >= 4096) {
              const [[k, p]] = senders as Iterable<[string, number]> as [[string, number]];
              senders.delete(k);
              this.replies.delete(p);
            }
            // All UDP forwards share this port range.
            if (this.replies.size >= LAST_REPLY_PORT - FIRST_REPLY_PORT + 1) return;
            do next = next >= LAST_REPLY_PORT ? FIRST_REPLY_PORT : next + 1;
            while (this.replies.has(next));
            mine = next;
            senders.set(key, mine);
            this.replies.set(mine, (b) => l.send(b, from, fromPort));
          }
          sendDatagram(ns, HOST4, mine, this.address4, guestPort, data);
        }),
    });
    return this.keep(l, () => {
      closed = true;
      for (const port of senders.values()) this.replies.delete(port);
      senders.clear();
    });
  }
  /** Ports of 10.0.2.2 that stand for somebody outside. */
  private readonly replies = new Map<number, (data: Uint8Array) => void>();

  private keep(l: HostListener, cleanup?: () => void): HostListener {
    const handle = forwardHandle(l.port, () => {
      this.listeners.delete(handle);
      cleanup?.();
      l.close();
    });
    if (this.closed) {
      handle.close();
      fail(ENETDOWN);
    }
    this.listeners.add(handle);
    return handle;
  }
}

/**
 * Other ways to say "this machine". 0.0.0.0 and :: lead there on many systems,
 * and so does an IPv4 address inside an IPv6 one (::ffff:127.0.0.1).
 */
const isHost = (a: Ip): boolean => (typeof a === 'number' ? isLoopback4(a) || a >>> 24 === 0 : a.startsWith('\0'.repeat(10)));
const isLoopback = (address: string): boolean => address === '::1' || address.startsWith('127.');

/** DNS over TCP, for answers that are too long for a datagram. */
class DnsStream implements HostStream {
  private readonly names: Names;
  private readonly events: StreamEvents;
  private rest = new Uint8Array(0);
  private open = 0;
  private ending = false;

  constructor(names: Names, events: StreamEvents) {
    this.names = names;
    this.events = events;
    events.open();
  }
  write(data: Uint8Array): boolean {
    const all = new Uint8Array(this.rest.length + data.length);
    all.set(this.rest);
    all.set(data, this.rest.length);
    const { messages, rest } = splitMessages(all);
    this.rest = rest as Uint8Array<ArrayBuffer>;
    for (const m of messages) {
      const q = readQuery(m);
      if (!q) continue;
      this.open++;
      void answer(this.names, q, 65535).then((b) => {
        this.events.data(withLength(b));
        this.open--;
        this.finish();
      });
    }
    return true;
  }
  private finish(): void {
    if (this.ending && this.open === 0) this.events.close(0);
  }
  end(): void {
    this.ending = true;
    this.finish();
  }
  abort(): void {}
  pause(): void {}
  resume(): void {}
}
