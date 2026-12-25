/** Carries datagrams between the guest and the host. Every port of the guest gets one of the host, RFC 4787. */
import type { Timer } from '../../kernel/services.ts';
import { query } from '../routing.ts';
import type { Ip } from '../addr.ts';
import { formatIp } from '../addr.ts';
import { put16 } from '../checksum.ts';
import { IPPROTO_UDP } from '../constants.ts';
import type { NetNamespace } from '../namespace.ts';
import { Packet } from '../packet.ts';
import type { HostDatagrams, HostNetwork } from './host.ts';
import { refusePacket } from './refusal.ts';

/** RFC 4787 asks for two minutes at least. */
const IDLE = 180e9;
const CHECK = 30e9;
const HEADER = 8;

interface Flow {
  key: string;
  host: HostDatagrams;
  usedAt: number;
  /** The last datagram that went out, for error messages about it. */
  last: Packet;
}

/** Send a datagram inside of the gateway's own namespace, from any address. */
export function sendDatagram(ns: NetNamespace, src: Ip, sport: number, dst: Ip, dport: number, data: Uint8Array, oif = 0): void {
  const path = ns.routes.output(query(dst, { src, oif }));
  if (typeof path === 'number') return;
  const p = Packet.make(HEADER);
  p.tail = data.length > 0 ? data : null;
  put16(p.buf, p.off, sport);
  put16(p.buf, p.off + 2, dport);
  put16(p.buf, p.off + 4, data.length + HEADER);
  p.unsummed = true;
  const options = { protocol: IPPROTO_UDP, ttl: 64, tos: 0, dontFragment: false };
  if (typeof dst === 'number') ns.ip4.send(p, path, options);
  else ns.ip6.send(p, path, options);
}

export class UdpRelay {
  private readonly ns: NetNamespace;
  private readonly host: HostNetwork;
  /** How the host calls an address of ours, and the other way around. */
  private readonly outside: (ip: Ip) => string;
  private readonly inside: (address: string) => Ip | null;
  private readonly flows = new Map<string, Flow>();
  private timer: Timer | null = null;

  constructor(ns: NetNamespace, host: HostNetwork, outside: (ip: Ip) => string, inside: (address: string) => Ip | null) {
    this.ns = ns;
    this.host = host;
    this.outside = outside;
    this.inside = inside;
  }

  /** A datagram from the guest. */
  send(p: Packet, sport: number, dport: number): void {
    const { src, dst } = p;
    // There is no such port, and hosts refuse to send to it.
    if (dport === 0) return;
    const key = `${formatIp(src)} ${sport}`;
    let flow = this.flows.get(key);
    const { kernel } = this.ns;
    if (!flow) {
      const v6 = typeof src === 'string';
      const host = this.host.openUdp(v6, {
        message: (data, address, port) =>
          kernel.post(() => {
            const f = this.flows.get(key);
            const from = this.inside(address);
            if (!f || f.host !== host || from === null) return;
            f.usedAt = kernel.now();
            sendDatagram(this.ns, from, port, src, sport, data);
          }),
        error: (errno) =>
          kernel.post(() => {
            const f = this.flows.get(key);
            if (f && f.host === host) refusePacket(this.ns, f.last, errno);
          }),
      });
      flow = { key, host, usedAt: 0, last: p };
      this.flows.set(key, flow);
    }
    flow.usedAt = kernel.now();
    flow.last = p;
    flow.host.send(p.payload(HEADER), this.outside(dst), dport);
    this.timer ??= kernel.addTimer(kernel.now() + CHECK, () => this.expire());
  }
  private expire(): void {
    const { kernel } = this.ns;
    this.timer = null;
    for (const f of this.flows.values()) {
      if (kernel.now() - f.usedAt < IDLE) continue;
      f.host.close();
      this.flows.delete(f.key);
    }
    if (this.flows.size > 0) this.timer = kernel.addTimer(kernel.now() + CHECK, () => this.expire());
  }
  close(): void {
    this.timer?.cancel();
    this.timer = null;
    for (const f of this.flows.values()) f.host.close();
    this.flows.clear();
  }
}
