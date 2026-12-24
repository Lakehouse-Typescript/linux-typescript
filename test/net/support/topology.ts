/** Small networks out of several namespaces. */
import { makeAddress } from '../../../src/net/addresses.ts';
import { formatIp, parseIp } from '../../../src/net/addr.ts';
import type { Ip } from '../../../src/net/addr.ts';
import { Veth } from '../../../src/net/device.ts';
import type { NetDevice } from '../../../src/net/device.ts';
import { hopTo, makeRoute, RT_TABLE_MAIN, RTN_UNICAST } from '../../../src/net/fib.ts';
import type { NetNamespace } from '../../../src/net/namespace.ts';
import { StructWriter } from '../../../src/lib/struct.ts';
import { showAddress } from './program.ts';
import type { Program } from './program.ts';

const ipOf = (s: string): Ip => parseIp(s)!;

/** Put a device into its namespace, switch it on and give it addresses like `10.0.0.1/24`. */
export function plug<T extends NetDevice>(dev: T, ...addresses: string[]): T {
  if (dev.index === 0) dev.ns.addDevice(dev);
  dev.ns.setUp(dev, true);
  for (const a of addresses) {
    const [ip, prefix] = a.split('/');
    // Without duplicate address detection, which takes a second.
    if (ip!.includes(':')) dev.ns.addresses.add6(dev, makeAddress(dev.ns, ipOf(ip!), Number(prefix), { flags: 2 }));
    else dev.ns.addresses.add4(dev, makeAddress(dev.ns, ipOf(ip!), Number(prefix)));
  }
  return dev;
}
/** A cable between two namespaces. */
export function wire(a: NetNamespace, nameA: string, b: NetNamespace, nameB: string): [Veth, Veth] {
  const [x, y] = Veth.pair(a, nameA, b, nameB);
  a.addDevice(x);
  b.addDevice(y);
  return [x, y];
}
export function route(ns: NetNamespace, to: string, via: string, dev: NetDevice): void {
  const [ip, prefix] = to.split('/');
  const r = makeRoute(ipOf(ip!), Number(prefix), RT_TABLE_MAIN, RTN_UNICAST, { hops: [hopTo(dev, ipOf(via))] });
  ns.routes.fib(ip!.includes(':') ? 10 : 2).add(r, { create: true, exclusive: true, replace: false, append: false });
  ns.routes.changed();
}

/** Send an echo request and return who answered with which type and code, or the name of the error. */
export function ping(p: Program, to: Uint8Array, size = 8, ttl = 64): string {
  const v6 = to[0] === 10;
  const s = p.socket(v6 ? 10 : 2, 3, v6 ? 58 : 1);
  const [level, unicastHops, receiveTimeout] = v6 ? [41, 16, 20] : [0, 2, 20];
  p.setsockopt(s, level, unicastHops, ttl);
  p.setsockopt(s, 1, receiveTimeout, new StructWriter(16).u64(5).u64(0).bytes);
  const echo = new Uint8Array(8 + size);
  echo[0] = v6 ? 128 : 8;
  echo[5] = 7;
  if (!v6) {
    let sum = 0x0800 + 7;
    sum = ~((sum & 0xffff) + (sum >> 16)) & 0xffff;
    echo[2] = sum >> 8;
    echo[3] = sum & 255;
  }
  if (p.send(s, echo, 0, to) < 0) return 'not sent';
  for (;;) {
    const m = p.recvmsg(s);
    if (typeof m === 'string') return m;
    const at = v6 ? 0 : (m.data[0]! & 15) * 4;
    const type = m.data[at]!;
    // On the way to itself a request is seen as well, and so is the talk about neighbours.
    if (v6 ? type === 128 || type > 129 : type === 8) continue;
    p.close(s);
    return `${m.from.slice(0, m.from.lastIndexOf(':'))} ${type}/${m.data[at + 1]} ${m.data.length - at}`;
  }
}
export { formatIp, showAddress };
