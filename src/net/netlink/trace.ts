/** What `nft monitor trace` shows: the way of single packets through the rules. */
import type { PacketFilter } from '../nf/filter.ts';
import type { Tracer } from '../nf/ruleset.ts';
import type { Packet } from '../packet.ts';
import { writeVerdict } from '../nf/build.ts';
import { header, SUBSYS_NFTABLES } from './nftables.ts';
import { encode } from './socket.ts';

const TRACE = 17;
const KINDS = { policy: 1, return: 2, rule: 3 } as const;
/** How much of a packet is shown. */
const NETWORK = 60;
const TRANSPORT = 20;

export function tracer(filter: PacketFilter, publish: (bytes: Uint8Array) => void): Tracer {
  const ids = new WeakMap<Packet, number>();
  /** The headers come only with the first message about a packet in a chain. */
  let shown: { packet: Packet; hook: number; chain: unknown } | null = null;
  return (e, chain, rule, kind, code, target) => {
    const { p, input, output } = e;
    let id = ids.get(p);
    if (id === undefined) ids.set(p, (id = new DataView(filter.ns.kernel.random(4).buffer).getUint32(0)));
    const w = header(filter, chain.table.family);
    w.be32(15, e.family).be32(4, KINDS[kind]).be32(6, id);
    w.text(1, chain.table.name).text(2, chain.name);
    if (rule) w.be64(3, rule.handle);
    if (kind === 'policy') w.be32(16, code);
    else writeVerdict(w, 5, { code, chain: target });
    if (kind === 'rule' && (!shown || shown.packet !== p || shown.hook !== e.hook)) {
      shown = { packet: p, hook: e.hook, chain };
      if (input) w.be32(10, input.index).be16(11, input.type);
      if (output) w.be32(12, output.index).be16(13, output.type);
      p.flatten();
      if (p.mac >= 0 && p.net > p.mac && input?.framed) w.bytes(7, p.buf.slice(p.mac, p.net));
      const at = Math.max(p.net, p.off);
      const transport = p.transport > at ? p.transport : p.end;
      w.bytes(8, p.buf.slice(at, Math.min(transport, at + NETWORK)));
      if (p.transport > at) w.bytes(9, p.buf.slice(p.transport, Math.min(p.end, p.transport + TRANSPORT)));
    }
    if (p.mark) w.be32(14, p.mark);
    publish(encode({ type: (SUBSYS_NFTABLES << 8) | TRACE, body: w.finish() }, 0, 0));
  };
}
