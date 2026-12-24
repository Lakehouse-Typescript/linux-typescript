/** NETLINK_GENERIC: message families that are found by name, see Documentation/userspace-api/netlink/intro-specs.rst. */
import type { TaskContext } from '../../kernel/context.ts';
import { CAP_NET_ADMIN } from '../../kernel/cred.ts';
import { EINVAL, ENOENT, EOPNOTSUPP, EPERM } from '../../kernel/errno.ts';
import { Attributes, refuse, Writer } from './attributes.ts';
import { NLM_F_DUMP } from './socket.ts';
import type { Answer, Protocol, Reply, Request } from './socket.ts';

/** What a command can do, GENL_* flags. */
const ADMIN = 0x01;
const DO = 0x02;
const DUMP = 0x04;
const HAS_POLICY = 0x08;

export interface GenericRequest extends Request {
  command: number;
  version: number;
  attributes: Attributes;
  dumping: boolean;
}
interface Family {
  id: number;
  name: string;
  version: number;
  attributes: number;
  commands: Record<number, number>;
  /** Name to number, the numbers are shared by all families. */
  groups: Record<string, number>;
  request(r: GenericRequest): Answer;
}

const CTRL_CMD_NEWFAMILY = 1;
const CTRL_CMD_GETFAMILY = 3;
const CTRL_CMD_GETPOLICY = 10;
const CTRL = { FAMILY_ID: 1, FAMILY_NAME: 2, VERSION: 3, HDRSIZE: 4, MAXATTR: 5, OPS: 6, MCAST_GROUPS: 7, POLICY: 8, OP_POLICY: 9 } as const;

/** The family that knows the others. */
const controller: Family = {
  id: 16, name: 'nlctrl', version: 2, attributes: 0,
  commands: { [CTRL_CMD_GETFAMILY]: DO | DUMP | HAS_POLICY, [CTRL_CMD_GETPOLICY]: DUMP | HAS_POLICY },
  groups: { notify: 16 },
  request(r) {
    if (r.command === CTRL_CMD_GETFAMILY && r.dumping) return { dump: families.map((f) => describe(f)) };
    const id = r.attributes.get(CTRL.FAMILY_ID);
    const name = r.attributes.get(CTRL.FAMILY_NAME);
    if (!id && !name) refuse(EINVAL);
    const family = families.find((f) => (id ? f.id === id.u16 : f.name === name!.text)) ?? refuse(ENOENT);
    // Nobody can be told what attributes are checked for, so say that there is nothing to tell.
    return r.command === CTRL_CMD_GETPOLICY ? { dump: [] } : [describe(family)];
  },
};

/** `ip tcp_metrics`: this TCP remembers nothing about hosts between connections. */
const tcpMetrics: Family = {
  id: 27, name: 'tcp_metrics', version: 1, attributes: 13,
  commands: { 1: DO | DUMP | HAS_POLICY, 2: ADMIN | DO | HAS_POLICY },
  groups: {},
  request(r) {
    if (r.command === 2) return;
    return r.dumping ? { dump: [] } : refuse(ENOENT);
  },
};

const families: Family[] = [controller, tcpMetrics];

function describe(f: Family): Reply {
  const w = new Writer();
  w.b(CTRL_CMD_NEWFAMILY).b(2).h(0);
  w.text(CTRL.FAMILY_NAME, f.name).u16(CTRL.FAMILY_ID, f.id).u32(CTRL.VERSION, f.version).u32(CTRL.HDRSIZE, 0).u32(CTRL.MAXATTR, f.attributes);
  w.nest(CTRL.OPS, () =>
    Object.entries(f.commands).forEach(([id, flags], i) => w.nest(i + 1, () => w.u32(1, Number(id)).u32(2, flags))));
  const groups = Object.entries(f.groups);
  if (groups.length > 0) w.nest(CTRL.MCAST_GROUPS, () => groups.forEach(([name, id], i) => w.nest(i + 1, () => w.u32(2, id).text(1, name))));
  return { type: controller.id, body: w.finish() };
}

function mayDo(task: TaskContext, r: Request): boolean {
  return task.capable(CAP_NET_ADMIN, r.sock.ns.owner);
}

export const genericProtocol: Protocol = {
  groups: 32,
  open: true,
  chat: true,
  request(r) {
    const family = families.find((f) => f.id === r.type) ?? refuse(ENOENT);
    if (r.body.length < 4) refuse(EINVAL);
    const command = r.body[0]!;
    const abilities = family.commands[command] ?? refuse(EOPNOTSUPP);
    const dumping = (r.flags & NLM_F_DUMP) === NLM_F_DUMP;
    if (!(abilities & (dumping ? DUMP : DO))) refuse(EOPNOTSUPP);
    if (abilities & ADMIN && !mayDo(r.task, r)) refuse(EPERM);
    return family.request({ ...r, command, version: r.body[1]!, attributes: new Attributes(r.body.subarray(4), 20), dumping });
  },
};
