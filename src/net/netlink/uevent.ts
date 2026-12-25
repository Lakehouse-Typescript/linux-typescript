/** Events about devices, which udev, mdev and container runtimes listen to. The format is described in Documentation/core-api/kobject.rst. */
import { toBytes } from '../../lib/bytes.ts';
import { EINVAL, fail } from '../../kernel/errno.ts';
import type { NetDevice } from '../device.ts';
import type { NetNamespace } from '../namespace.ts';
import type { NetStack } from '../stack.ts';

const NETLINK_KOBJECT_UEVENT = 15;
/** Group 1 is for the kernel's own messages, udev sends its version to group 2. */
const KERNEL_EVENTS = 1;

const ACTIONS = ['add', 'remove', 'change', 'move', 'online', 'offline', 'bind', 'unbind'] as const;
export type UeventAction = (typeof ACTIONS)[number];
/** Something in /sys that events can be about. */
export interface UeventSubject {
  readonly path: string;
  readonly subsystem: string;
  readonly more?: Record<string, string | number>;
  readonly only?: NetNamespace;
}

/**
 * Tell everybody who listens about a device. `path` is the place below /sys,
 * `more` are the variables behind SUBSYSTEM. Without `only`, the event goes
 * to every network namespace that belongs to the initial user namespace.
 */
export function broadcastUevent(
  stack: NetStack, action: UeventAction, path: string, subsystem: string, more: Record<string, string | number> = {}, only: NetNamespace | null = null,
): void {
  const seq = ++stack.ueventNumber;
  const listeners = [...(only ? [only] : stack.namespaces)].filter(
    (ns) => (only !== null || ns.owner === stack.first?.owner) && ns.netlink?.listening(NETLINK_KOBJECT_UEVENT, KERNEL_EVENTS),
  );
  if (listeners.length === 0) return;
  const lines = [`${action}@${path}`, `ACTION=${action}`, `DEVPATH=${path}`, `SUBSYSTEM=${subsystem}`];
  for (const [k, v] of Object.entries(more)) lines.push(`${k}=${v}`);
  lines.push(`SEQNUM=${seq}`, '');
  const data = toBytes(lines.join('\0'));
  for (const ns of listeners) ns.netlink!.publish(NETLINK_KOBJECT_UEVENT, KERNEL_EVENTS, data);
}

/**
 * Writing to a file "uevent" sends an event again, which is how udev learns
 * about devices older than itself: the action, then perhaps an id and
 * variables for those who listen (Documentation/ABI/testing/sysfs-uevent).
 */
export function repeatUevent(stack: NetStack, subject: UeventSubject, text: string): void {
  const [word, id, ...variables] = text.replace(/\0$/, '').split(' ');
  const action = ACTIONS.find((a) => a === word) ?? fail(EINVAL);
  if (id !== undefined && !/^[\da-f]{8}(-[\da-f]{4}){3}-[\da-f]{12}$/i.test(id)) fail(EINVAL);
  if (!variables.every((v) => /^[a-z\d]+=[a-z\d]+$/i.test(v))) fail(EINVAL);
  const more = Object.fromEntries([['SYNTH_UUID', id ?? 0], ...variables.map((v) => `SYNTH_ARG_${v}`.split('='))]) as Record<string, string | number>;
  broadcastUevent(stack, action, subject.path, subject.subsystem, { ...more, ...subject.more }, subject.only ?? null);
}

/** Where an interface is in /sys. */
export const devicePath = (name: string): string => `/devices/virtual/net/${name}`;

/** What events and /sys say about an interface. */
export const deviceVariables = (dev: NetDevice): Record<string, string | number> => ({
  ...(['bridge', 'vlan'].includes(dev.kind) && { DEVTYPE: dev.kind }), INTERFACE: dev.name, IFINDEX: dev.index,
});

/** An interface came, went or got another name. */
export function deviceUevent(dev: NetDevice, action: 'add' | 'remove' | 'move', oldName = ''): void {
  const { ns } = dev;
  const path = devicePath(dev.name);
  const more: Record<string, string | number> = {};
  if (action === 'move') more.DEVPATH_OLD = devicePath(oldName);
  Object.assign(more, deviceVariables(dev));
  const queues = (): void => {
    for (let i = 0; i < dev.rxQueues; i++) broadcastUevent(ns.stack, action, `${path}/queues/rx-${i}`, 'queues', {}, ns);
    for (let i = 0; i < dev.txQueues; i++) broadcastUevent(ns.stack, action, `${path}/queues/tx-${i}`, 'queues', {}, ns);
  };
  if (action === 'remove') queues();
  broadcastUevent(ns.stack, action, path, 'net', more, ns);
  if (action === 'add') queues();
}
