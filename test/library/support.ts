import { boot, ImageStore } from '../../src/node.ts';
import type { BootOptions, Linux } from '../../src/node.ts';
import { SparseDisk, MemoryFile } from '../../src/fs/sparse-disk.ts';
import { nodeHost } from '../../src/host/node.ts';
import { NodeNetwork } from '../../src/host/net-node.ts';
import { LinuxMachine } from '../../src/linux.ts';
import { Machine } from '../../src/machine/machine.ts';
import { RemoteMachine, serveMachine } from '../../src/machine/remote.ts';

/** Is there an Alpine to run, from the cache or from Docker Hub? */
export async function online(): Promise<boolean> {
  try {
    await new ImageStore().get('alpine');
    return true;
  } catch {
    return false;
  }
}

async function start(options: BootOptions, stay: boolean): Promise<Machine> {
  const store = new ImageStore();
  const base = store.open(await store.get('alpine'));
  return Machine.boot({
    host: nodeHost(undefined, stay), disk: SparseDisk.create('vda', new MemoryFile(), base.size, { base, volatile: true, chunk: 16384 }), keep: false,
    memoryMB: 256, hostname: options.hostname ?? 'linux-ts', network: options.network ? new NodeNetwork() : null, loopback: false, shares: [], init: options.init ?? null, env: options.env ?? {},
  });
}

const template = (bytes: Uint8Array) => ({ size: bytes.length, clone: (options?: BootOptions) => boot({ ...options, image: bytes }) });

/** An Alpine and what is behind it. It keeps Node running until it is shut down. */
export async function inside(options: BootOptions = {}): Promise<{ machine: Machine; linux: Linux }> {
  const machine = await start(options, true);
  return { machine, linux: new LinuxMachine(machine, options, template) };
}

/** An Alpine that is only reached by messages, as in a browser. */
export async function remote(options: BootOptions = {}): Promise<Linux> {
  const machine = await start(options, false);
  const { port1, port2 } = new MessageChannel();
  serveMachine(port2, machine);
  return new LinuxMachine(new RemoteMachine(port1, machine.config, machine.init, () => port1.close()), options, template);
}
