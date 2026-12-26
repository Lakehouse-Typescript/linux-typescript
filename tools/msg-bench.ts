/** Run with node tools/msg-bench.ts. Time a full send and receive cycle with one-byte payloads. */
import { PAGE_SIZE } from '../src/cpu/layout.ts';
import { nodeHost } from '../src/host/node.ts';
import { createKernel, memoryRoot, startInit } from '../src/kernel/boot.ts';
import { msgget, msgrcv, msgsnd } from '../src/kernel/ipc/msg.ts';
import { IPC_NOWAIT } from '../src/kernel/ipc/table.ts';
import { PROT_READ, PROT_WRITE } from '../src/mm/vma.ts';

const kernel = createKernel({ host: nodeHost(), memoryMB: 64, interpretOnly: true });
const t = startInit(kernel, memoryRoot(kernel), { mounts: false });
const at = 0x10000;
t.space!.map({ start: at, length: PAGE_SIZE, prot: PROT_READ | PROT_WRITE });
const id = msgget(t, 0, 0o600);

function cpuMs(): number {
  const { user, system } = process.threadCpuUsage?.() ?? process.cpuUsage();
  return (user + system) / 1000;
}

function bench(size: number, mode: 'fifo' | 'exact' | 'lowest'): void {
  const types = Array.from({ length: size }, (_, i) => BigInt(i % 127 + 1));
  const order = types.map((_, i) => i);
  if (mode === 'exact') order.sort((a, b) => Number(types[b]! - types[a]!));
  if (mode === 'lowest') order.sort((a, b) => Number(types[a]! - types[b]!));
  const runs = 16384 / size;
  function run(): number {
    const start = cpuMs();
    for (let n = 0; n < runs; n++) {
      for (let i = 0; i < size; i++) {
        t.mem.writeU64(at, types[i]!);
        t.mem.writeU8(at + 8, i & 255);
        if (msgsnd(t, id, at, 1, IPC_NOWAIT) !== 0) throw new Error('send failed');
      }
      for (const i of order) {
        const selector = mode === 'fifo' ? 0n : mode === 'exact' ? types[i]! : -127n;
        if (msgrcv(t, id, at, 1, selector, IPC_NOWAIT) !== 1) throw new Error('receive failed');
        if (t.mem.readBig(at) !== types[i] || t.mem.readU8(at + 8) !== (i & 255)) throw new Error('out of order');
      }
    }
    return cpuMs() - start;
  }
  run();
  const times = Array.from({ length: 7 }, run).sort((a, b) => a - b);
  console.log(`${runs} x ${size} messages, ${mode}: median CPU ${times[3]!.toFixed(3)} ms`);
}

for (const size of [8, 4096, 16384]) {
  bench(size, 'fifo');
  bench(size, 'exact');
  bench(size, 'lowest');
}
