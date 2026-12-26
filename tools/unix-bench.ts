/** Run with node tools/unix-bench.ts. Measure receives with a full Unix socket queue. */
import { KernelBuf } from '../src/kernel/iobuf.ts';
import { SOCK_DGRAM, SOCK_STREAM } from '../src/net/constants.ts';
import { UnixSocket } from '../src/net/unix.ts';
import { World } from '../test/net/support/program.ts';

function bench(count: number, type: number, query: boolean): void {
  const { task } = new World().program();
  const [writer, reader] = UnixSocket.pair(task, task.netns, type);
  writer.sendBuffer = count * 1024;
  const buf = new KernelBuf(new Uint8Array(1));
  const runs = Math.max(1, 16384 / count);
  function run(): number {
    let elapsed = 0;
    for (let r = 0; r < runs; r++) {
      for (let i = 0; i < count; i++) {
        buf.pos = 0;
        buf.bytes[0] = i & 255;
        if (writer.write(task, buf, 0, true) !== 1) throw new Error('short write');
      }
      const start = performance.now();
      for (let i = 0; i < count; i++) {
        if (query) {
          reader.ioctl(task, 0x541b, 64);
          if (task.mem.readU32(64) !== count - i) throw new Error('wrong byte count');
        }
        buf.pos = 0;
        if (reader.read(task, buf, 0, true) !== 1 || buf.bytes[0] !== (i & 255)) throw new Error('out of order');
      }
      elapsed += performance.now() - start;
      if (reader.queued[0] || writer.queued[1] || reader.queue.length) throw new Error('queue not empty');
    }
    return elapsed;
  }
  run();
  run();
  const times = Array.from({ length: 7 }, run).sort((a, b) => a - b);
  const kind = type === SOCK_STREAM ? 'stream' : 'datagram';
  console.log(`${runs} x ${count} ${kind}, ${query ? 'FIONREAD + ' : ''}read: median ${times[3]!.toFixed(3)} ms`);
  writer.drop();
  reader.drop();
}

for (const count of [128, 4096, 32768]) {
  bench(count, SOCK_STREAM, false);
  bench(count, SOCK_DGRAM, false);
  if (count <= 4096) bench(count, SOCK_STREAM, true);
}
