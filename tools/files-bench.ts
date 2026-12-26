/** Run with node tools/files-bench.ts. Times the descriptor table without starting a guest. */
import { O_RDWR } from '../src/fs/vfs.ts';
import { nodeHost } from '../src/host/node.ts';
import { createKernel } from '../src/kernel/boot.ts';
import { EventFile } from '../src/kernel/eventfd.ts';
import { FdTable } from '../src/kernel/files.ts';

const kernel = createKernel({ host: nodeHost(), memoryMB: 64, interpretOnly: true });
const file = new EventFile(kernel, 0, false, O_RDWR);

function median(work: () => void): string {
  function time(n: number): number {
    const start = performance.now();
    for (let i = 0; i < n; i++) work();
    return (performance.now() - start) * 1000;
  }
  let n = 1;
  while (time(n) < 35000) n *= 2;
  const times = Array.from({ length: 7 }, () => time(n)).sort((a, b) => a - b);
  return (times[3]! / n).toFixed(3);
}

for (const [count, top] of [[4, 3], [4096, 4095], [4, 4095], [4, (1 << 20) - 1]] as const) {
  const files = new FdTable();
  for (let i = 0; i < count - 1; i++) files.place(i, file.hold(), false);
  files.place(top, file.hold(), true);
  const copy = median(() => files.copy().drop());
  const list = median(() => {
    let n = 0;
    for (const [fd] of files) {
      if (fd !== (n === count - 1 ? top : n)) throw new Error('wrong descriptor');
      n++;
    }
    if (n !== count) throw new Error('wrong count');
  });
  const range = median(() => files.closeRange(3, top, true));
  if (files.closing.length !== count - 3) throw new Error('wrong close-on-exec flags');
  files.drop();
  if (file.useCount !== 1) throw new Error('unbalanced references');
  console.log(`${count} open, last ${top}, median µs: copy + drop ${copy}, list ${list}, mark range ${range}`);
}
file.drop();
