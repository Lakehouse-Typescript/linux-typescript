/** Boot a root filesystem archive: node tools/boot.ts [-i] [-t] [-v] [-m MB] rootfs.tar.gz[,more.tar] program [arguments] */
import { readFileSync } from 'node:fs';
import { gunzipSync } from 'node:zlib';
import { nodeHost } from '../src/host/node.ts';
import { unpackTar } from '../src/image/tar.ts';
import { createKernel, memoryRoot, startInit } from '../src/kernel/boot.ts';
import { syscallName } from '../src/kernel/nr.ts';

const args = process.argv.slice(2);
let [interpretOnly, trace, logLevel, memoryMB, raw] = [false, false, 4, 512, false];
while (args[0]?.startsWith('-')) {
  const a = args.shift();
  if (a === '-i') interpretOnly = true;
  else if (a === '-t') trace = true;
  else if (a === '-v') logLevel = 7;
  else if (a === '-r') raw = true;
  else if (a === '-m') memoryMB = Number(args.shift());
}
const image = args.shift()!;
const kernel = createKernel({
  host: nodeHost((line) => process.stderr.write(`[kernel] ${line}\n`), true),
  interpretOnly, logLevel, memoryMB,
  console: { output: (b) => void process.stdout.write(b.slice()), size: { rows: process.stdout.rows ?? 24, cols: process.stdout.columns ?? 80, xpixel: 0, ypixel: 0 } },
});
if (trace) {
  kernel.tracer = (t, nr, result) => {
    const hex = (i: number): string => (t.x(i) > 0xffff ? `0x${t.x(i).toString(16)}` : String(t.x(i)));
    if (result === null) process.stderr.write(`${t.pid} ${syscallName(nr)}(${[10, 11, 12, 13, 14].map(hex).join(', ')})\n`);
    else process.stderr.write(`${t.pid} ${syscallName(nr)} = ${result}\n`);
  };
}
const root = memoryRoot(kernel);
for (const name of image.split(',')) {
  const file = readFileSync(name);
  unpackTar(name.endsWith('gz') ? gunzipSync(file) : file, root.root);
}
const tty = kernel.devices.console!;
if (raw && process.stdin.isTTY) process.stdin.setRawMode(true);
process.stdin.on('data', (b: Buffer) => {
  kernel.post(() => tty.input(new Uint8Array(b)));
});
process.stdin.on('end', () => kernel.post(() => tty.input(Uint8Array.of(4))));
process.stdin.unref?.();
const done = (code: number): never => process.exit(code);
kernel.processes.onInitExit = (status) => {
  kernel.halt();
  done(status & 0x7f ? 128 + (status & 0x7f) : status >> 8);
};
kernel.onPowerOff = () => done(0);
kernel.onPanic = () => done(255);
startInit(kernel, root, { argv: args });
