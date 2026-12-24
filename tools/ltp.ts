/**
 * Run programs of the Linux Test Project, each in a kernel of its own:
 *
 *   node tools/ltp.ts [-j jobs] [-o results.json] [-t seconds] [-v] BASE.tar BUILD INSTALLED [test ...]
 *
 * BASE is a root filesystem with the shared libraries the tests need (several archives with commas between), BUILD a
 * built source tree, INSTALLED the same after `make install`. Tests are names
 * from runtest/syscalls, or all of them.
 */
import { spawn } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { gunzipSync } from 'node:zlib';
import { nodeHost } from '../src/host/node.ts';
import { packTar, unpackTar } from '../src/image/tar.ts';
import type { TarFile } from '../src/image/tar.ts';
import { createKernel, memoryRoot, startInit } from '../src/kernel/boot.ts';

interface Result {
  code: number;
  seconds: number;
  output: string;
}

const args = process.argv.slice(2);
const options: Record<string, string> = { j: '3', o: '', t: '60' };
let verbose = false;
while (args[0]?.startsWith('-')) {
  const a = args.shift()!.slice(1);
  if (a === 'v') verbose = true;
  else options[a] = args.shift()!;
}
const one = options.one;
const [base, build, installed, ...names] = args as [string, string, string, ...string[]];
const tests = new Map<string, string>();
for (const line of readFileSync(join(build, 'runtest/syscalls'), 'utf8').split('\n')) {
  const m = /^([^#\s]\S*)\s+(.+)$/.exec(line.trim());
  if (m) tests.set(m[1]!, m[2]!);
}

/** Test programs live in one directory with the helpers they start. */
function filesFor(program: string): TarFile[] {
  const top = join(build, 'testcases/kernel/syscalls');
  const bin = join(installed, 'opt/ltp/testcases/bin');
  const found = new Set<string>();
  const list = (dir: string): string[] => readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? list(join(dir, e.name)) : [e.name]));
  for (const dir of readdirSync(top)) {
    if (!statSync(join(top, dir)).isDirectory()) continue;
    const inside = list(join(top, dir));
    if (inside.includes(program)) for (const f of inside) if (existsSync(join(bin, f))) found.add(f);
  }
  found.add(program);
  const files = [...found].filter((f) => existsSync(join(bin, f))).map((f) => ({ name: `opt/ltp/testcases/bin/${f}`, data: new Uint8Array(readFileSync(join(bin, f))), mode: 0o755 }));
  const data = join(installed, 'opt/ltp/testcases/data');
  if (existsSync(join(data, program))) {
    for (const f of readdirSync(join(data, program))) files.push({ name: `opt/ltp/testcases/data/${program}/${f}`, data: new Uint8Array(readFileSync(join(data, program, f))), mode: 0o755 });
  }
  return files;
}

function runOne(name: string): void {
  const command = tests.get(name)!;
  const kernel = createKernel({
    host: nodeHost((line) => process.stderr.write(`[kernel] ${line}\n`)),
    logLevel: verbose ? 7 : 4, memoryMB: 1024,
    console: { output: (b) => void process.stdout.write(b.slice()), size: { rows: 24, cols: 200, xpixel: 0, ypixel: 0 } },
  });
  const root = memoryRoot(kernel);
  for (const name of base.split(',')) unpackTar(name.endsWith('gz') ? gunzipSync(readFileSync(name)) : new Uint8Array(readFileSync(name)), root.root);
  unpackTar(packTar(filesFor(command.split(/\s/)[0]!)), root.root);
  kernel.processes.onInitExit = (status) => {
    kernel.halt();
    process.exit(status & 0x7f ? 128 + (status & 0x7f) : status >> 8);
  };
  kernel.onPowerOff = () => process.exit(0);
  kernel.onPanic = () => process.exit(255);
  const script = `mkdir -p /tmp /dev/shm; cd /tmp; ulimit -c 0; ${command}; exit $?`;
  const env = ['PATH=/opt/ltp/testcases/bin:/usr/sbin:/usr/bin:/sbin:/bin', 'LTPROOT=/opt/ltp', 'TMPDIR=/tmp', 'HOME=/root', 'LTP_COLORIZE_OUTPUT=0', 'LTP_TIMEOUT_MUL=1'];
  startInit(kernel, root, { argv: ['/bin/sh', '-c', script], env });
}

async function runAll(): Promise<void> {
  const queue = names.length > 0 ? names : [...tests.keys()];
  const results: Record<string, Result> = {};
  const next = async (): Promise<void> => {
    for (let name = queue.shift(); name; name = queue.shift()) {
      const began = Date.now();
      const child = spawn(process.execPath, [import.meta.filename, ...(verbose ? ['-v'] : []), '-one', name, base, build, installed], { stdio: ['ignore', 'pipe', 'pipe'] });
      let output = '';
      const take = (b: Buffer): void => {
        if (output.length < 200000) output += b.toString('latin1');
      };
      child.stdout.on('data', take);
      child.stderr.on('data', take);
      const timer = setTimeout(() => child.kill('SIGKILL'), Number(options.t) * 1000);
      const code = await new Promise<number>((done) => child.on('close', (c, signal) => done(signal ? -1 : (c ?? -1))));
      clearTimeout(timer);
      results[name] = { code, seconds: (Date.now() - began) / 1000, output: output.replace(/\r/g, '') };
      const word = code === 0 ? 'pass' : code === 32 ? 'conf' : code === -1 ? 'time' : 'FAIL';
      if (names.length > 0 || code !== 0) process.stdout.write(`${word} ${name} ${code} ${results[name].seconds.toFixed(1)}s\n`);
      if (names.length === 1) process.stdout.write(results[name].output);
      if (options.o) writeFileSync(options.o, JSON.stringify(results, null, 1));
    }
  };
  await Promise.all(Array.from({ length: Number(options.j) }, next));
  const count = (test: (c: number) => boolean): number => Object.values(results).filter((r) => test(r.code)).length;
  process.stdout.write(`${count((c) => c === 0)} passed, ${count((c) => c === 32)} not applicable, ${count((c) => c !== 0 && c !== 32)} failed\n`);
}

if (one) runOne(one);
else await runAll();
