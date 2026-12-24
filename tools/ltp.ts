/**
 * Run programs of the Linux Test Project, each in a kernel of its own:
 *
 *   node tools/ltp.ts [-j jobs] [-o results.json] [-t seconds] [-d MB] [-b MB] [-s MB] [-f lists] [-v] BASE.tar BUILD INSTALLED [test ...]
 *   node tools/ltp.ts -one test BASE.tar BUILD INSTALLED      (output as it comes)
 *
 * BASE is a root filesystem with the shared libraries the tests need (several archives with commas between), BUILD a
 * built source tree, INSTALLED the same after `make install`. Tests are names
 * from runtest/syscalls (or the lists named with -f, commas between), or all of them. With -d, /tmp is an ext4 disk of that
 * size, for the tests that want a filesystem on a device. With -b there is another disk for the tests that format one,
 * and with -s one for swap.
 */
import { fork } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { gunzipSync } from 'node:zlib';
import { MemoryDisk } from '../src/fs/block.ts';
import { formatExt4 } from '../src/fs/ext4/index.ts';
import { nodeHost } from '../src/host/node.ts';
import { packTar, unpackTar } from '../src/image/tar.ts';
import type { TarFile } from '../src/image/tar.ts';
import { createKernel, memoryRoot, startInit } from '../src/kernel/boot.ts';
import type { Host } from '../src/kernel/kernel.ts';

interface Result {
  code: number;
  seconds: number;
  output: string;
}

const args = process.argv.slice(2);
const options: Record<string, string> = { j: '3', o: '', t: '60', d: '0', b: '0', s: '0', f: 'syscalls' };
let verbose = false;
while (args[0]?.startsWith('-')) {
  const a = args.shift()!.slice(1);
  if (a === 'v') verbose = true;
  else options[a] = args.shift()!;
}
const live = options.one !== undefined;
let images: Uint8Array[] | null = null;
const [base, build, installed, ...names] = args as [string, string, string, ...string[]];
const tests = new Map<string, string>();
for (const list of options.f!.split(',')) {
  for (const line of readFileSync(join(build, 'runtest', list), 'utf8').split('\n')) {
    const m = /^([^#\s]\S*)\s+(.+)$/.exec(line.trim());
    if (m) tests.set(m[1]!, m[2]!);
  }
}

const bin = join(installed, 'opt/ltp/testcases/bin');
/** Directories with test programs, and the files in and below each. */
let families: Set<string>[] | null = null;
function findFamilies(): Set<string>[] {
  const out: Set<string>[] = [];
  const list = (dir: string): string[] => {
    const all = readdirSync(dir, { withFileTypes: true });
    const files = all.filter((e) => !e.isDirectory()).map((e) => e.name);
    const below = all.filter((e) => e.isDirectory()).flatMap((e) => list(join(dir, e.name)));
    const own = [...files, ...below].filter((f) => existsSync(join(bin, f)));
    // A directory for many kinds of tests is no family.
    if (own.length > 0 && own.length < 150) out.push(new Set(own));
    return own;
  };
  list(join(build, 'testcases'));
  return out;
}

/** Test programs live in one directory with the helpers they start. */
function filesFor(command: string): TarFile[] {
  const programs = command.split(/[\s;&|()"']+/).filter((w) => /[^.]/.test(w) && existsSync(join(bin, w)));
  const found = new Set<string>(programs);
  for (const f of (families ??= findFamilies())) if (programs.some((p) => f.has(p))) for (const x of f) found.add(x);
  // Shell tests share a library with helper programs.
  if (programs.some((p) => p.endsWith('.sh'))) for (const f of readdirSync(bin)) if (/^tst_|_lib\.sh$|^(ns|cgroup)_|^(test|daemonlib|cmdlib|ipc.*)\.sh$/.test(f)) found.add(f);
  const files = [...found].filter((f) => existsSync(join(bin, f))).map((f) => ({ name: `opt/ltp/testcases/bin/${f}`, data: new Uint8Array(readFileSync(join(bin, f))), mode: 0o755 }));
  const data = join(installed, 'opt/ltp/testcases/data');
  for (const program of programs.map((p) => p.replace(/\.sh$/, ''))) {
    if (!existsSync(join(data, program))) continue;
    for (const e of readdirSync(join(data, program), { recursive: true, withFileTypes: true })) {
      const path = join(e.parentPath, e.name);
      if (e.isFile()) files.push({ name: `opt/ltp/testcases/data/${path.slice(data.length + 1)}`, data: new Uint8Array(readFileSync(path)), mode: 0o755 });
    }
  }
  return files;
}

/** As if the computer had been started a while ago, which tests of clocks ask for. */
function upFor(ms: number, host: Host): Host {
  let started = false;
  const steady = (): number => {
    const now = host.steady();
    if (started) return now;
    started = true;
    return now - ms;
  };
  return { ...host, steady, epoch: () => host.epoch() - ms };
}

/** Run one test in a new kernel and answer with its exit code. */
function runOne(name: string): Promise<{ code: number; output: string }> {
  const command = tests.get(name)!;
  const decoder = new TextDecoder('latin1');
  let output = '';
  const kernel = createKernel({
    host: upFor(1e6, nodeHost((line) => void (output += `[kernel] ${line}\n`), true)),
    logLevel: verbose ? 7 : 4, memoryMB: 1024,
    console: {
      output: (b) => {
        if (output.length < 200000) output += decoder.decode(b.slice());
        if (live) process.stdout.write(b.slice());
      },
      size: { rows: 24, cols: 200, xpixel: 0, ypixel: 0 },
    },
  });
  const root = memoryRoot(kernel);
  for (const archive of (images ??= base.split(',').map((f) => (f.endsWith('gz') ? gunzipSync(readFileSync(f)) : new Uint8Array(readFileSync(f)))))) unpackTar(archive, root.root);
  unpackTar(packTar(filesFor(command)), root.root);
  const disk = Number(options.d) * 2 ** 20;
  if (disk > 0) {
    const vda = new MemoryDisk('vda', disk);
    formatExt4(vda);
    kernel.devices.addDisk(vda);
  }
  const big = Number(options.b) * 2 ** 20;
  if (big > 0) kernel.devices.addDisk(new MemoryDisk('vdb', big));
  const swap = Number(options.s) * 2 ** 20;
  if (swap > 0) kernel.devices.addDisk(new MemoryDisk('vdc', swap));
  const script = `mkdir -p /tmp /dev/shm; mount --make-rshared /;${disk > 0 ? ' mount -t ext4 /dev/vda /tmp; chmod 1777 /tmp;' : ''}${swap > 0 ? ' mkswap /dev/vdc >/dev/null; swapon /dev/vdc;' : ''} printf '#!/bin/sh\\necho vm-other\\n' > /usr/bin/systemd-detect-virt; chmod 755 /usr/bin/systemd-detect-virt; cd /tmp; ulimit -c 0; ip link set lo up; ${command}; exit $?`;
  const env = ['PATH=/opt/ltp/testcases/bin:/usr/sbin:/usr/bin:/sbin:/bin', 'LTPROOT=/opt/ltp', 'TMPDIR=/tmp', 'HOME=/root', 'LTP_COLORIZE_OUTPUT=0', 'LTP_TIMEOUT_MUL=1', 'LTP_RUNTIME_MUL=0.05', ...(big > 0 ? ['LTP_BIG_DEV=/dev/vdb', 'LTP_BIG_DEV_FS_TYPE=ext4'] : [])];
  return new Promise((done) => {
    const end = (code: number): void => {
      kernel.halt();
      done({ code, output: output.replace(/\r/g, '') });
    };
    kernel.processes.onInitExit = (status) => end(status & 0x7f ? 128 + (status & 0x7f) : status >> 8);
    kernel.onPowerOff = () => end(0);
    kernel.onPanic = () => end(255);
    startInit(kernel, root, { argv: ['/bin/sh', '-c', script], env });
  });
}

/** One process runs many tests, which saves loading everything each time. A test that hangs costs a process. */
class Worker {
  private child: ChildProcess | null = null;
  private stderr = '';
  run(name: string): Promise<{ code: number; output: string }> {
    const child = (this.child ??= this.spawn());
    this.stderr = '';
    return new Promise((done) => {
      const finish = (r: { code: number; output: string }, keep: boolean): void => {
        clearTimeout(timer);
        child.removeAllListeners('message').removeAllListeners('exit');
        if (!keep) {
          child.kill('SIGKILL');
          this.child = null;
        }
        done(r);
      };
      const timer = setTimeout(() => finish({ code: -1, output: this.stderr }, false), Number(options.t) * 1000);
      child.once('message', (m) => finish(m as { code: number; output: string }, true));
      child.once('exit', () => finish({ code: 254, output: this.stderr }, false));
      child.send(name);
    });
  }
  private spawn(): ChildProcess {
    const child = fork(import.meta.filename, [...(verbose ? ['-v'] : []), '-d', options.d!, '-b', options.b!, '-s', options.s!, '-f', options.f!, '-serve', '1', base, build, installed], { stdio: ['ignore', 'pipe', 'pipe', 'ipc'], execArgv: ['--max-old-space-size=3000'] });
    for (const s of [child.stdout!, child.stderr!]) s.on('data', (b: Buffer) => void (this.stderr = (this.stderr + b.toString('latin1')).slice(-100000)));
    return child;
  }
  stop(): void {
    this.child?.kill('SIGKILL');
  }
}

async function runAll(): Promise<void> {
  const queue = names.length > 0 ? [...names] : [...tests.keys()];
  const alone = queue.length === 1;
  const results: Record<string, Result> = {};
  const next = async (): Promise<void> => {
    const worker = new Worker();
    for (let name = queue.shift(); name; name = queue.shift()) {
      const began = Date.now();
      const r = await worker.run(name);
      results[name] = { ...r, seconds: (Date.now() - began) / 1000 };
      const word = r.code === 0 ? 'pass' : r.code === 32 ? 'conf' : r.code === -1 ? 'time' : 'FAIL';
      if (names.length > 0 || r.code !== 0) process.stdout.write(`${word} ${name} ${r.code} ${results[name].seconds.toFixed(1)}s\n`);
      if (alone) process.stdout.write(r.output);
      if (options.o) writeFileSync(options.o, JSON.stringify(results, null, 1));
    }
    worker.stop();
  };
  await Promise.all(Array.from({ length: Math.min(Number(options.j), queue.length) }, next));
  const count = (test: (c: number) => boolean): number => Object.values(results).filter((r) => test(r.code)).length;
  process.stdout.write(`${count((c) => c === 0)} passed, ${count((c) => c === 32)} not applicable, ${count((c) => c !== 0 && c !== 32)} failed\n`);
}

if (options.serve) process.on('message', (name: string) => void runOne(name).then((r) => process.send!(r)));
else if (options.one) process.exit((await runOne(options.one)).code);
else await runAll();
