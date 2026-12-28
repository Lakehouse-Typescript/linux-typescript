import { cliName } from '../cli-name.ts';
import { readFileSync } from 'node:fs';
import type { BootOptions, End, ImageConfig, Linux, Progress } from '../api.ts';
import { LinuxError } from '../error.ts';
import { imageSource, ImageStore } from '../host/images-node.ts';
import { isInit } from '../machine/root.ts';
import { boot } from '../node.ts';
import type { NodeBootOptions } from '../node.ts';
import { Options, parsePublish, parseSize, parseVolume, UsageError } from './options.ts';
import type { OptionSpec } from './options.ts';
import { flushed, isTerminal, progressLine, rawKeys, windowSize, write } from './terminal.ts';

export const RUN_OPTIONS: OptionSpec[] = [
  { name: 'publish', short: 'p', value: 'HOST:GUEST', many: true, help: 'open a port of the machine on this computer, like 8080:80 or 5353:53/udp' },
  { name: 'volume', short: 'v', value: 'HOST:GUEST[:ro]', many: true, help: 'share a file or directory, like ./site:/www' },
  { name: 'env', short: 'e', value: 'NAME[=VALUE]', many: true, help: 'set an environment variable, or pass on the one from here' },
  { name: 'env-file', value: 'FILE', many: true, help: 'read environment variables from a file' },
  { name: 'workdir', short: 'w', value: 'PATH', help: 'where the program starts' },
  { name: 'user', short: 'u', value: 'USER[:GROUP]', help: 'who runs it' },
  { name: 'entrypoint', value: 'PROGRAM', help: 'run this instead of the program of the image' },
  { name: 'disk', value: 'FILE', help: 'keep all changes in this disk image, made from IMAGE at the first run' },
  { name: 'disk-size', value: 'SIZE', help: 'size of a new disk image (default 16g, takes only the room it needs)' },
  { name: 'memory', short: 'm', value: 'SIZE', help: 'memory of the machine (default 512m)' },
  { name: 'hostname', value: 'NAME', help: 'name of the machine (default linux-ts)' },
  { name: 'host-access', help: 'let programs reach services on this computer, as 10.0.2.2' },
  { name: 'no-network', help: 'a machine without a network' },
  { name: 'init', help: 'run the program as process 1 on the console of the machine' },
  { name: 'tty', short: 't', help: 'give the program a terminal (automatic when run from one)' },
  { name: 'no-tty', short: 'T', help: 'use plain pipes, also in a terminal' },
  { name: 'pull', help: 'look for a newer image first' },
  { name: 'log', help: 'show messages of the kernel' },
  { name: 'quiet', short: 'q', help: 'no progress of downloads' },
  { name: 'interactive', short: 'i', help: '', hidden: true },
  { name: 'rm', help: '', hidden: true },
  { name: 'platform', value: 'PLATFORM', help: '', hidden: true },
];

export function environment(o: Options): Record<string, string> {
  const out: Record<string, string> = {};
  const add = (text: string): void => {
    const equals = text.indexOf('=');
    const name = equals < 0 ? text : text.slice(0, equals);
    if (name === '') throw new UsageError(`"${text}" is no environment variable, use NAME=VALUE`);
    const value = equals < 0 ? process.env[name] : text.slice(equals + 1);
    if (value !== undefined) out[name] = value;
  };
  for (const file of o.all('env-file')) for (const line of readFileSync(file, 'utf8').split(/\r?\n/)) if (line.trim() !== '' && !line.startsWith('#')) add(line);
  o.all('env').forEach(add);
  return out;
}

export function checkPlatform(o: Options): void {
  const platform = o.get('platform');
  if (platform !== undefined && platform !== 'linux/riscv64') throw new UsageError(`programs run on linux/riscv64, not on ${platform}`);
}
const optional = <T>(text: string | undefined, fn: (text: string) => T): T | undefined => (text === undefined ? undefined : fn(text));
/** In bytes unless there is a unit, as elsewhere. */
function memorySize(text: string): number {
  const mb = Math.floor(parseSize(text, 1) / 2 ** 20);
  if (mb < 4 || mb > 4096) throw new UsageError(`--memory takes 4m to 4g, and not ${text}${/^\d+$/.test(text) ? ' bytes' : ''}`);
  return mb;
}
/** Those options of a machine that are the same in Node and on a page. */
export const machineOptions = (o: Options): Pick<BootOptions, 'diskSize' | 'memory' | 'hostname' | 'env' | 'network'> => ({
  diskSize: optional(o.get('disk-size'), (s) => parseSize(s, 1)),
  memory: optional(o.get('memory'), memorySize),
  hostname: o.get('hostname'),
  env: environment(o),
  network: o.has('no-network') ? false : { loopback: o.has('host-access') },
});

async function bootOptions(o: Options, image: string | undefined, onProgress: (p: Progress) => void): Promise<BootOptions> {
  checkPlatform(o);
  if (o.has('pull') && image !== undefined && imageSource(image).kind === 'name') await new ImageStore().pull(image, onProgress);
  return {
    ...machineOptions(o), image, disk: o.get('disk'), mounts: o.all('volume').map(parseVolume), onProgress,
    onLog: o.has('log') ? (text) => process.stderr.write(`${text}\n`) : undefined,
  };
}

/** What to run in an image with this config: the entry point and command of the image, or what the command line has instead. */
export function programOf(o: Options, config: ImageConfig): string[] {
  const command = o.rest.slice(1);
  const entrypoint = o.get('entrypoint');
  return entrypoint !== undefined ? [entrypoint, ...command] : [...config.entrypoint, ...(command.length > 0 ? command : config.command)];
}
/** The program that has to be process 1, if there is one. */
export function initOf(o: Options, config: ImageConfig): string[] | 'auto' | null {
  const argv = programOf(o, config);
  return argv.length === 0 ? 'auto' : o.has('init') || isInit(argv) ? argv : null;
}

export async function run(args: string[]): Promise<number> {
  const o = new Options(RUN_OPTIONS, args, true);
  const [image] = o.rest;
  if (image === undefined && !o.has('disk')) throw new UsageError(`which image? Try: ${cliName} run alpine`);
  if (o.has('tty') && !isTerminal()) throw new UsageError('there is no terminal here that the program could use');
  const ports = o.all('publish').map(parsePublish);
  const line = progressLine(image ?? '', o.has('quiet'));
  const options: NodeBootOptions = { ...(await bootOptions(o, image, line.update)), init: (config) => initOf(o, config) };
  for (;;) {
    const linux = await boot(options).finally(line.end);
    try {
      for (const p of ports) {
        const f = await linux.forward(p);
        if (p.host === 0) process.stderr.write(`port ${p.guest} is http://${p.address}:${f.port}\n`);
      }
      if (!linux.init) {
        const argv = programOf(o, linux.config);
        return await attached(linux, argv.length > 0 ? argv : ['/bin/sh'], { cwd: o.get('workdir'), user: o.get('user') }, isTerminal() && !o.has('no-tty'));
      }
      const end = await onConsole(linux);
      if (end.reason === 'panic') throw new LinuxError('PANIC', end.message);
      // A disk remembers what was done before the restart.
      if (end.reason !== 'restart' || !o.has('disk')) {
        process.stdin.destroy();
        return end.exitCode;
      }
    } finally {
      await linux.shutdown({ timeout: 0 });
    }
  }
}

/** Run one program with the input and output of this command. The machine ends with it. */
async function attached(linux: Linux, argv: string[], options: { cwd?: string; user?: string }, tty: boolean): Promise<number> {
  const { stdin, stdout, stderr } = process;
  const term = process.env['TERM'];
  const p = linux.spawn(argv, { ...options, tty: tty && windowSize(), env: tty && term ? { TERM: term } : {} });
  let back = (): void => {};
  let escaped = false;
  const end = (): void => {
    escaped = true;
    p.kill('SIGKILL');
  };
  // Whoever reads our output is gone.
  let broken = false;
  for (const s of [stdout, stderr]) {
    s.on('error', () => {
      broken = true;
      p.kill('SIGPIPE');
    });
  }
  const writer = p.stdin.getWriter();
  writer.closed.catch(() => {});
  if (tty) {
    back = rawKeys((b) => void writer.write(b).catch(() => {}), end);
    stdout.on('resize', () => p.resize(windowSize()));
  } else {
    const feed = async (): Promise<void> => {
      for await (const chunk of stdin) await writer.write(chunk as Uint8Array);
      await writer.close();
    };
    feed().catch(() => {});
  }
  let interrupts = 0;
  const passOn = (signal: NodeJS.Signals): void => {
    if (signal === 'SIGINT' && ++interrupts >= 3) end();
    else p.kill(signal);
  };
  for (const s of ['SIGINT', 'SIGTERM', 'SIGHUP', 'SIGQUIT'] as const) process.on(s, passOn);
  const copy = async (from: ReadableStream<Uint8Array>, to: NodeJS.WriteStream): Promise<void> => {
    for await (const chunk of from as unknown as AsyncIterable<Uint8Array>) await write(to, chunk);
  };
  const outputs = [copy(p.stdout, stdout), copy(p.stderr, stderr)];
  try {
    const { exitCode } = await p.done;
    // Programs that stay behind may hold the output open, but nobody waits for them.
    try {
      await linux.shutdown({ timeout: 0 });
    } finally {
      await Promise.all(outputs);
      await Promise.all([flushed(stdout), flushed(stderr)]);
    }
    return broken ? 141 : escaped && tty ? 130 : exitCode;
  } finally {
    back();
    stdin.destroy();
  }
}

/** An init system runs everything. This is the console of the machine. */
async function onConsole(linux: Linux): Promise<End> {
  const { stdin, stdout } = process;
  const { console: c } = linux;
  const resize = (): void => c.resize(windowSize());
  resize();
  stdout.on('resize', resize);
  const type = (b: Buffer): void => c.write(new Uint8Array(b));
  let back = (): void => void stdin.off('data', type).pause();
  // The final shutdown in run reports a disk error after the console drains.
  const stop = (): void => void linux.shutdown({ timeout: 10000 }).catch(() => {});
  if (stdin.isTTY) back = rawKeys((b) => c.write(b), stop);
  else stdin.on('data', type).resume();
  const signals = ['SIGINT', 'SIGTERM', 'SIGHUP'] as const;
  for (const s of signals) process.on(s, stop);
  try {
    for await (const chunk of c.output as unknown as AsyncIterable<Uint8Array>) await write(stdout, chunk);
    await flushed(stdout);
    return await linux.ended;
  } finally {
    back();
    stdout.off('resize', resize);
    for (const s of signals) process.off(s, stop);
  }
}
