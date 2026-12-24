import { spawn } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, readdirSync, writeFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import type { ImageConfig, Progress } from '../api.ts';
import { LinuxError } from '../error.ts';
import { imageSource, ImageStore, openDisk } from '../host/images-node.ts';
import { nodeHost } from '../host/node.ts';
import { PAGE_FILES, pageDirectory, serveWeb } from '../host/web-node.ts';
import { configOf } from '../image/build.ts';
import { emptyConfig } from '../image/config.ts';
import type { PageConfig } from '../web/config.ts';
import { exportDisk } from './images.ts';
import { Options, parsePublish, UsageError } from './options.ts';
import type { OptionSpec } from './options.ts';
import { checkPlatform, initOf, machineOptions, programOf, RUN_OPTIONS } from './run.ts';
import { progressLine } from './terminal.ts';

const SAME = ['publish', 'env', 'env-file', 'workdir', 'user', 'entrypoint', 'disk-size', 'memory', 'hostname', 'host-access', 'no-network', 'init', 'pull', 'quiet', 'platform'];

export const WEB_OPTIONS: OptionSpec[] = [
  { name: 'port', value: 'PORT', help: 'port of the page (default 8080, or another one that is free)' },
  { name: 'listen', value: 'ADDRESS', help: 'who can reach it (default 127.0.0.1, only this computer)' },
  { name: 'no-open', help: 'only print the address, do not open a browser' },
  { name: 'origin', value: 'ORIGIN', many: true, help: 'let pages of another site use this server, like http://localhost:5173' },
  { name: 'secret', value: 'TEXT', help: 'use this in the address, so that it stays the same' },
  { name: 'output', short: 'o', value: 'DIRECTORY', help: 'write a site that any web server can host, with the image in it' },
  { name: 'disk', value: 'NAME', help: 'keep all changes in the browser, under this name' },
  ...RUN_OPTIONS.filter((s) => SAME.includes(s.name)),
];

interface Source {
  title: string;
  config: ImageConfig;
  /** Digest of an image in the store, or the path of a disk. */
  digest: string | null;
  path: string | null;
}
async function find(store: ImageStore, image: string, newer: boolean, onProgress: (p: Progress) => void): Promise<Source> {
  const source = imageSource(image);
  if (source.kind === 'disk') {
    const disk = openDisk(source.path, true);
    try {
      return { title: basename(source.path), config: configOf(nodeHost(), disk) ?? emptyConfig(), digest: null, path: source.path };
    } finally {
      disk.close();
    }
  }
  if (source.kind === 'archive') {
    const { digest, config } = await store.fromArchive(source.path, onProgress);
    return { title: basename(source.path), config, digest, path: null };
  }
  const { digest, config } = await (newer ? store.pull(source.name, onProgress) : store.get(source.name, onProgress));
  return { title: image, config, digest, path: null };
}

export async function web(args: string[]): Promise<number> {
  const o = new Options(WEB_OPTIONS, args, true);
  checkPlatform(o);
  const [image = 'alpine'] = o.rest;
  const files = pageDirectory();
  const store = new ImageStore();
  const port = o.get('port');
  if (port !== undefined && !(Number(port) >= 0 && Number(port) < 65536)) throw new UsageError(`there is no port ${port}`);
  const secret = o.get('secret');
  if (secret !== undefined && !/^[\w-]{8,}$/.test(secret)) throw new UsageError('a secret has at least 8 letters and digits');
  const line = progressLine(image, o.has('quiet'));
  const source = await find(store, image, o.has('pull'), line.update).finally(line.end);
  const command = programOf(o, source.config);
  const init = initOf(o, source.config);
  const { network, ...options } = machineOptions(o);
  const page: PageConfig = {
    ...options, title: source.title, disk: o.get('disk'), cwd: o.get('workdir'), user: o.get('user'), init: init ?? undefined,
    command: init === null ? command : undefined,
  };
  const ports = o.all('publish').map(parsePublish);
  const output = o.get('output');
  if (output !== undefined) {
    if (ports.length > 0) throw new UsageError('a site without a server of its own cannot open ports');
    return writeSite(files, output, source, store, page);
  }
  // A page has to ask its server for the network. Without one it asks for nothing.
  const server = await serveWeb({
    files, store, address: o.get('listen') ?? '127.0.0.1', port: port === undefined ? null : Number(port), secret, origins: o.all('origin').map((x) => new URL(x).origin),
    given: source.path, loopback: o.has('host-access'),
    page: { ...page, network, ports, server: './', image: `./disks/${source.digest?.replace(/^sha256:/, '') ?? 'given'}` },
  });
  process.stdout.write(`${source.title} is at ${server.url}\n`);
  if (!o.has('no-open') && process.stdout.isTTY) openBrowser(server.url);
  await new Promise<void>((done) => {
    for (const s of ['SIGINT', 'SIGTERM', 'SIGHUP'] as const) process.once(s, () => done());
  });
  server.close();
  return 0;
}

function openBrowser(url: string): void {
  const [command, ...args] = process.platform === 'darwin' ? ['open', url] : process.platform === 'win32' ? ['cmd', '/c', 'start', '', url] : ['xdg-open', url];
  const p = spawn(command!, args, { stdio: 'ignore', detached: true });
  // The address is on the screen anyway.
  p.on('error', () => {});
  p.unref();
}

/** Everything that a static web server needs. */
async function writeSite(files: string, directory: string, source: Source, store: ImageStore, page: PageConfig): Promise<number> {
  if (existsSync(directory) && readdirSync(directory).length > 0 && !existsSync(join(directory, 'worker.js'))) {
    throw new LinuxError('EEXIST', `${directory} has other files in it, give a new directory`);
  }
  mkdirSync(directory, { recursive: true });
  for (const f of PAGE_FILES) copyFileSync(files + f, join(directory, f));
  for (const f of ['LICENSE', 'NOTICE']) if (existsSync(`${files}../../${f}`)) copyFileSync(`${files}../../${f}`, join(directory, `${f}.txt`));
  const disk = `${source.title.replace(/.*\//, '').replace(/[^\w.-]+/g, '-').replace(/\.(disk|img|tar|tgz|tar\.\w+)$/, '')}.disk`;
  await exportDisk(source.path === null ? { digest: source.digest! } : { path: source.path }, store, join(directory, disk));
  writeFileSync(join(directory, 'config.json'), `${JSON.stringify({ ...page, network: false, image: `./${disk}` } satisfies PageConfig, null, 2)}\n`);
  process.stdout.write(`${directory} is ready. Try it with: npx serve ${directory}\n`);
  return 0;
}
