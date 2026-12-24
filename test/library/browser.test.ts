/** The library and the terminal page in Chromium. Needs `playwright`, which is not a dependency of this project. */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import { createReadStream, existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import type { Server } from 'node:http';
import { createRequire } from 'node:module';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';
import { exportDisk } from '../../src/cli/images.ts';
import { serveWeb } from '../../src/host/web-node.ts';
import type { WebServer } from '../../src/host/web-node.ts';
import { boot, ImageStore } from '../../src/node.ts';
import { online } from './support.ts';

/** The little of Playwright that is used here. */
interface Page {
  goto(url: string): Promise<unknown>;
  evaluate<A, T>(fn: (arg: A) => T | Promise<T>, arg?: A): Promise<T>;
  waitForFunction(fn: (arg: string) => boolean, arg: string, options: { timeout: number }): Promise<unknown>;
  keyboard: { type(text: string): Promise<void>; press(key: string): Promise<void> };
  setViewportSize(size: { width: number; height: number }): Promise<void>;
  on(event: string, listener: (e: Error) => void): void;
}
interface Browser {
  newPage(): Promise<Page>;
  close(): Promise<void>;
}
let chromium: { launch(): Promise<Browser> } | null = null;
try {
  ({ chromium } = createRequire(import.meta.url)('playwright') as { chromium: NonNullable<typeof chromium> });
} catch {
  // Skipped below.
}
const root = fileURLToPath(new URL('../../', import.meta.url));
const options = { skip: !chromium ? 'Playwright is not installed' : !(await online()) && 'Docker Hub cannot be reached' };

const top = mkdtempSync(join(tmpdir(), 'linux-ts-test-'));
const servers: Server[] = [];
const children: ChildProcess[] = [];
let browser: Browser;
let web: WebServer;
let page: Page;
let settings: Record<string, string>;

/** Files of a directory, with nothing that a simple web server would not do. */
async function serveFiles(directory: string, extra: (path: string) => string | null = () => null): Promise<string> {
  const server = createServer((q, r) => {
    const path = q.url === '/' ? '/index.html' : q.url!;
    const text = extra(path);
    if (text !== null) return void r.end(text);
    if (!existsSync(directory + path)) return void r.writeHead(404).end();
    const type = { js: 'text/javascript', html: 'text/html', css: 'text/css' }[path.replace(/.*\./, '')] ?? 'application/octet-stream';
    r.writeHead(200, { 'content-type': type, 'content-length': statSync(directory + path).size });
    createReadStream(directory + path).pipe(r);
  });
  await new Promise<void>((done) => server.listen(0, '127.0.0.1', done));
  servers.push(server);
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}
const screen = (p: Page): Promise<string> => p.evaluate(() => [...document.querySelectorAll('.xterm-rows > div')].map((d) => d.textContent.trimEnd()).join('\n').trimEnd());
const waitFor = (p: Page, pattern: RegExp): Promise<unknown> =>
  p.waitForFunction((s) => new RegExp(s).test([...document.querySelectorAll('.xterm-rows > div')].map((d) => d.textContent.trimEnd()).join('\n').trimEnd()), pattern.source, { timeout: 20000 })
    .catch(async (e) => assert.fail(`${pattern} is not on the screen: ${await screen(p)}\n${(e as Error).message}`));

before(async () => {
  if (options.skip) return;
  const store = new ImageStore();
  const image = await store.get('alpine');
  await build({ entryPoints: { page: join(root, 'test/library/browser-page.ts'), worker: join(root, 'src/worker.ts') }, outdir: top, bundle: true, format: 'esm', logLevel: 'warning' });
  writeFileSync(join(top, 'index.html'), '<!doctype html><title>test</title><script type="module" src="page.js"></script>');
  const linux = await boot({ image: 'alpine', disk: join(top, 'large.img'), diskSize: 2 ** 28 });
  const { stdout: sum } = await linux.exec('head -c 40000000 /dev/urandom > /large; md5sum /large');
  writeFileSync(join(top, 'files.tar'), (await linux.exec('tar -C / -cf - bin etc lib usr', { encoding: 'bytes' })).stdout);
  await linux.shutdown();
  await exportDisk({ path: join(top, 'large.img') }, store, join(top, 'large.disk'));
  const site = await serveFiles(top, (path) => (path === '/echo' ? 'hello' : null));
  web = await serveWeb({ files: top, store, page: {}, given: join(top, 'large.disk'), address: '127.0.0.1', port: 0, origins: [site], loopback: true });
  settings = { server: web.url, echo: `${site.replace('127.0.0.1', '10.0.2.2')}/echo`, tar: '/files.tar', large: `${web.url}disks/given`, sum };
  assert.ok(image.size > 0);
  browser = await chromium!.launch();
  page = await browser.newPage();
  await page.goto(site);
});
after(async () => {
  await browser?.close();
  web?.close();
  for (const s of servers) s.close();
  for (const p of children) p.kill();
  rmSync(top, { recursive: true });
});

test('the library', options, async (t) => {
  const names = await page.evaluate(() => (window as unknown as { names: string[] }).names);
  assert.ok(names.length > 10);
  for (const name of names) {
    await t.test(name, async () => {
      const problem = await page.evaluate(([n, s]) => (window as unknown as { run(n: string, s: unknown): Promise<string> }).run(n as string, s), [name, settings] as const);
      assert.equal(problem, '');
    });
  }
});

function start(args: string[]): Promise<{ process: ChildProcess; text: string }> {
  const p = spawn(process.execPath, [join(root, 'src/cli.ts'), ...args]);
  children.push(p);
  return new Promise((resolve, reject) => {
    p.stdout.once('data', (b: Buffer) => resolve({ process: p, text: b.toString() }));
    p.stderr.on('data', (b: Buffer) => reject(new Error(b.toString())));
  });
}

test('the page of linux-ts web', { skip: options.skip || (!existsSync(join(root, 'dist/web/page.js')) && 'not built') }, async () => {
  const { process: p, text } = await start(['web', '--no-open', '--port', '0', '-p', '0:80', '--disk', 'work', '-e', 'A=works', 'alpine']);
  const url = /http:\S+/.exec(text)![0];
  assert.equal((await fetch(new URL('/', url))).status, 404);
  assert.equal((await fetch(url, { headers: { origin: 'http://elsewhere.example' } })).status, 403);
  const part = await fetch(`${url}page.js`, { headers: { range: 'bytes=10-19' } });
  assert.deepEqual([part.status, (await part.arrayBuffer()).byteLength], [206, 10]);
  for (const bad of ['disks/given', 'disks/..%2fnames', 'x', '../package.json']) assert.equal((await fetch(url + bad)).status, 404, bad);

  const tab = await browser.newPage();
  const errors: string[] = [];
  tab.on('pageerror', (e) => errors.push(e.message));
  await tab.goto(url);
  await waitFor(tab, /\/ #$/);
  await new Promise((done) => setTimeout(done, 200));
  await tab.keyboard.type('echo $A > /root/x; sync; cat /root/x; stty size');
  await tab.keyboard.press('Enter');
  await waitFor(tab, /\nworks\n\d+ \d+\n\/ #$/);
  // The page goes away without a word, and what was saved is still there.
  await tab.goto(url);
  await waitFor(tab, /\/ #$/);
  await new Promise((done) => setTimeout(done, 200));
  await tab.keyboard.type('cat /root/x; exit 3');
  await tab.keyboard.press('Enter');
  await tab.waitForFunction((s) => document.getElementById('text')!.textContent === s, 'The program ended with exit code 3.', { timeout: 5000 });
  assert.match(await screen(tab), /\nworks$/);
  assert.deepEqual(errors, []);
  p.kill('SIGINT');
  assert.equal(await new Promise((done) => p.on('close', done)), 0);
});

test('a site without a server of its own', { skip: options.skip || (!existsSync(join(root, 'dist/web/page.js')) && 'not built') }, async () => {
  const site = join(top, 'site');
  await start(['web', '--output', site, 'alpine', 'sh', '-c', 'echo it works; sleep 100']).then(({ process: p }) => new Promise((done) => p.on('close', done)));
  assert.equal(JSON.parse(readFileSync(join(site, 'config.json'), 'utf8')).image, './alpine.disk');
  const tab = await browser.newPage();
  await tab.goto(await serveFiles(site));
  await waitFor(tab, /^it works$/);
});
