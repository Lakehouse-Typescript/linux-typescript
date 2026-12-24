/**
 * The server behind `linux-ts web`: a page with a terminal, images, and the
 * network for machines in browsers. Everything is below a secret path, because
 * other pages, and with a public address other people, could use it otherwise.
 */
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { createReadStream, existsSync, statSync } from 'node:fs';
import { createServer } from 'node:http';
import type { IncomingMessage, Server, ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { extname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { LinuxError } from '../error.ts';
import { plainError } from '../machine/remote.ts';
import type { PageConfig } from '../web/config.ts';
import type { ImageStore } from './images-node.ts';
import { NodeNetwork } from './net-node.ts';
import { Relay } from './net-relay.ts';
import type { ServerAnswer } from './open-browser.ts';

/** The files of the page. */
export const PAGE_FILES = ['index.html', 'page.js', 'worker.js', 'page-style.css', 'LICENSE-xterm.txt'];

/** Where they are, also when this runs from the sources. */
export function pageDirectory(): string {
  const dir = fileURLToPath(new URL(import.meta.url.endsWith('.ts') ? '../../dist/web/' : '../web/', import.meta.url));
  if (!existsSync(`${dir}page.js`)) throw new LinuxError('ENOENT', 'the page is not built yet: npm run build');
  return dir;
}

export interface WebOptions {
  /** Directory with the files of the page. */
  files: string;
  store: ImageStore;
  page: PageConfig;
  /** A disk image that is used as it is, for `./disks/given`. */
  given: string | null;
  address: string;
  /** Null for 8080 or any other that is free. */
  port: number | null;
  /** Default: a new one each time. */
  secret?: string;
  /** Other sites whose pages may use this server, like "http://localhost:5173". */
  origins: string[];
  /** Machines may connect to services on this computer. */
  loopback: boolean;
}

const TYPES: Record<string, string> = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.json': 'application/json', '.txt': 'text/plain; charset=utf-8' };
const POLICY = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'";

/** Send a file, or the part of it that was asked for. */
function sendFile(q: IncomingMessage, r: ServerResponse, path: string, type: string): void {
  const { size, mtimeMs, ino } = statSync(path);
  const tag = `"${ino.toString(36)}-${size.toString(36)}-${Math.floor(mtimeMs).toString(36)}"`;
  r.setHeader('content-type', type);
  r.setHeader('etag', tag);
  r.setHeader('accept-ranges', 'bytes');
  r.setHeader('cache-control', 'no-cache');
  const range = /^bytes=(\d*)-(\d*)$/.exec(q.headers.range ?? '');
  let [from, to] = [0, size - 1];
  if (range && (range[1] || range[2])) {
    if (range[1]) [from, to] = [Number(range[1]), Math.min(range[2] ? Number(range[2]) : size - 1, size - 1)];
    else from = Math.max(0, size - Number(range[2]));
    if (from > to) return void r.writeHead(416, { 'content-range': `bytes */${size}` }).end();
    r.writeHead(206, { 'content-range': `bytes ${from}-${to}/${size}`, 'content-length': to - from + 1 });
  } else if (q.headers['if-none-match'] === tag) return void r.writeHead(304).end();
  else r.writeHead(200, { 'content-length': size });
  if (q.method === 'HEAD' || size === 0) return void r.end();
  createReadStream(path, { start: from, end: to }).on('error', () => r.destroy()).pipe(r);
}

export interface WebServer {
  /** Address of the page, and of the server for the option `server` of the library. */
  url: string;
  close(): void;
}

export async function serveWeb(options: WebOptions): Promise<WebServer> {
  const { files, store, page, given, origins } = options;
  const secret = options.secret ?? randomBytes(18).toString('base64url');
  const wanted = Buffer.from(`/${secret}`);
  const relay = new Relay(new NodeNetwork(), { token: secret, loopback: options.loopback });

  /** The path below the secret one, or null. */
  const pathOf = (q: IncomingMessage): string | null => {
    const path = (q.url ?? '').replace(/[?#].*$/s, '');
    const end = path.indexOf('/', 1);
    const first = Buffer.from(end < 0 ? path : path.slice(0, end));
    if (first.length !== wanted.length || !timingSafeEqual(first, wanted)) return null;
    return end < 0 ? '' : path.slice(end);
  };
  const isOurs = (q: IncomingMessage): boolean => {
    const { origin, host } = q.headers;
    return origin === undefined || origin === `http://${host}` || origin === `https://${host}` || origins.includes(origin);
  };

  const image = async (r: ServerResponse, name: string): Promise<void> => {
    const say = (m: ServerAnswer): void => void r.write(`${JSON.stringify(m)}\n`);
    r.writeHead(200, { 'content-type': 'application/x-ndjson', 'cache-control': 'no-store' });
    try {
      const { digest } = await store.get(name, (progress) => say({ progress }));
      say({ disk: `disks/${digest.replace(/^sha256:/, '')}` });
    } catch (e) {
      say({ error: plainError(e) });
    }
    r.end();
  };

  const answer = (q: IncomingMessage, r: ServerResponse): void => {
    const path = pathOf(q);
    const refuse = (status: number, text: string): void => void r.writeHead(status, { 'content-type': 'text/plain; charset=utf-8' }).end(`${text}\n`);
    if (path === null) return refuse(404, 'Use the whole address that linux-ts printed.');
    if (!isOurs(q)) return refuse(403, 'This page may not use linux-ts. Its site can be allowed with --origin.');
    r.setHeader('referrer-policy', 'no-referrer');
    r.setHeader('x-content-type-options', 'nosniff');
    r.setHeader('vary', 'origin');
    if (q.headers.origin !== undefined) {
      r.setHeader('access-control-allow-origin', q.headers.origin);
      r.setHeader('access-control-expose-headers', 'content-range, etag');
    }
    if (q.method === 'OPTIONS') return void r.writeHead(204, { 'access-control-allow-headers': 'range', 'access-control-allow-private-network': 'true' }).end();
    if (q.method !== 'GET' && q.method !== 'HEAD') return refuse(405, 'Only GET works here.');
    if (path === '') return void r.writeHead(308, { location: `/${secret}/` }).end();
    const file = path === '/' ? 'index.html' : path.slice(1);
    if (PAGE_FILES.includes(file)) {
      // Workers have a policy of their own.
      r.setHeader('content-security-policy', POLICY);
      return sendFile(q, r, files + file, TYPES[extname(file)]!);
    }
    if (path === '/config.json') return void r.writeHead(200, { 'content-type': TYPES['.json'], 'cache-control': 'no-store' }).end(JSON.stringify(page));
    const [, folder, rest = ''] = /^\/(\w+)\/(.*)$/s.exec(path) ?? [];
    if (folder === 'images') {
      let name: string;
      try {
        name = decodeURIComponent(rest);
      } catch {
        return refuse(400, 'This is no name.');
      }
      return void image(r, name);
    }
    if (folder === 'disks') {
      const disk = rest === 'given' ? given : /^[0-9a-f]{64}$/.test(rest) ? store.pathOf(rest) : null;
      if (disk !== null && existsSync(disk)) return sendFile(q, r, disk, 'application/octet-stream');
    }
    refuse(404, 'There is nothing here.');
  };

  const server = createServer((q, r) => {
    try {
      answer(q, r);
    } catch (e) {
      if (!r.headersSent) r.writeHead(500, { 'content-type': 'text/plain; charset=utf-8' });
      r.end(`${(e as Error).message}\n`);
    }
  });
  server.on('upgrade', (q, socket, head) => {
    if (pathOf(q) !== '/net' || !isOurs(q)) return void socket.end('HTTP/1.1 403 Forbidden\r\nconnection: close\r\n\r\n');
    // The relay looks for its token at the end.
    q.url = `/${secret}`;
    relay.upgrade(q, socket, head);
  });
  const port = await listen(server, options.address, options.port);
  const host = ['0.0.0.0', '::', '127.0.0.1', '::1'].includes(options.address) ? 'localhost' : options.address.includes(':') ? `[${options.address}]` : options.address;
  return {
    url: `http://${host}:${port}/${secret}/`,
    close: () => {
      relay.close();
      server.close();
      server.closeAllConnections();
    },
  };
}

async function listen(server: Server, address: string, port: number | null): Promise<number> {
  const attempt = (p: number): Promise<number> =>
    new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(p, address, () => {
        server.off('error', reject);
        resolve((server.address() as AddressInfo).port);
      });
    });
  try {
    return await attempt(port ?? 8080);
  } catch (e) {
    const { code = 'EIO' } = e as NodeJS.ErrnoException;
    if (port === null && code === 'EADDRINUSE') return attempt(0);
    throw new LinuxError(code, `cannot listen on port ${port ?? 8080} of ${address}: ${code === 'EADDRINUSE' ? 'something else uses it already' : (e as Error).message}`, e);
  }
}
