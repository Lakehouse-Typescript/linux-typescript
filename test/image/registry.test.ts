import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { gzipSync } from 'node:zlib';
import { imageSource, ImageStore, nodePlatform } from '../../src/host/images-node.ts';
import { nodeHost } from '../../src/host/node.ts';
import { readArchive } from '../../src/image/archive.ts';
import { packDisk } from '../../src/image/build.ts';
import { imageNameText, inflate, parseImageName, Registry } from '../../src/image/registry.ts';
import { packTar } from '../../src/image/tar.ts';
import { bytes, random } from './support.ts';

const digestOf = (b: Uint8Array): string => `sha256:${createHash('sha256').update(b).digest('hex')}`;
const json = (v: unknown): Buffer => Buffer.from(JSON.stringify(v));

/** A registry with a few images, and with a bad day now and then. */
const blobs = new Map<string, Buffer>();
const tags = new Map<string, Buffer>();
const asked: string[] = [];
let breakAt = 0;
let busy = 0;
const put = (b: Buffer): { digest: string; size: number } => {
  blobs.set(digestOf(b), b);
  return { digest: digestOf(b), size: b.length };
};
function answer(req: IncomingMessage, res: ServerResponse): void {
  const url = new URL(req.url!, 'http://x');
  asked.push(url.pathname);
  if (url.pathname === '/token') {
    res.end(json({ token: `for ${url.searchParams.get('scope')}` }));
    return;
  }
  if (busy > 0) {
    busy--;
    res.writeHead(503).end();
    return;
  }
  const [, name, kind, id] = /^\/v2\/(.+)\/(manifests|blobs)\/(.+)$/.exec(url.pathname)!;
  if (req.headers.authorization !== `Bearer for repository:${name}:pull`) {
    res.writeHead(401, { 'www-authenticate': `Bearer realm="http://${req.headers.host}/token",service="test",scope="repository:${name}:pull"` }).end();
    return;
  }
  const body = (kind === 'manifests' ? tags.get(`${name}:${id}`) : undefined) ?? blobs.get(id!);
  if (!body) {
    res.writeHead(404).end();
    return;
  }
  const from = Number(/bytes=(\d+)-/.exec(req.headers.range ?? '')?.[1] ?? 0);
  res.writeHead(from > 0 ? 206 : 200, { 'content-length': body.length - from });
  if (breakAt > 0 && body.length - from > breakAt) {
    res.write(body.subarray(from, from + breakAt), () => res.destroy());
    return;
  }
  res.end(body.subarray(from));
}
const server = createServer(answer);
let host = '';
let dir = '';
const noise = new Uint8Array(400000);

before(async () => {
  dir = mkdtempSync(join(tmpdir(), 'linux-ts-test-'));
  await new Promise<void>((done) => server.listen(0, '127.0.0.1', done));
  host = `127.0.0.1:${(server.address() as AddressInfo).port}`;
  const next = random(1);
  for (let i = 0; i < noise.length; i++) noise[i] = next(256);
  const layers = [packTar([{ name: 'a', data: bytes('one') }, { name: 'noise', data: noise }]), packTar([{ name: '.wh.a' }, { name: 'b', data: bytes('two') }])].map((l) => put(gzipSync(l)));
  const manifest = (architecture: string, list = layers): Buffer =>
    json({ config: put(json({ architecture, config: { Cmd: ['/b'], Env: ['X=1'] } })), layers: list });
  const entry = (architecture: string): object => ({ ...put(manifest(architecture)), platform: { os: 'linux', architecture } });
  tags.set('some/image:latest', json({ manifests: [entry('amd64'), entry('riscv64')] }));
  tags.set('some/image:other', json({ manifests: [entry('amd64'), entry('arm64')] }));
  tags.set('some/image:plain', manifest('riscv64'));
  const wrong = { digest: `sha256:${'0'.repeat(64)}`, size: 5 };
  blobs.set(wrong.digest, Buffer.from('wrong'));
  tags.set('some/image:damaged', manifest('riscv64', [wrong]));
});
after(() => {
  server.close();
  rmSync(dir, { recursive: true });
});

const namesOf = (store: ImageStore, name: string): string[] => {
  const text = new TextDecoder('latin1').decode(Buffer.concat(Array.from(packDisk(nodeHost(), store.open(store.find(name)!)), (p) => Buffer.from(p))));
  return ['a', 'b', 'noise'].filter((n) => text.includes(`./${n}\0`));
};

test('names of images', () => {
  const texts: Record<string, string> = {
    alpine: 'docker.io library/alpine latest', 'python:3': 'docker.io library/python 3', 'a/b': 'docker.io a/b latest', 'ghcr.io/a/b/c:d': 'ghcr.io a/b/c d', 'localhost:5000/x': 'localhost:5000 x latest',
    'localhost/x:1': 'localhost x 1', 'docker.io/x': 'docker.io library/x latest',
  };
  for (const [text, wanted] of Object.entries(texts)) {
    const n = parseImageName(text);
    assert.equal(`${n.registry} ${n.repository} ${n.tag}`, wanted);
  }
  assert.equal(imageNameText(parseImageName('docker.io/library/alpine')), 'alpine:latest');
  for (const bad of ['', 'A', 'a b', 'a:', '/a', 'a//b', '../a', 'a@sha256:1', 'x.y/'] ) assert.throws(() => parseImageName(bad), { code: 'IMAGE_NAME' }, bad);
});

test('an image arrives although the registry has a bad day', async () => {
  const store = new ImageStore(join(dir, 'one'));
  breakAt = 150000;
  busy = 1;
  const seen: string[] = [];
  const image = await store.pull(`${host}/some/image`, (p) => seen.push(`${p.phase} ${p.done === p.total}`));
  breakAt = 0;
  assert.deepEqual(image.config.command, ['/b']);
  assert.deepEqual(namesOf(store, image.name), ['b', 'noise']);
  assert.ok(seen.includes('download true') && seen.at(-1) === 'unpack true');
  // The second time, only the manifest has to be looked at.
  asked.length = 0;
  await store.pull(`${host}/some/image`);
  assert.ok(!asked.some((a) => a.includes('/blobs/') && [...blobs].some(([d, b]) => a.endsWith(d) && b.length > 1000)));
  asked.length = 0;
  assert.equal((await store.get(`${host}/some/image`)).digest, image.digest);
  assert.deepEqual(asked, []);
  // Two names, one disk.
  await store.pull(`${host}/some/image:plain`);
  assert.equal(store.list().length, 2);
  assert.ok(store.remove(image.name));
  assert.deepEqual(namesOf(store, `${host}/some/image:plain`), ['b', 'noise']);
});

test('problems have names', async () => {
  const store = new ImageStore(join(dir, 'two'));
  await assert.rejects(store.pull(`${host}/some/image:other`), { code: 'IMAGE_ARCHITECTURE', message: /only for amd64, arm64/ });
  await assert.rejects(store.pull(`${host}/some/nothing`), { code: 'IMAGE_NOT_FOUND' });
  await assert.rejects(store.pull(`${host}/some/image:damaged`), { code: 'IMAGE_DAMAGED' });
  await assert.rejects(new Registry({ ...nodePlatform, fetch: async () => Promise.reject(new Error('no route')) }).find(parseImageName('x')), { code: 'NETWORK', message: /no route/ });
  assert.deepEqual(store.list(), []);
});

test('an archive probe closes its input even if a decompressor stops early', async () => {
  for (const compressed of [false, true]) {
    let closed = 0;
    const chunks = async function* () {
      try {
        yield Uint8Array.of(compressed ? 0x1f : 1);
        yield Uint8Array.of(0x8b, 3, 4);
        yield Uint8Array.of(5);
      } finally {
        closed++;
      }
    };
    const platform = { ...nodePlatform, decompress() { throw new Error('decoder stopped'); } };
    const stream = inflate(platform, chunks());
    if (compressed) await assert.rejects(stream.next(), /decoder stopped/);
    else {
      assert.deepEqual((await stream.next()).value, Uint8Array.of(1));
      await stream.return(undefined);
    }
    assert.equal(closed, 1);
  }
});

test('image imports can reuse one buffer across short reads', async () => {
  const config = 'a'.repeat(120) + '.json';
  const tar = packTar([
    { name: 'manifest.json', data: json([{ Config: config, Layers: [] }]) },
    { name: config, data: json({ architecture: 'riscv64', config: { Cmd: ['/saved'] } }) },
  ]);
  for (const archive of [tar, gzipSync(tar)]) {
    const open = async function* () {
      const buffer = Buffer.alloc(13);
      for (let at = 0; at < archive.length; ) {
        const part = archive.subarray(at, at + (at === 0 ? 1 : buffer.length));
        buffer.set(part);
        yield buffer.subarray(0, part.length);
        at += part.length;
      }
    };
    const image = await readArchive(nodePlatform, open);
    for await (const _ of image.layers) assert.fail('expected an image without layers');
    assert.deepEqual(image.config?.command, ['/saved']);
  }
});

test('a rejected image releases both archive reads and the temporary copy', async () => {
  let closed = 0;
  let cleared = 0;
  const archive = packTar([
    { name: 'manifest.json', data: json([{ Config: 'config.json', Layers: [] }]) },
    { name: 'config.json', data: json({ architecture: 'amd64' }) },
  ]);
  const open = async function* () {
    try {
      yield archive.subarray(0, 512);
      yield archive.subarray(512);
    } finally {
      closed++;
    }
  };
  const scratch = () => ({ write() {}, async *read() {}, clear() { cleared++; } });
  await assert.rejects(readArchive({ ...nodePlatform, scratch }, open), { code: 'IMAGE_ARCHITECTURE' });
  assert.deepEqual({ closed, cleared }, { closed: 2, cleared: 1 });
});

test('archives: a root filesystem, docker save, an OCI layout', async () => {
  const store = new ImageStore(join(dir, 'three'));
  const layers = [packTar([{ name: 'a', data: bytes('one') }]), gzipSync(packTar([{ name: '.wh.a' }, { name: 'b', data: bytes('two') }]))];
  const config = json({ architecture: 'riscv64', config: { Cmd: ['/saved'] } });
  const file = (name: string, data: Uint8Array): { name: string; data: Uint8Array } => ({ name, data });
  const blob = (b: Uint8Array): string => `blobs/${digestOf(b).replace(':', '/')}`;
  const manifest = json({ config: { digest: digestOf(config) }, layers: layers.map((l) => ({ digest: digestOf(l) })) });
  const archives: Record<string, Uint8Array> = {
    rootfs: gzipSync(packTar([{ name: './', mode: 0o040755 }, { name: 'b', data: bytes('x') }])),
    saved: packTar([file('one/layer.tar', layers[0]!), file('two/layer.tar', layers[1]!), file('c.json', config), file('manifest.json', json([{ Config: 'c.json', Layers: ['one/layer.tar', 'two/layer.tar'] }]))].map((f) => ({ ...f, name: f.name.replace(/^(one|two)/, (n) => createHash('sha256').update(n).digest('hex')) })).map((f) => (f.name === 'manifest.json' ? file(f.name, json([{ Config: 'c.json', Layers: ['one', 'two'].map((n) => `${createHash('sha256').update(n).digest('hex')}/layer.tar`) }])) : f))),
    layout: packTar([file(blob(config), config), ...layers.map((l) => file(blob(l), l)), file(blob(manifest), manifest), file('index.json', json({ manifests: [{ digest: digestOf(manifest) }] })), file('oci-layout', bytes('{}'))]),
  };
  for (const [name, content] of Object.entries(archives)) {
    const path = join(dir, `${name}.tar`);
    writeFileSync(path, content);
    assert.equal(imageSource(path).kind, 'archive');
    const image = await store.fromArchive(path);
    assert.deepEqual(image.config.command, name === 'rootfs' ? [] : ['/saved']);
    assert.deepEqual(namesOf(store, image.name), ['b'], name);
    assert.equal((await store.fromArchive(path)).created, image.created);
  }
  writeFileSync(join(dir, 'text'), 'no archive');
  await assert.rejects(store.fromArchive(join(dir, 'text')), { code: 'IMAGE_DAMAGED' });
  assert.throws(() => imageSource('./nothing.tar'), { code: 'ENOENT' });
  assert.equal(imageSource('alpine').kind, 'name');
  assert.ok(readFileSync(join(dir, 'text')).length > 0);
});

test('token service retries transient errors and reports the failing status', async () => {
  for (const status of [403, 429, 503]) {
    let attempts = 0;
    const registry = new Registry({ ...nodePlatform, fetch: async (url) => {
      if (String(url).startsWith('https://example.org/token?')) {
        attempts++;
        return new Response(null, { status });
      }
      return new Response(null, { status: 401, headers: { 'www-authenticate': 'Bearer realm="https://example.org/token"' } });
    } });
    await assert.rejects(registry.find(parseImageName('x')), {
      code: status === 403 ? 'EACCES' : 'NETWORK',
      message: new RegExp(`token service.*${status}`),
    });
    assert.equal(attempts, status === 403 ? 1 : 4);
  }
});

test('a missing manifest, an inaccessible image and a broken configuration are distinct', async () => {
  const image = parseImageName('x');
  const find = (reply: () => Response) => new Registry({ ...nodePlatform, fetch: async () => reply() }).find(image);
  await assert.rejects(find(() => new Response(null, { status: 404 })), { code: 'IMAGE_NOT_FOUND' });
  for (const status of [401, 403]) {
    await assert.rejects(find(() => new Response(null, { status })), { code: 'EACCES' });
  }
  let manifest = true;
  await assert.rejects(find(() => {
    if (!manifest) return new Response(null, { status: 404 });
    manifest = false;
    return Response.json({ config: { digest: 'sha256:missing' }, layers: [] });
  }), { code: 'IMAGE_DAMAGED', message: /configuration.*404/ });
});

test('malformed challenges and empty token responses identify the failing service', async () => {
  for (const realm of ['', 'invalid', 'https://example.org/token?private=hidden']) {
    const registry = new Registry({ ...nodePlatform, fetch: async (url) => {
      if (String(url).startsWith('https://example.org/')) return Response.json({});
      return new Response(null, { status: 401, headers: { 'www-authenticate': `Bearer realm="${realm}"` } });
    } });
    await assert.rejects(registry.find(parseImageName('x')), {
      code: 'NETWORK',
      message: realm.startsWith('https:') ? /example\.org \(HTTP 200\)$/ : /invalid token service realm.*401/,
    });
  }
});
