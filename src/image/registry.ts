/** Fetches container images, see the OCI distribution and image specifications. */
import { LinuxError } from '../error.ts';
import { parseConfig } from './config.ts';
import type { ImageConfig } from './config.ts';

/** What this kernel runs. */
export const ARCHITECTURE = 'riscv64';

export interface ImageName {
  /** Host name, with a port if needed. */
  registry: string;
  repository: string;
  tag: string;
  /** "sha256:..." when the name asks for one certain image. */
  digest: string | null;
}

/** "alpine", "python:3", "ghcr.io/owner/name:tag", "name@sha256:..." */
export function parseImageName(text: string): ImageName {
  const bad = (): never => {
    throw new LinuxError('IMAGE_NAME', `"${text}" is no name of an image`);
  };
  let rest = text;
  let digest: string | null = null;
  const at = rest.indexOf('@');
  if (at >= 0) {
    digest = rest.slice(at + 1);
    rest = rest.slice(0, at);
    if (!/^sha256:[0-9a-f]{64}$/.test(digest)) bad();
  }
  let registry = 'docker.io';
  const slash = rest.indexOf('/');
  const first = rest.slice(0, Math.max(0, slash));
  // The first part is a host if it looks like one.
  if (/[.:]/.test(first) || first === 'localhost') {
    registry = first;
    rest = rest.slice(slash + 1);
  }
  let tag = 'latest';
  const colon = rest.lastIndexOf(':');
  if (colon > rest.lastIndexOf('/')) {
    tag = rest.slice(colon + 1);
    rest = rest.slice(0, colon);
  }
  if (registry === 'index.docker.io') registry = 'docker.io';
  if (registry === 'docker.io' && !rest.includes('/')) rest = `library/${rest}`;
  if (!/^[a-z0-9]+(?:(?:\.|_|__|-+|\/)[a-z0-9]+)*$/.test(rest) || !/^\w[\w.-]{0,127}$/.test(tag) || !/^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?::\d+)?$/.test(registry)) bad();
  return { registry, repository: rest, tag, digest };
}
/** The short form that people use. */
export function imageNameText(n: ImageName): string {
  const host = n.registry === 'docker.io' ? '' : `${n.registry}/`;
  const repository = n.registry === 'docker.io' ? n.repository.replace(/^library\//, '') : n.repository;
  return `${host}${repository}${n.digest ? `@${n.digest}` : `:${n.tag}`}`;
}

/** What differs between Node and browsers. */
export interface ImagePlatform {
  fetch: typeof fetch;
  hash(): { update(bytes: Uint8Array): void; digest(): Promise<string> };
  decompress(kind: 'gzip' | 'zstd', chunks: AsyncIterable<Uint8Array>): AsyncIterable<Uint8Array>;
  /** Room for something that was downloaded. */
  scratch(): Scratch;
  /** User name and password for a registry. */
  login?(registry: string): { user: string; password: string } | null;
}
export interface Scratch {
  write(chunk: Uint8Array): void;
  read(): AsyncIterable<Uint8Array>;
  /** Forget the content, to start again or because nobody needs it any more. */
  clear(): void;
}

export interface Progress {
  phase: 'download' | 'unpack';
  /** Bytes of the download so far, or layers unpacked. */
  done: number;
  total: number;
}

interface Descriptor {
  mediaType?: string;
  digest: string;
  size: number;
  platform?: { architecture?: string; os?: string; variant?: string };
}
interface Manifest {
  mediaType?: string;
  manifests?: Descriptor[];
  config?: Descriptor;
  layers?: Descriptor[];
}

const MANIFEST_TYPES = [
  'application/vnd.oci.image.index.v1+json',
  'application/vnd.docker.distribution.manifest.list.v2+json',
  'application/vnd.oci.image.manifest.v1+json',
  'application/vnd.docker.distribution.manifest.v2+json',
].join(', ');
const MAX_DOCUMENT = 4 * 2 ** 20;
const ATTEMPTS = 4;
/** Layers that are fetched at the same time. */
const PARALLEL = 3;

export interface FoundImage {
  name: ImageName;
  /** Digest of the manifest for this architecture. Names the image for good. */
  digest: string;
  config: ImageConfig;
  layers: { digest: string; size: number; mediaType: string }[];
}

const pause = (ms: number): Promise<void> => new Promise((done) => setTimeout(done, ms));

export class Registry {
  private readonly platform: ImagePlatform;
  private readonly tokens = new Map<string, string>();

  constructor(platform: ImagePlatform) {
    this.platform = platform;
  }

  private base(n: ImageName): string {
    const host = n.registry === 'docker.io' ? 'registry-1.docker.io' : n.registry;
    const local = /^(localhost|127\.0\.0\.1)(:|$)/.test(host);
    return `${local ? 'http' : 'https'}://${host}/v2/${n.repository}`;
  }

  /** A request that logs in when it is asked to, and tries again after errors that may pass. */
  private async get(n: ImageName, path: string, headers: Record<string, string> = {}): Promise<Response> {
    const key = `${n.registry}/${n.repository}`;
    let why: unknown = null;
    let loggedIn = false;
    for (let i = 0; i < ATTEMPTS; i++) {
      if (i > 0 && !loggedIn) await pause(300 * 3 ** (i - 1));
      const token = this.tokens.get(key);
      let r: Response;
      try {
        r = await this.platform.fetch(this.base(n) + path, { headers: { ...headers, ...(token ? { authorization: token } : {}) } });
      } catch (e) {
        why = (e as Error).cause ?? e;
        loggedIn = false;
        continue;
      }
      if (r.status === 401 && !loggedIn) {
        await r.body?.cancel();
        this.tokens.set(key, await this.logIn(n, r.headers.get('www-authenticate') ?? ''));
        loggedIn = true;
        continue;
      }
      loggedIn = false;
      if (r.status === 429 || r.status >= 500) {
        await r.body?.cancel();
        why = `the registry answers with ${r.status}${r.status === 429 ? ' (too many requests)' : ''}`;
        continue;
      }
      return r;
    }
    const text = why instanceof Error ? why.message || (why as { code?: string }).code : String(why ?? 'login failed');
    throw new LinuxError('NETWORK', `cannot fetch ${imageNameText(n)} from ${n.registry}: ${text}`, why);
  }

  /** See "Token Authentication" of the distribution project. */
  private async logIn(n: ImageName, challenge: string): Promise<string> {
    const login = this.platform.login?.(n.registry) ?? null;
    const basic = login ? `Basic ${btoa(`${login.user}:${login.password}`)}` : null;
    const kind = challenge.split(' ', 1)[0]!.toLowerCase();
    if (kind === 'basic' && basic) return basic;
    const fields = new Map([...challenge.matchAll(/(\w+)="([^"]*)"/g)].map((m) => [m[1]!, m[2]!]));
    const realm = fields.get('realm');
    if (kind !== 'bearer') {
      throw new LinuxError('EACCES', `cannot fetch ${imageNameText(n)}: ${n.registry} requires authentication (401)`);
    }
    const url = realm ? URL.parse(realm) : null;
    if (!url || (url.protocol !== 'https:' && !(url.protocol === 'http:' && /^(localhost|127\.0\.0\.1)$/.test(url.hostname)))) {
      throw new LinuxError('NETWORK', `invalid token service realm from ${n.registry} (401)`);
    }
    const service = fields.get('service');
    if (service) url.searchParams.set('service', service);
    url.searchParams.set('scope', fields.get('scope') ?? `repository:${n.repository}:pull`);
    const serviceName = `token service for ${n.registry} at ${url.origin}`;
    for (let attempt = 0; ; attempt++) {
      if (attempt > 0) await pause(300 * 3 ** (attempt - 1));
      let r: Response;
      try {
        r = await this.platform.fetch(url.href, basic ? { headers: { authorization: basic } } : {});
      } catch (cause) {
        if (attempt + 1 < ATTEMPTS) continue;
        throw new LinuxError('NETWORK', `cannot reach the ${serviceName}`, cause);
      }
      if (!r.ok) {
        await r.body?.cancel();
        if ((r.status === 429 || r.status >= 500) && attempt + 1 < ATTEMPTS) continue;
        const denied = r.status === 401 || r.status === 403;
        throw new LinuxError(denied ? 'EACCES' : 'NETWORK',
          `cannot fetch ${imageNameText(n)}: the ${serviceName} answered with ${r.status}${denied ? ' (access denied)' : ''}`);
      }
      const answer = await r.json().catch(() => null) as { token?: unknown; access_token?: unknown } | null;
      const token = answer?.token ?? answer?.access_token;
      if (typeof token !== 'string' || !token) throw new LinuxError('NETWORK', `invalid reply from the ${serviceName} (HTTP ${r.status})`);
      return `Bearer ${token}`;
    }
  }

  private async document(n: ImageName, path: string, digest: string | null): Promise<{ bytes: Uint8Array; digest: string }> {
    const r = await this.get(n, path, { accept: path.startsWith('/manifests/') ? MANIFEST_TYPES : '*/*' });
    if (!r.ok) {
      await r.body?.cancel();
      if (r.status === 404) {
        if (path.startsWith('/manifests/')) throw new LinuxError('IMAGE_NOT_FOUND', `${imageNameText(n)}: manifest not found (404)`);
        throw new LinuxError('IMAGE_DAMAGED', `${imageNameText(n)}: image configuration not found (404)`);
      }
      const denied = r.status === 401 || r.status === 403;
      throw new LinuxError(denied ? 'EACCES' : 'NETWORK', `cannot fetch ${imageNameText(n)}: ${n.registry} answers with ${r.status}`);
    }
    const bytes = new Uint8Array(await r.arrayBuffer());
    if (bytes.length > MAX_DOCUMENT) throw new LinuxError('IMAGE_DAMAGED', `${imageNameText(n)} has a description of ${bytes.length} bytes`);
    const hash = this.platform.hash();
    hash.update(bytes);
    const found = `sha256:${await hash.digest()}`;
    if (digest && found !== digest) throw new LinuxError('IMAGE_DAMAGED', `${imageNameText(n)}: the registry sent something else than ${digest}`);
    return { bytes, digest: found };
  }

  /** Find the image for this architecture. */
  async find(n: ImageName): Promise<FoundImage> {
    const parse = <T>(b: Uint8Array): T => JSON.parse(new TextDecoder().decode(b)) as T;
    let doc = await this.document(n, `/manifests/${n.digest ?? n.tag}`, n.digest);
    let manifest = parse<Manifest>(doc.bytes);
    if (manifest.manifests) {
      const wanted = manifest.manifests.find((m) => m.platform?.os === 'linux' && m.platform.architecture === ARCHITECTURE);
      if (!wanted) this.wrongArchitecture(n, manifest.manifests.map((m) => m.platform?.architecture ?? '').filter((a) => a !== '' && a !== 'unknown'));
      doc = await this.document(n, `/manifests/${wanted!.digest}`, wanted!.digest);
      manifest = parse<Manifest>(doc.bytes);
    }
    if (!manifest.config || !manifest.layers) throw new LinuxError('IMAGE_DAMAGED', `${imageNameText(n)} is no container image`);
    const config = parse<{ architecture?: string }>((await this.document(n, `/blobs/${manifest.config.digest}`, manifest.config.digest)).bytes);
    if (config.architecture && config.architecture !== ARCHITECTURE) this.wrongArchitecture(n, [config.architecture]);
    return {
      name: n,
      digest: doc.digest,
      config: parseConfig(config),
      layers: manifest.layers.map((l) => ({ digest: l.digest, size: l.size, mediaType: l.mediaType ?? '' })),
    };
  }
  private wrongArchitecture(n: ImageName, have: string[]): never {
    throw new LinuxError('IMAGE_ARCHITECTURE', `${imageNameText(n)} has no version for ${ARCHITECTURE}, only for ${[...new Set(have)].join(', ')}`);
  }

  /** Fetch all layers. Each comes as an uncompressed tar archive, in order. */
  async *layers(image: FoundImage, onProgress: (p: Progress) => void = () => {}): AsyncGenerator<AsyncIterable<Uint8Array>> {
    const { layers } = image;
    const total = layers.reduce((sum, l) => sum + l.size, 0);
    let done = 0;
    const tell = (n: number): void => onProgress({ phase: 'download', done: (done += n), total });
    const scratches = layers.map(() => this.platform.scratch());
    const jobs: (Promise<void> | undefined)[] = [];
    const stop = new AbortController();
    const start = (i: number): void => {
      if (i >= layers.length || jobs[i]) return;
      const job = this.fetchBlob(image.name, layers[i]!, scratches[i]!, tell, stop.signal);
      jobs[i] = job;
      // Whoever waits for it hears about an error. Until then it must not end the process.
      job.then(() => start(jobs.length), () => {});
    };
    for (let i = 0; i < PARALLEL; i++) start(i);
    try {
      for (let i = 0; i < layers.length; i++) {
        start(i);
        await jobs[i];
        yield inflate(this.platform, scratches[i]!.read());
        scratches[i]!.clear();
        onProgress({ phase: 'unpack', done: i + 1, total: layers.length });
      }
    } finally {
      stop.abort();
      await Promise.allSettled(jobs);
      for (const s of scratches) s.clear();
    }
  }
  private async fetchBlob(n: ImageName, l: { digest: string; size: number }, to: Scratch, tell: (n: number) => void, signal: AbortSignal): Promise<void> {
    let hash = this.platform.hash();
    let have = 0;
    let why: unknown = null;
    for (let i = 0; i < ATTEMPTS && !signal.aborted; i++) {
      if (i > 0) await pause(300 * 3 ** (i - 1));
      const r = await this.get(n, `/blobs/${l.digest}`, have > 0 ? { range: `bytes=${have}-` } : {});
      if (!r.ok || !r.body) throw new LinuxError('NETWORK', `cannot fetch ${imageNameText(n)}: ${n.registry} answers with ${r.status} for a layer`);
      if (have > 0 && r.status !== 206) {
        // It starts from the beginning again.
        tell(-have);
        have = 0;
        hash = this.platform.hash();
        to.clear();
      }
      try {
        for await (const chunk of r.body as unknown as AsyncIterable<Uint8Array>) {
          if (signal.aborted) return;
          hash.update(chunk);
          to.write(chunk);
          have += chunk.length;
          tell(chunk.length);
        }
      } catch (e) {
        why = e;
        continue;
      }
      if (have < l.size) continue;
      if (`sha256:${await hash.digest()}` !== l.digest) throw new LinuxError('IMAGE_DAMAGED', `a layer of ${imageNameText(n)} does not have the content that its digest promises`);
      return;
    }
    if (!signal.aborted) throw new LinuxError('NETWORK', `the connection to ${n.registry} breaks again and again`, why);
  }
}

/** Uncompress what is compressed, whatever it is. */
export async function* inflate(platform: ImagePlatform, chunks: AsyncIterable<Uint8Array>): AsyncGenerator<Uint8Array> {
  const source = chunks[Symbol.asyncIterator]();
  let next: IteratorResult<Uint8Array> | undefined;
  try {
    const head = new Uint8Array(4);
    let prefix = 0;
    // Keep short reads in head. The source can reuse its buffer on the next read.
    for (next = await source.next(); !next.done; next = await source.next()) {
      const room = head.length - prefix;
      head.set(next.value.subarray(0, room), prefix);
      if (next.value.length >= room) break;
      prefix += next.value.length;
    }
    let kind: 'gzip' | 'zstd' | undefined;
    if (head[0] === 0x1f && head[1] === 0x8b) kind = 'gzip';
    else if (head[0] === 0x28 && head[1] === 0xb5 && head[2] === 0x2f && head[3] === 0xfd) kind = 'zstd';
    const all = (async function* () {
      if (prefix) yield head.subarray(0, prefix);
      while (next && !next.done) {
        // A decoder can queue several chunks before it consumes the first one.
        yield kind ? new Uint8Array(next.value) : next.value;
        next = await source.next();
      }
    })();
    yield* kind ? platform.decompress(kind, all) : all;
  } finally {
    // An archive probe only reads one header. A decoder can stop even earlier.
    if (!next?.done) await source.return?.();
  }
}
