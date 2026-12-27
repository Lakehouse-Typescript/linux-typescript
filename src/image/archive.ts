/** Reads images from tar archives: a root filesystem as from `docker export`, or whole images as from `docker save`. */
import { LinuxError } from '../error.ts';
import { cString, decodeText, fromBytes } from '../lib/bytes.ts';
import { parseConfig } from './config.ts';
import type { ImageConfig } from './config.ts';
import { ARCHITECTURE, inflate } from './registry.ts';
import type { ImagePlatform, Progress, Scratch } from './registry.ts';
import { isTar, TarReader } from './tar.ts';

export interface ArchiveContent {
  config: ImageConfig | null;
  /** Uncompressed tar archives, from the lowest to the highest. */
  layers: AsyncIterable<AsyncIterable<Uint8Array>>;
  whiteouts: boolean;
}

interface Place {
  at: number;
  size: number;
  /** Name of the file that this one is a link to. */
  link: string | null;
}

/** Names that only an archive of images begins with. */
const IMAGE_FILES = /^(\.\/)?(blobs(\/|$)|[0-9a-f]{64}(\/|\.json$|$)|index\.json$|manifest\.json$|oci-layout$|repositories$)/;

/** `open` gives the archive from the beginning, compressed or not. */
export async function readArchive(platform: ImagePlatform, open: () => AsyncIterable<Uint8Array>, onProgress: (p: Progress) => void = () => {}): Promise<ArchiveContent> {
  const plain = (): AsyncIterable<Uint8Array> => inflate(platform, open());
  const head = new Uint8Array(512);
  let have = 0;
  for await (const chunk of plain()) {
    const part = chunk.subarray(0, head.length - have);
    head.set(part, have);
    have += part.length;
    if (have === head.length) break;
  }
  if (have < head.length || !isTar(head)) throw new LinuxError('IMAGE_DAMAGED', 'this file is neither a disk image nor a tar archive');
  const first = cString(head, 0, 100);
  if (!IMAGE_FILES.test(first)) {
    const only = async function* (): AsyncGenerator<AsyncIterable<Uint8Array>> {
      yield plain();
      onProgress({ phase: 'unpack', done: 1, total: 1 });
    };
    return { config: null, layers: only(), whiteouts: false };
  }

  const copy = platform.scratch();
  try {
    return await readImage(platform, plain(), copy, onProgress);
  } catch (e) {
    // Once an image is ready, its layer iterator takes over the copy.
    copy.clear();
    throw e;
  }
}

/** Index the uncompressed copy so layers can be read in manifest order. */
async function readImage(platform: ImagePlatform, chunks: AsyncIterable<Uint8Array>, copy: Scratch, onProgress: (p: Progress) => void): Promise<ArchiveContent> {
  const files = new Map<string, Place>();
  const small = new Map<string, Uint8Array[]>();
  let last = '';
  const reader = new TarReader({
    entry: (e) => {
      last = e.name.replace(/^\.\//, '');
      files.set(last, { at: reader.position, size: e.size, link: e.type === '1' || e.type === '2' ? e.link : null });
      if (e.size < 1 << 20) small.set(last, []);
    },
    data: (b) => void small.get(last)?.push(new Uint8Array(b)),
    done: () => {},
  });
  for await (const chunk of chunks) {
    copy.write(chunk);
    reader.write(chunk);
  }
  reader.end();

  const json = <T>(name: string): T | null => {
    const parts = small.get(name);
    if (!parts) return null;
    return JSON.parse(decodeText(parts.map((p) => fromBytes(p)).join(''))) as T;
  };
  const blob = (digest: string): string => `blobs/${digest.replace(':', '/')}`;
  type Descriptor = { digest: string; mediaType?: string; platform?: { architecture?: string } };
  type Manifest = { manifests?: Descriptor[]; config?: Descriptor; layers?: Descriptor[] };

  let configName: string | null = null;
  let layerNames: string[] = [];
  const saved = json<{ Config: string; Layers: string[] }[]>('manifest.json');
  if (saved) {
    const match = saved.find((m) => json<{ architecture?: string }>(m.Config)?.architecture === ARCHITECTURE) ?? saved[0];
    if (match) [configName, layerNames] = [match.Config, match.Layers];
  } else {
    const search = (list: Descriptor[]): Manifest | null => {
      for (const d of list) {
        if (d.platform?.architecture && d.platform.architecture !== ARCHITECTURE) continue;
        const m = json<Manifest>(blob(d.digest));
        const found = m?.manifests ? search(m.manifests) : m?.layers ? m : null;
        if (found) return found;
      }
      return null;
    };
    const manifest = search(json<Manifest>('index.json')?.manifests ?? []);
    if (manifest?.config) [configName, layerNames] = [blob(manifest.config.digest), manifest.layers!.map((l) => blob(l.digest))];
  }
  const document = configName ? json<{ architecture?: string }>(configName) : null;
  if (!document) throw new LinuxError('IMAGE_DAMAGED', `this archive holds no image for ${ARCHITECTURE}`);
  if (document.architecture && document.architecture !== ARCHITECTURE) {
    throw new LinuxError('IMAGE_ARCHITECTURE', `the image in this archive is for ${document.architecture}, not for ${ARCHITECTURE}`);
  }

  const place = (name: string): Place => {
    let p = files.get(name);
    for (let i = 0; p?.link && i < 8; i++) {
      const base = name.split('/').slice(0, -1);
      const parts = p.link.startsWith('../') || !files.has(p.link) ? [...base, ...p.link.split('/')] : p.link.split('/');
      const out: string[] = [];
      for (const x of parts) if (x === '..') out.pop(); else if (x !== '.') out.push(x);
      name = out.join('/');
      p = files.get(name);
    }
    return p ?? fail(name);
  };
  const fail = (name: string): never => {
    throw new LinuxError('IMAGE_DAMAGED', `${name} is missing in the archive`);
  };
  const cut = async function* (p: Place): AsyncGenerator<Uint8Array> {
    let at = 0;
    for await (const chunk of copy.read()) {
      const from = Math.max(0, p.at - at);
      const to = Math.min(chunk.length, p.at + p.size - at);
      if (from < to) yield chunk.subarray(from, to);
      at += chunk.length;
      if (at >= p.at + p.size) return;
    }
  };
  const layers = async function* (): AsyncGenerator<AsyncIterable<Uint8Array>> {
    try {
      for (const [i, name] of layerNames.entries()) {
        yield inflate(platform, cut(place(name)));
        onProgress({ phase: 'unpack', done: i + 1, total: layerNames.length });
      }
    } finally {
      copy.clear();
    }
  };
  return { config: parseConfig(document), layers: layers(), whiteouts: true };
}
