/** What the kernel and the image code need, from a browser. For use in a worker. */
import { LinuxError } from '../error.ts';
import type { ImagePlatform, Scratch } from '../image/registry.ts';
import type { Host } from '../kernel/kernel.ts';

export function browserHost(log: (line: string) => void = () => {}): Host {
  // Timers wait at least 4 ms after a while. Messages do not.
  const { port1, port2 } = new MessageChannel();
  const queue: (() => void)[] = [];
  port1.onmessage = () => queue.shift()?.();
  return {
    soon: (fn) => {
      queue.push(fn);
      port2.postMessage(0);
    },
    later: (ms, fn) => {
      const t = setTimeout(fn, ms);
      return () => clearTimeout(t);
    },
    random: (length) => {
      const out = new Uint8Array(length);
      // It gives at most this much at once.
      for (let at = 0; at < length; at += 65536) crypto.getRandomValues(out.subarray(at, at + 65536));
      return out;
    },
    log,
    steady: () => performance.now(),
    epoch: () => performance.timeOrigin + performance.now(),
  };
}

/** Streams are not iterable in all browsers. */
export async function* chunksOf(stream: ReadableStream<Uint8Array>): AsyncGenerator<Uint8Array> {
  const reader = stream.getReader();
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return;
      yield value;
    }
  } finally {
    void reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}
function streamOf(chunks: AsyncIterable<Uint8Array>): ReadableStream<BufferSource> {
  const from = chunks[Symbol.asyncIterator]();
  return new ReadableStream({
    pull: async (c) => {
      const { done, value } = await from.next();
      if (done) c.close();
      else c.enqueue(value as Uint8Array<ArrayBuffer>);
    },
    cancel: () => void from.return?.(),
  });
}

class MemoryScratch implements Scratch {
  private chunks: Uint8Array[] = [];
  write(chunk: Uint8Array): void {
    this.chunks.push(chunk.slice());
  }
  async *read(): AsyncGenerator<Uint8Array> {
    yield* this.chunks;
  }
  clear(): void {
    this.chunks = [];
  }
}

export const browserPlatform: ImagePlatform = {
  fetch: (...args) => fetch(...args),
  hash() {
    const parts: Uint8Array<ArrayBuffer>[] = [];
    return {
      update: (b) => void parts.push(b.slice()),
      digest: async () => [...new Uint8Array(await crypto.subtle.digest('SHA-256', await new Blob(parts).arrayBuffer()))].map((b) => b.toString(16).padStart(2, '0')).join(''),
    };
  },
  decompress(kind, chunks) {
    let through: DecompressionStream;
    try {
      through = new DecompressionStream(kind as CompressionFormat);
    } catch {
      throw new LinuxError('IMAGE_DAMAGED', `this browser cannot unpack ${kind}`);
    }
    return chunksOf(streamOf(chunks).pipeThrough(through));
  },
  scratch: () => new MemoryScratch(),
};
