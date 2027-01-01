# In the browser

[Project overview](../README.md) · [Quick start](../README.md#quick-start) · [CLI](../README.md#command-line) · [Features](../FEATURES.md)

`import { boot } from 'linux-typescript'` gives bundlers the browser build. The [API](library.md) is the same as in Node. The machine runs in a worker, which bundlers that know `new Worker(new URL(…, import.meta.url))` find by themselves (Vite, webpack, Parcel). For others there is the option `worker`:

```ts
const worker = new Worker('/assets/linux-worker.js', { type: 'module' }); // a bundle of "linux-typescript/worker"
const linux = await boot({ worker, image: '/alpine.disk' });
```

## Images

Set `image` to a disk or tar archive URL, or pass a `File` from a file picker.
To serve the same image to multiple browsers, export it once from Node.js.
This example assumes your site serves `public/` at the web root.

```bash
linux export -o public/alpine.disk alpine
```

Pass `image: '/alpine.disk'` to `boot`. A server that supports HTTP range
requests lets the browser start a large disk while it fetches the remaining
blocks on demand.

## Disks that stay

```ts
import { boot, disks } from 'linux-typescript/browser';

const linux = await boot({ image: '/alpine.disk', disk: 'work' });  // kept in the storage of the site
await linux.shutdown();

await disks.list();                    // [{ name: 'work', size, modified }]
const file = await disks.read('work'); // a Blob, for a download. linux run understands it
await disks.remove('work');
```

## Images by name, and a network

A page gets both from `linux web`, which prints its address:

```ts
const linux = await boot({ server: 'http://localhost:8080/SECRET/', image: 'python:3-slim' });
await linux.forward({ guest: 80, host: 8000 }); // opens a port on the computer that runs linux web
```

For a page of your own, allow its origin and keep the address stable:

```bash
linux web --no-open --origin http://localhost:5173 --secret my-dev-secret
```

## A terminal

`spawn` with `tty` fits [xterm.js](https://xtermjs.org):

```ts
const p = linux.spawn(['sh'], { tty: { columns: term.cols, rows: term.rows } });
const keys = p.stdin.getWriter();
term.onData((text) => keys.write(text));
term.onResize(({ cols, rows }) => p.resize({ columns: cols, rows }));
p.stdout.pipeTo(new WritableStream({ write: (bytes) => new Promise((done) => term.write(bytes, done)) }));
```

## Content security policy

The worker compiles WebAssembly: `script-src 'self' 'wasm-unsafe-eval'` allows it.
