# The library

[Project overview](../README.md) · [Quick start](../README.md#quick-start) · [CLI](../README.md#command-line) · [Features](../FEATURES.md)

[Run a program and get its output](#run-a-program-and-get-its-output) · [Measure a workload](#measure-a-workload) · [Talk to a program](#talk-to-a-program) · [Files](#files) · [Inspect a machine](#inspect-a-machine) · [Clone a prepared filesystem](#clone-a-prepared-filesystem) · [Ports](#ports) · [The end](#the-end) · [Errors](#errors) · [Images on this computer](#images-on-this-computer)

`boot` starts a machine. Everything else is a method of what it returns, and works the same in Node and in the browser.

```ts
import { boot } from 'linux-typescript';

const linux = await boot({
  image: 'python:3-slim',        // a name, a path or URL of an archive or disk, or its bytes
  memory: 1024,                  // MiB, 512 by default
  env: { LANG: 'C.UTF-8' },
  onProgress: ({ phase, done, total }) => console.log(phase, done, total),
});
```

| Option | |
| --- | --- |
| `image` | what to start from, `"alpine"` by default |
| `disk` | keep all changes: the path of an ext4 disk image in Node, a name in the storage of the site in a browser. It is made from `image` the first time |
| `diskSize` | size of a new disk in bytes, 16 GiB by default. It takes the room of its files |
| `memory` | MiB from 4 to 4096, 512 by default |
| `jit` | `{ maxCodeBytes: 16 * 2 ** 20, reuseModules: true }` sets a per-machine WebAssembly budget and shares identical modules in the same JavaScript realm |
| `hostname`, `env` | name of the machine, environment of all programs |
| `network` | `true`, `false`, or `{ loopback: true }` to let programs reach services of this computer, as 10.0.2.2 or under its own addresses |
| `mounts` | directories of this computer, `[{ host: './site', guest: '/www', readOnly: true }]` (Node) |
| `init` | a program that becomes process 1, like `['/sbin/init']` |
| `onProgress`, `onLog` | hear about downloads, and messages of the kernel |

## Run a program and get its output

```ts
const r = await linux.exec('ls /etc | wc -l');            // a command for the shell
const s = await linux.exec(['ls', '/etc'], { cwd: '/' }); // or a program with arguments
r.stdout; r.stderr; r.exitCode; r.signal;
```

Options: `input` (text, bytes or a stream), `env`, `cwd`, `user`, `timeout` in milliseconds, `signal` (an `AbortSignal`), `maxOutput`, and `encoding: 'bytes'` for output as `Uint8Array`.

`exec` resolves when the program exits, including for a nonzero exit code.
Check `exitCode`, `signal` and `stderr` on the result. Catch a rejected promise
to handle a startup error, timeout or cancellation.

Both `exec` and `spawn` take a copy of the arguments at the call. A direct byte array passed to `exec` is copied at the same time. For large inputs, pass a `ReadableStream` and produce a fresh chunk for each read. The machine releases the reader at EOF and cancels remaining input when the program finishes early.

`maxOutput` applies to each of stdout and stderr separately. The default is 64 MiB per stream.

## Measure a workload

```js
const result = await linux.exec('printf hello | wc -c', {
  limits: { processes: 8, openFiles: 64, cpuTimeMs: 5000, writtenBytes: 1048576 },
});
console.log(result.stdout, result.usage);
```

Pass `limits: {}` to measure a command. Both `exec` and the exit status of `spawn` report usage through the original process's exit. The measurements cover its descendants, including children that change process group.

| Setting | Behaviour |
| --- | --- |
| `processes` | Maximum simultaneous processes including the original. Creating an extra process returns `EAGAIN`. Threads share their process's place. |
| `openFiles` | Per-process descriptor limit including standard streams. The minimum is three. |
| `cpuTimeMs` | Total scheduled user and kernel time. The scheduler checks at accounting boundaries. |
| `writtenBytes` | Total bytes reported by the kernel's descriptor write accounting, including pipes and standard output. The check follows each counted transfer. |

Crossing a CPU or write threshold sends `SIGKILL` to the workload and sets `usage.limitReached`. Usage can include the last CPU interval or transfer in full. `timeout` measures elapsed time. `bytesRead` and `bytesWritten` measure descriptor traffic, with file copies counted on both sides. `peakMemoryBytes` is the largest individual resident set. Treat these as workload controls and use separate isolation for untrusted programs.

## Talk to a program

```ts
const p = linux.spawn(['sh'], { tty: { columns: 80, rows: 24 } });
p.stdout.pipeTo(new WritableStream({ write: (bytes) => { process.stdout.write(bytes); } }));

const keys = p.stdin.getWriter();
await keys.write('ls\n');
p.resize({ columns: 100, rows: 30 });
await keys.write('exit\n');

const { exitCode } = await p.done;
```

`stdin`, `stdout` and `stderr` are web streams. A slow reader slows the program down, so memory stays bounded. `p.exit` resolves when the program ends. `p.done` resolves once the output written by then is available to read or has already been read. A child can keep writing to an inherited stream. `p.kill('SIGINT')` sends a signal. With `tty` the program has a terminal and all output is in `stdout`.

Wait for `writer.write(bytes)` to resolve before reusing a buffer. Each program has up to 1 MiB of unacknowledged stdin and a 1 MiB window for each output stream. For larger output, read both streams while the program runs. When the last byte fills the window exactly, you can await `p.done` and then read all the buffered output.

## Files

```ts
const { files } = linux;
await files.write('/srv/data.json', JSON.stringify({ a: 1 }));  // makes missing directories
await files.readText('/srv/data.json');
await files.list('/srv');                                       // [{ name, type, size, mode, … }]
const tar = await files.pack('/srv');                           // a directory as a tar archive
await files.unpack(tar, '/copy');
```

The archive keeps hard links and extended attributes, including binary values and file capabilities. Image configuration stays on the source disk.

Also `read`, `stat`, `lstat`, `exists`, `mkdir`, `remove`, `rename`, `symlink`, `readlink`, `chmod`, `chown`.

`files.write`, `files.unpack` and `console.write` take a copy of the bytes at the call. You can reuse the buffer immediately. `files.write` also captures its options at the call.

`files.read` and `files.createReadStream` both take a byte `offset` and `length`. Use nonnegative safe integers. The default offset is zero. Omit `length` or set it to `Infinity` to read through the end of the file.

For a large regular file, stream a range or a whole file. Each stream keeps its open file across renames.

```js
await linux.files.createReadStream('/etc/hosts', { offset: 0, length: 128 })
  .pipeTo(linux.files.createWriteStream('/tmp/hosts', { atomic: true, mode: 0o600 }));
```

Reads default to 256 KiB per chunk. Set `chunkSize` from 1 byte to 16 MiB. Both streams accept an abort `signal`. Writes use chunks up to 1 MiB. Ordinary writes become visible as they complete. Choose `append: true` to extend a file.

Choose `atomic: true` to write a sibling file and rename it into place on close. Abort discards the staged replacement. If the parent directory moves, the writer follows it. If a program moves the staged file itself, close reports `ENOENT` and leaves the other files in place.

## Inspect a machine

```js
const { uptimeMs, cpu, memory, processes, io } = await linux.stats();
console.log(uptimeMs, cpu.activeWasmBytes, memory.allocatedPages * memory.pageSize);
console.log(processes.totalStarted, io.pendingInputBytes);
```

Every call returns a fresh sample. Fields ending in `Total` and the process counters `totalStarted` and `totalExited` accumulate from boot.

- `cpu` counts generated regions, WebAssembly bytes, module builds and reuse, compilation time in milliseconds, page decodes and budget evictions. `activeRegions` and `activeWasmBytes` describe the current cache. Regions in one module divide its byte cost. The default code budget is 64 MiB. Zero selects the interpreter. Opting into `reuseModules` enables a cache of up to 128 modules and 4 MiB of module bytes per realm. Each machine supplies its own memory and imports.
- `memory` reports the configured bytes, page size, allocated and free guest pages and file cache bytes. File cache pages count toward allocated pages. The CPU reserves up to 64 MiB separately within the 4 GiB address space. Host RSS covers the whole host process and can include several machines.
- `processes` includes init, guest programs and their children. Running means at least one runnable thread. Sleeping includes blocked processes. Stopped processes and zombies have separate counts.
- `io` measures standard streams at the guest pipes and terminals. Pending bytes await transfer or acknowledgement on open streams. The totals count bytes accepted by guest stdin and delivered from stdout and stderr.

## Clone a prepared filesystem

```js
await linux.files.write('/prepared', 'ready');
const snapshot = await linux.snapshot();
const copies = await snapshot.cloneMany([{ hostname: 'blue' }, { hostname: 'green' }]);
try {
  await copies[0].files.write('/prepared', 'blue');
  console.log(await copies[1].files.readText('/prepared')); // ready
} finally {
  await Promise.all(copies.map((copy) => copy.shutdown()));
}
```

`snapshot()` syncs the root disk and builds an immutable sparse image in memory. `snapshot.size` gives its byte length. Capture runs in one turn, so allow time for a full scan of a raw disk. Quiesce applications first for an application-consistent copy.

`snapshot.clone()` starts fresh processes over the shared image with a private writable layer. The snapshot stays usable after the source shuts down. Each clone takes its own boot settings, including memory, environment, mounts and network. `cloneMany` returns machines in argument order and shuts down successful boots if another boot fails.

## Ports

```ts
const web = await linux.forward({ guest: 80, host: 8080 });
await fetch('http://127.0.0.1:8080/');
web.close();
```

`host: 0` picks a free port, which is then in `web.port`. `protocol: 'udp'` works too.
Shutdown closes forwarded ports and rejects pending requests with `SHUT_DOWN`.

## The end

`await linux.shutdown()` asks all programs to end, gives them two seconds, stores everything and switches the machine off. `await using linux = await boot()` does that at the end of a block.

`linux.ended` resolves when the machine is off. Its reason is `shutdown`, `poweroff`, `restart`, `init` or `panic`. Even when process 1 finishes during boot, you can read its exit code from `linux.ended` and drain the buffered bytes from `linux.console.output`. The console stream then closes.

Close each atomic file writer before shutdown to publish its replacement. Shutdown discards staged writes and reports `SHUT_DOWN` to open file streams. It also releases shared host files and the persistent disk for the next boot.

In Node, each writable disk has one active machine. Relative paths and symbolic links to the disk share the same lock. Use one pathname across processes and workers when a disk has several hard links.

If saving a persistent disk fails, `shutdown()` releases the machine and rejects with a `LinuxError` such as `ENOSPC`. The result of `await linux.ended` includes the same code and message in `diskError`, even when the guest initiated poweroff. A failed `snapshot()` leaves the machine running so you can free space and try again.

## Errors

Handle each `LinuxError` by its `code`. Codes include Linux names like `ENOENT`, or one of `IMAGE_NAME`, `IMAGE_NOT_FOUND`, `IMAGE_ARCHITECTURE`, `IMAGE_DAMAGED`, `NETWORK`, `OUTPUT_LIMIT`, `SHUT_DOWN`, `PANIC`.

```ts
import { LinuxError } from 'linux-typescript';

try {
  await linux.exec(['nosuch']);
} catch (e) {
  if (e instanceof LinuxError && e.code === 'ENOENT') console.log(e.message); // nosuch: no such file or directory
}
```

Use `isLinuxError(error, 'ENOENT')` to narrow a caught value and its `code` in TypeScript. Import the guard from `linux-typescript` or `linux-typescript/errors`.

## Images on this computer

```ts
import { ImageStore } from 'linux-typescript/node';

const store = new ImageStore();          // the one of linux-ts, or a directory of your own
await store.pull('alpine:3.22');
store.list();                            // [{ name, digest, config, size, created }]
await boot({ image: 'alpine:3.22', images: store });
```
