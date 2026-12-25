# The library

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

A program that ends with an error is a normal result. A program that cannot be started, takes too long or is aborted makes the promise fail.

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

`stdin`, `stdout` and `stderr` are web streams. A slow reader slows the program down, so memory stays bounded. `p.exit` resolves when the program ends, `p.done` when its output has ended too. `p.kill('SIGINT')` sends a signal. With `tty` the program has a terminal and all output is in `stdout`.

## Files

```ts
const { files } = linux;
await files.write('/srv/data.json', JSON.stringify({ a: 1 }));  // makes missing directories
await files.readText('/srv/data.json');
await files.list('/srv');                                       // [{ name, type, size, mode, … }]
const tar = await files.pack('/srv');                           // a directory as a tar archive
await files.unpack(tar, '/copy');
```

Also `read`, `stat`, `lstat`, `exists`, `mkdir`, `remove`, `rename`, `symlink`, `readlink`, `chmod`, `chown`.

## Ports

```ts
const web = await linux.forward({ guest: 80, host: 8080 });
await fetch('http://127.0.0.1:8080/');
web.close();
```

`host: 0` picks a free port, which is then in `web.port`. `protocol: 'udp'` works too.

## The end

`await linux.shutdown()` asks all programs to end, gives them two seconds, stores everything and switches the machine off. `await using linux = await boot()` does that at the end of a block.

`linux.ended` resolves when the machine is off, with the reason: `shutdown`, `poweroff`, `restart`, `init` or `panic`.

## Errors

What goes wrong is a `LinuxError` with a `code`: names of Linux like `ENOENT`, or one of `IMAGE_NAME`, `IMAGE_NOT_FOUND`, `IMAGE_ARCHITECTURE`, `IMAGE_DAMAGED`, `NETWORK`, `OUTPUT_LIMIT`, `SHUT_DOWN`, `PANIC`.

```ts
import { LinuxError } from 'linux-typescript';

try {
  await linux.exec(['nosuch']);
} catch (e) {
  if (e instanceof LinuxError && e.code === 'ENOENT') console.log(e.message); // nosuch: no such file or directory
}
```

## Images on this computer

```ts
import { ImageStore } from 'linux-typescript/node';

const store = new ImageStore();          // the one of linux-ts, or a directory of your own
await store.pull('alpine:3.22');
store.list();                            // [{ name, digest, config, size, created }]
await boot({ image: 'alpine:3.22', images: store });
```
