# Linux TypeScript — Run RISC-V Linux in Node.js and browsers

Run unmodified RISC-V Linux programs from container images in Node.js and browsers with a TypeScript kernel. Start an Alpine shell or boot a full system. The runtime compiles RISC-V instructions to WebAssembly as programs run.

[Quick start](#install) · [Memory mappings](#exercise-memory-mappings) · [Features](https://github.com/Lakehouse-Typescript/linux-typescript/blob/main/FEATURES.md) · [Command line](#command-line) · [Library](#library) · [Browser](#browser)

```
$ linux run alpine
/ # uname -sm
Linux riscv64
```

* **Real programs.** Alpine, Debian, Python, PostgreSQL, nginx, Node.js, Java: the riscv64 builds from Docker Hub run as they are.
* **Whole systems.** Ubuntu boots with systemd, and Docker and Podman run containers in it. [How to](docs/systems.md)
* **A real kernel.** Processes, signals, virtual memory, ext4 with a journal, TCP/IP, terminals, namespaces, control groups. 99.7% of the system call tests of the Linux Test Project that pass on Linux 6.18 also pass here. [Compared with Linux](docs/development.md#compared-with-linux)
* **Fast.** Programs are compiled to WebAssembly while they run. A shell in Alpine is up in half a second, in Node and on a web page.
* **Self-contained.** Runs as a regular user in pure TypeScript with zero runtime dependencies.

## Install

Use Node.js 22.18 or later. Install the package in your project for the library and the local CLI.

```sh
npm install linux-typescript
npx linux run alpine uname -sm
```

The first run downloads the Alpine image from Docker Hub. The command prints `Linux riscv64`.

## Command line

The installed command is `linux`. Its aliases are `linux-ts` and `linux-typescript`.

Use `npx linux` for a local install, or install the command globally with `npm install -g linux-typescript`.

```bash
linux run alpine
```

```bash
linux run -p 8080:80 -v ./site:/www python:3-slim python3 -m http.server 80 -d /www
```

```bash
linux web alpine
```

`run` works like `docker run --rm`: the image is downloaded once, the program gets your terminal, and changes are gone afterwards. With `--disk my.img` everything is kept in an ext4 disk image that other tools can read too. `web` opens a page with a terminal where the machine runs inside the browser. [All commands](docs/cli.md)

## Library

Save this example as `example.mjs` and run `node example.mjs`.

```js
import { boot } from 'linux-typescript';

const linux = await boot({ image: 'alpine' });

try {
  const { stdout } = await linux.exec('cat /etc/os-release | head -1');
  console.log(stdout); // NAME="Alpine Linux"

  await linux.files.write('/hello.sh', 'echo hello from $(uname -m)');
  console.log((await linux.exec(['sh', '/hello.sh'])).stdout); // hello from riscv64
} finally {
  await linux.shutdown();
}
```

Use the same booted machine for a sequence of commands. The file written
through `linux.files` is visible to the next `exec`, and you pay the boot
cost once. Keep `shutdown()` in `finally` so it runs if a command throws.

Programs with a terminal, streams, shared folders, ports, disks: [the library](docs/library.md).

## Browser

Browser-aware bundlers select the browser build from the root import below.
For a manual setup, bundle `linux-typescript/worker` as a web worker and
[pass it to `boot`](docs/browser.md). The worker keeps the page responsive.

```ts
import { boot } from 'linux-typescript';

const linux = await boot({ image: '/alpine.disk' });
document.body.textContent = (await linux.exec('uname -a')).stdout;
```

`linux export -o alpine.disk alpine` makes that file, and any static host can serve it. `linux web --output site alpine` writes a whole site with a terminal. [More about browsers](docs/browser.md)

## What is inside

| | |
| --- | --- |
| Processor | RV64GC, interpreted and then compiled to WebAssembly |
| Memory | paging, copy on write, shared mappings, a page cache, swap, overcommit rules |
| Processes | threads, sessions, signals, ptrace, seccomp, scheduling classes, core dumps |
| Files | ext4 with journal and checksums, tmpfs, overlay, FUSE, proc, sysfs, io_uring, inotify, fanotify, locks, access control lists |
| Network | IPv4 and IPv6, TCP with CUBIC and SACK, UDP, raw and packet sockets, netlink, bridges, VLANs, nftables |
| Containers | all eight kinds of namespaces, cgroup v2, seccomp filters, Landlock |

[Whole systems](docs/systems.md) · [How it works](docs/architecture.md) · [Where the code comes from](docs/provenance.md) · [Development](docs/development.md)

## Handle errors

Import `LinuxError` and `isLinuxError` from `linux-typescript` or
`linux-typescript/errors`. Use `isLinuxError(error, 'ENOENT')` to narrow a
caught value and its `code` in TypeScript. The guard checks the error class
and the exact code.

## Exercise memory mappings

Compare a mapping that crosses a gap with one that ends at a file boundary.
The memory suite also checks range arithmetic and process creation under
memory pressure.

```sh
npm ci
node --experimental-strip-types --test test/kernel/memory.test.ts
```

## License

Apache-2.0
