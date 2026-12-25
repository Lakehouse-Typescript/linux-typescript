# linux-typescript

A Linux-compatible kernel written in TypeScript. It runs unmodified Linux programs, straight from container images, in Node and in the browser.

```
$ linux-ts run alpine
/ # uname -sm
Linux riscv64
```

* **Real programs.** Alpine, Debian, Python, PostgreSQL, nginx, Node.js, Java: the riscv64 builds from Docker Hub run as they are.
* **Whole systems.** Ubuntu boots with systemd, and Docker and Podman run containers in it. [How to](docs/systems.md)
* **A real kernel.** Processes, signals, virtual memory, ext4 with a journal, TCP/IP, terminals, namespaces, control groups. 99.7% of the system call tests of the Linux Test Project that pass on Linux 6.18 also pass here. [Compared with Linux](docs/development.md#compared-with-linux)
* **Fast.** Programs are compiled to WebAssembly while they run. A shell in Alpine is up in half a second, in Node and on a web page.
* **Self-contained.** No native code, no root rights, no runtime dependencies.

## Command line

Needs Node 22.18 or later.

```bash
linux-ts run alpine
```

```bash
linux-ts run -p 8080:80 -v ./site:/www python:3-slim python3 -m http.server 80 -d /www
```

```bash
linux-ts web alpine
```

`run` works like `docker run --rm`: the image is downloaded once, the program gets your terminal, and changes are gone afterwards. With `--disk my.img` everything is kept in an ext4 disk image that other tools can read too. `web` opens a page with a terminal where the machine runs inside the browser. [All commands](docs/cli.md)

## Library

```ts
import { boot } from 'linux-typescript';

const linux = await boot({ image: 'alpine' });

const { stdout } = await linux.exec('cat /etc/os-release | head -1');
console.log(stdout); // NAME="Alpine Linux"

await linux.files.write('/hello.sh', 'echo hello from $(uname -m)');
console.log((await linux.exec(['sh', '/hello.sh'])).stdout); // hello from riscv64

await linux.shutdown();
```

Programs with a terminal, streams, shared folders, ports, disks: [the library](docs/library.md).

## Browser

The same code runs on a page. The machine lives in a worker, so the page stays responsive.

```ts
import { boot } from 'linux-typescript';

const linux = await boot({ image: '/alpine.disk' });
document.body.textContent = (await linux.exec('uname -a')).stdout;
```

`linux-ts export -o alpine.disk alpine` makes that file, and any static host can serve it. `linux-ts web --output site alpine` writes a whole site with a terminal. [More about browsers](docs/browser.md)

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

## License

Apache-2.0
