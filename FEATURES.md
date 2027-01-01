# Linux TypeScript features

[Project overview](README.md) · [Quick start](README.md#quick-start) · [CLI](README.md#command-line)

Run riscv64 Linux programs in Node.js or a browser. The same TypeScript kernel powers the library, the command line and the browser worker.

## Running programs

- Start a container image, a root file archive or an existing disk image with [the CLI](docs/cli.md).
- Use [the Node.js library](docs/library.md) to execute commands, read and write files, and connect streams.
- Serve a [browser terminal](docs/browser.md) as a static site with the kernel in a worker.
- Boot [a full system](docs/systems.md) with systemd and persistent storage.

## Kernel and processor

| | |
| --- | --- |
| Processor | RV64GC, interpreted and then compiled to WebAssembly |
| Memory | paging, copy on write, shared mappings, a page cache, swap, overcommit rules |
| Processes | threads, sessions, signals, ptrace, seccomp, scheduling classes, core dumps |
| Files | ext4 with journal and checksums, tmpfs, overlay, FUSE, proc, sysfs, io_uring, inotify, fanotify, locks, access control lists |
| Network | IPv4 and IPv6, TCP with CUBIC and SACK, UDP, raw and packet sockets, netlink, bridges, VLANs, nftables |
| Containers | all eight kinds of namespaces, cgroup v2, seccomp filters, Landlock |
