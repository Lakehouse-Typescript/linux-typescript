# How it works

[Project overview](../README.md) · [Quick start](../README.md#quick-start) · [CLI](../README.md#command-line) · [Features](../FEATURES.md)

One JavaScript thread runs everything: the programs, the kernel below them, and the devices. The memory of the machine is one `WebAssembly.Memory`, and a physical address is an offset in it.

```
 linux-ts, web page          src/cli, src/web
 library                     src/node.ts, src/browser.ts, src/linux.ts
 machine                     src/machine      boot, programs from outside, files, shutdown
 images and disks            src/image        registry, archives, building ext4 disks
┌──────────────────────────────────────────────────────────────┐
│ kernel    src/kernel    processes, signals, time, namespaces  │
│ memory    src/mm        address spaces, page cache, sharing   │
│ files     src/fs        VFS, ext4, tmpfs, overlay, proc, sys  │
│ network   src/net       TCP/IP, netlink, filters, gateway     │
│ terminals src/tty                                             │
├──────────────────────────────────────────────────────────────┤
│ processor src/cpu       RV64GC on WebAssembly                 │
└──────────────────────────────────────────────────────────────┘
 host                        src/host         the only place that knows Node or the browser
```

## Processor

Programs start in a WebAssembly interpreter. The package build generates it ahead of time. Running the TypeScript sources generates it on first use. Each machine has its own memory and interpreter instance. Code that runs often is translated: the blocks of a function become one WebAssembly function, with the registers of the guest in local variables. Memory accesses go through a software TLB, so a hit is a few instructions, and page faults are the business of the kernel, as on real hardware.

A program runs until its time slice is used up, or until it makes a system call or a fault. Then `cpu.run` returns and the kernel takes over.

## Blocking

System calls that may wait are generators. `yield* t.sleep(queue)` parks the task and returns when somebody wakes the queue, or when a signal arrives. Most calls return immediately at the cost of one function call.

Events from outside, like a packet or a key, enter through `kernel.post`. The machine sleeps when every program is idle.

## Files

`src/fs/vfs.ts` has the contracts: a filesystem provides inodes, and the common layer does paths, permissions, mounts, locks and notices. The page cache holds the content of files in the memory of the machine, so mappings and reads see the same bytes.

The ext4 driver reads and writes the format of the standard tools: extents, hashed directories, checksums, a journal that is replayed after a crash. Disks go to `e2fsck`, or to a loop mount on another computer, as they are.

Images are stored as sparse disks. Omit `--disk` to route all writes to a second, initially empty disk layered over the image.

## Network

The stack ends in a virtual network card. On the other side of it a gateway answers DHCP and DNS and turns connections into sockets of the host, using ordinary user privileges. In a browser the same gateway talks over a WebSocket to the relay in `linux web`.

## Browser

`src/machine/backend.ts` is the interface between library and machine. In Node both are in one thread. In a browser `src/machine/remote.ts` carries it over a message port to a worker.
