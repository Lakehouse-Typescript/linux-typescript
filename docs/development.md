# Development

[Project overview](../README.md) · [Quick start](../README.md#quick-start) · [CLI](../README.md#command-line) · [Features](../FEATURES.md)

Node runs the sources directly:

```bash
npm install
```

```bash
node src/cli.ts run alpine
```

| | |
| --- | --- |
| `npm run typecheck` | the compiler as a linter |
| `npm test` | everything in `test/`. Parts that need Docker Hub, `e2fsck` or Playwright run where these exist |
| `npm run build` | `dist/`, with the page of `linux web` |
| `node tools/boot.ts -t rootfs.tar.gz ls` | a program with a trace of its system calls |
| `node --expose-gc tools/runtime-bench.ts 16 256` | local shell, CPU, transfer and memory measurements for 16 batches of 64 jobs and a 256 MiB round trip |
| `node --expose-gc tools/retention.ts 100` | check that guest memory is collected across 100 shutdowns while keeping public handles and errors |
| `node tools/sqlite-recovery.ts` | verify a million SQLite rows after a guest writer exits mid-transaction and a clone reopens its disk |
| `node tools/postgres-recovery.ts` | run four PostgreSQL writers, stop the server immediately and verify every row after reopening the disk |
| `node tools/guest-runtimes.ts` | exchange 1 MiB between guest Node.js and Java NIO using Alpine packages and host `javac` 11 or later |
| `node tools/cpu-bench.ts` | speed of the processor |
| `node tools/exec-bench.ts` | median time to launch and reap a static program with zero or 1,000 extra arguments |
| `node tools/work-bench.ts` | time to run posted and deferred kernel callbacks in bursts and chains |
| `node tools/uring-bench.ts` | time to drain io_uring overflow completions, callbacks and provided buffer lists after a burst |
| `node tools/mqueue-bench.ts` | time to fill and drain POSIX message queues by size and priority distribution |
| `node tools/signals-bench.ts` | CPU time to queue and read real-time signals through signalfd, by batch size and signal number distribution |
| `node tools/msg-bench.ts` | CPU time to fill and drain System V queues in arrival order, by exact type and by lowest eligible type |
| `node tools/aio-bench.ts` | time to read completed asynchronous writes with io_getevents by batch size |
| `node tools/epoll-bench.ts` | epoll wait times by batch size and time to close a busy epoll file |
| `node tools/pipe-bench.ts` | CPU time to drain borrowed pipe pages with reads, FIONREAD and splice to a memory file |
| `node tools/unix-bench.ts` | Time to drain Unix stream and datagram queues with one-byte reads, with FIONREAD on and off |
| `node tools/files-bench.ts` | copying, listing and marking sparse and dense file descriptor tables |
| `node tools/inotify-bench.ts` | speed of file notification bursts and FIONREAD |
| `node tools/fanotify-bench.ts` | CPU time to queue and read bursts of named file events |
| `node tools/syslog-bench.ts` | CPU time to append, count unread bytes, take snapshots and read a line with a full kernel log |
| `node tools/getdents-bench.ts` | CPU time per getdents64 scan of small and large tmpfs directories with different buffer sizes |
| `node tools/tmpfs-bench.ts` | time to walk data and holes in sparse files and read directories on tmpfs |
| `node tools/riscv-tests.ts` | the official instruction tests, from a checkout with binaries |
| `node tools/ltp.ts` | the Linux Test Project, from a build for riscv64 |

## Exercise memory mappings

Run `node --experimental-strip-types --test test/kernel/memory.test.ts` to compare mappings across a gap and at a file boundary. The suite also checks range arithmetic and process creation under memory pressure.

## Compared with Linux

Behaviour is measured against a real system: the same programs run there and here, and their output is compared.

| | |
| --- | --- |
| Linux Test Project, system calls | 1363 of 1366 programs that pass on Linux 6.18 pass here |
| Open POSIX test suite | the same results as Linux in 1631 of 1636 programs |
| pjdfstest | the same results on ext4, tmpfs and overlay, 8,799 checks |
| riscv-tests | all of the official instruction tests for RV64GC |
| stress-ng | about 350 stressors |
| Disks | clean under `e2fsck`, and Linux mounts and boots them |
| `test/net/recorded` | the output of network programs on Linux, which the tests compare with |

[Working rules](rules.md) · [Where the code comes from](provenance.md)
