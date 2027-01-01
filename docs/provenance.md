# Where the code comes from

[Project overview](../README.md) · [Quick start](../README.md#quick-start) · [CLI](../README.md#command-line) · [Features](../FEATURES.md)

Every part of this kernel is written from a public document or from watching how
a real Linux system behaves. The implementation uses only those sources and keeps Linux kernel source out of the research process.
This table names the document behind each part.

| Part | Written from |
| --- | --- |
| System call numbers and structure layouts for riscv64 | musl libc headers (MIT), man-pages section 2 |
| Processor | RISC-V Unprivileged ISA specification, WebAssembly core specification, IEEE 754 |
| Processor setup and switch loops | Designed here from the existing processor, traces of the programs in `tools/cpu-bench.ts` and comparisons with the interpreter |
| Interpreter dispatch, code page checks and boxed singles | RISC-V instruction behaviour, the WebAssembly core specification and traces of local guest programs |
| Code page checks on process switches | Existing page table walker and jump cache, checked with colliding and remapped pages and measured with `tools/cpu-bench.ts switching` |
| Shared register stores on faults | The existing compiler's register sets, checked against the guest registers at successive faulting loads |
| Jumps with compilation disabled | Existing interpreter and time slice rules, measured with `tools/cpu-bench.ts` |
| Packaged interpreter modules | The same WebAssembly generator used when running the TypeScript sources |
| Common file layer, credentials | man-pages: open(2), path_resolution(7), inode(7), xattr(7), credentials(7), capabilities(7), user_namespaces(7) |
| Sockets, addresses, socket options | man-pages: socket(2), socket(7), ip(7), ipv6(7), send(2), recv(2), cmsg(3), numbers from musl headers, edge cases from programs run on a real system |
| IPv4, ARP, ICMP, IGMP, fragments | RFC 791, 792, 815, 826, 1122, 1191, 1812, 2113, 2236, 3168, 3376, 3678, 5227, 6864, icmp(7), arp(7), answers and counters of a real system for about 300 packets, including malformed packets and all IP options |
| IPv6, neighbour discovery, ICMPv6, MLD | RFC 8200, 2292, 2710, 2711, 3542, 3590, 3678, 3810, 4291, 4443, 4861, 4862, 4942, 5722, 6724, 6946, 7112, 7217, 7527, 8201; edge cases, netlink messages, settings, and the answers and counters for about 700 packets from programs run on Linux 7.0 for riscv64 in QEMU |
| Routers: solicitations, advertisements, redirects, automatic and temporary addresses | RFC 4191, 4861, 4862, 5453, 6980, 7217, 7559, 8781, 8981, `Documentation/networking/ip-sysctl.rst`; times, order of messages and the choice between routers from programs run on Linux 7.0 for riscv64 in QEMU |
| UDP, raw and ping sockets | RFC 768, 3828, 6935, udp(7), udplite(7), raw(7), icmp(7) |
| TCP | RFC 9293, 5681, 6298, 6582, 7323, 2018, 2883, 6675, 6937, 8985, 9438, 5961, 6528, 3522, 3168, tcp(7), segments that a real system answers with and how long it waits |
| Packet sockets with rings and fanout, classic BPF, programs on sockets | packet(7), structure layouts from the user headers, ring contents and errors observed with a C program on a real system, socket(7), what programs see and decide on every kind of socket of a real system, McCanne and Jacobson: The BSD Packet Filter (1993) |
| Programs of control groups on packets, routes of SO_DONTROUTE, counters of raw messages | systemd.resource-control(5), socket(7), when programs are asked, what they are told and what the sender hears, all observed with programs on a real system |
| Unix sockets | unix(7), queue lengths and errors observed on a real system |
| Unix socket reads, descriptor passing and queue lengths | Compared recvmsg, readv, SCM_RIGHTS, SO_PEEK_OFF, SO_INQ and FIONREAD with programs run on Linux 6.18.64. Adapted the TypeScript queue and measured it with `tools/unix-bench.ts` |
| /proc/net and network sysctls | proc(5), Documentation/networking/ip-sysctl.rst, files of a real system |
| Bridge, VLAN, macvlan, ipvlan, veth, tun | IEEE 802.1D, 802.1Q and 802.1ad as described in public texts, Documentation/networking/tuntap.rst and ipvlan.rst, ip-link(8), bridge(8), behaviour of a real system |
| Netlink: routes, links, addresses, rules, neighbours, diagnostics, uevents, generic | netlink(7), rtnetlink(7), sock_diag(7), RFC 3549, Documentation/userspace-api/netlink, messages exchanged by `ip`, `bridge` and `ss` with a real system, news that a real system sends when links change |
| Packet filter: nf_tables, extensions of iptables, connection tracking, NAT | nft(8), iptables(8), iptables-extensions(8), conntrack(8), constants and layouts in the uapi headers, Documentation/networking/{nf_conntrack-sysctl,tproxy}.rst, RFC 5382, messages exchanged by `nft`, `iptables` and `conntrack` with a real system, counters of about 110 expressions there |
| Gateway, DHCP and DNS servers, NAT to the host | RFC 2131, 2132, 1035, 6303, 6761, 6891, 4787. The addresses follow the user network of QEMU as its manual describes it |
| Browser relay | RFC 6455, a protocol of our own |
| Terminal page, web server, disks in the browser | the HTML, Fetch and File System standards of the WHATWG, the manual of xterm.js |
| Outputs in test/net/recorded | written by the scripts next to them on a real 6.18 system |
| Device ioctls | netdevice(7), arp(7), answers of a real system |
| VLAN tags beside a frame, frames for foreign VLANs | IEEE 802.1Q, packet(7), nft(8), frames recorded on a real system |
| Mount tree, mount calls | mount(2), umount(2), pivot_root(2), mount_setattr(2), mount_namespaces(7), the kernel document on shared subtrees |
| tmpfs, page cache, regular files | tmpfs(5), read(2), write(2), fallocate(2), mmap(2), posix_fadvise(2) |
| Cached reads and short overwrites | Existing TypeScript page cache and IoBuf. Compared pwritev with a faulting second buffer on Linux 6.18.64 and in a RISC-V guest |
| Sparse tmpfs seeks | Designed here from the resident and swapped page maps. Checked SEEK_DATA and SEEK_HOLE in a guest and measured with `tools/tmpfs-bench.ts` |
| Directory reads and retries | Compared getdents64 at a protected page boundary on Linux 6.18.64. Checked 64-bit directory offsets with a FUSE server in a RISC-V guest and measured batches with `tools/getdents-bench.ts` |
| tmpfs directory positions | Designed here from the existing tmpfs and DirectoryFile code, measured with `tools/tmpfs-bench.ts` |
| Page cache ranges for writeback, eviction and ext4 FIEMAP | Designed here from the existing page cache and measured with `tools/ext4-bench.ts` |
| Writeback retries | Existing page cache and frame accounting, checked by failing ext4 writes, reclaiming clean pages and comparing the data after a retry and remount |
| ext4, ext3, ext2: layout, journal, checksums | the kernel documents on the ext4 disk layout and on ext4 mount options, ext4(5), mke2fs(8), images made and checked with mke2fs, debugfs, dumpe2fs and e2fsck |
| Block size of test images | Compared the defaults for small images in Debian's mke2fs.conf with explicit block sizes using e2fsprogs 1.47.2 |
| ext4: journal write buffer | Designed here from the existing journal, measured with `tools/ext4-bench.ts` and checked with e2fsck |
| Directory name comparisons and whole-page disk transfers | Local measurements with the ext4 benchmark, checked against directory entries and disk contents |
| ext4: name hashes | RFC 1320 for MD4, Wheeler and Needham: TEA, a Tiny Encryption Algorithm (1994), compared with the dx_hash command of debugfs |
| ext4: details the documents leave open | loop mounts on a real system: sizes in statfs, limits of links and times, device numbers, error numbers, sharing of attributes, what fsync(2) and fdatasync(2) keep after a crash. Allocation, caching and the undo of failed operations are designed here |
| ext4: extents for FIEMAP | answers of the ioctl and of filefrag(8) on loop mounts of a real system |
| ext4: reported errors, the option `abort`, flags and chattr +e | the kernel document on ext4 mount options, fanotify(7), chattr(1), events and answers of ioctls on loop mounts of a real system, some of them damaged with debugfs. The conversion between kinds of maps is designed here |
| Pipes, FIFOs, splice | pipe(7), fifo(7), splice(2), tee(2), vmsplice(2) |
| Pipe reads, byte counts and splices to files | Designed here with the existing TypeScript queue and IoBuf. Checked packet boundaries, partial writes, borrowed pages, blocked sockets, transfer lengths, read-only offsets and SIGPIPE on Linux 6.18.64. Measured with `tools/pipe-bench.ts` |
| File locks and leases | fcntl(2), flock(2) |
| inotify, directory notices | inotify(7), fcntl(2) |
| inotify queue, byte counts and record reuse | IoBuf copy rules in this project, FIONREAD and record padding checked on Linux |
| fanotify | fanotify(7), fanotify_init(2), fanotify_mark(2) of man-pages 6.17, constants from sys/fanotify.h of musl, probe programs run on a real system |
| fanotify queue and record reuse | Designed here using the existing fanotify layout and IoBuf copy rules. Compared event bytes with the previous implementation |
| Memory policies, which neighbouring maps become one | mbind(2), get_mempolicy(2), set_mempolicy(2), numa(7), the shapes of maps and the errors on a real 6.18 system |
| Memory: address spaces, faults, mapping calls | mmap(2), mremap(2), mprotect(2), madvise(2), mlock(2), brk(2), proc(5) on overcommit |
| Processes, threads, waiting | clone(2), clone3 in clone(2), _exit(2), wait(2), credentials(7), pthreads(7), set_robust_list(2), pidfd_open(2) |
| Program start | execve(2), elf(5), getauxval(3), vdso(7), System V ABI for ELF, RISC-V ELF psABI, the document on binfmt_misc |
| Initial stack and program launch benchmark | Existing ELF loader and byte string layout, checked by reading the initial stack and running a static program that returns its argument count in `tools/exec-bench.ts` |
| Signals | signal(7), sigaction(2), sigaltstack(2), sigreturn(2), rt_sigqueueinfo(2), signalfd(2); register layout from musl headers |
| Pending signal order and signalfd reads | Existing TypeScript signal delivery, timer and ptrace interfaces. Compared short readv copies and pending signals after retry on Linux 6.18.64. Measured with `tools/signals-bench.ts` |
| Futexes | futex(2), get_robust_list(2), Documentation/locking/pi-futex.rst. Who gets which priority when, and what the lock word holds, was measured on a real system |
| Scheduling | sched(7), sched_setattr(2), setpriority(2), ioprio_set(2). The run queue is designed here: weighted fair shares in a heap. When in a period real-time programs make room was measured on a real system |
| Clocks and timers | time(7), clock_getres(2), clock_nanosleep(2), timer_create(2), timerfd_create(2), adjtimex(2) |
| Posted and deferred kernel work | Designed here from the existing kernel loop. Measured with `tools/work-bench.ts` |
| Waiting for files | poll(2), select(2), epoll(7), eventfd(2) |
| Sparse file descriptors and pselect6 | Designed here from the existing descriptor table. Checked FDSize and select after dup2, close and fork on Linux 6.18.64. Measured with `tools/files-bench.ts` |
| epoll ready queue | Designed here from the existing wait queues. Event order, empty masks and failed copies checked on Linux 6.18.64. Measured with `tools/epoll-bench.ts` |
| Nested epoll watches | epoll_ctl(2), repeated eventfd writes and chains built in different orders on Linux 6.18.64 |
| Tracing and filters | ptrace(2), seccomp(2), the kernel document on seccomp filters |
| Namespaces | namespaces(7), pid_namespaces(7), user_namespaces(7), uts_namespaces(7), time_namespaces(7), setns(2), unshare(2), ioctl_ns(2) |
| Terminals | termios(3), ioctl_tty(2), vhangup(2), pty(7), credentials(7), POSIX.1-2017 chapter 11; hangups, flushing, stopped output and locked settings tried on a real 6.18 system |
| Device files, loop devices | null(4), random(4), loop(4), tty(4), kmsg in the kernel's ABI documents |
| Kernel log reads, snapshots and wraparound | syslog(2), existing /dev/kmsg behavior and guest tests with short buffers and inaccessible pages |
| Limits, machine information | getrlimit(2), sysinfo(2), syslog(2), reboot(2), uname(2), the kernel document on riscv hwprobe |
| Archives | POSIX.1-2017 pax interchange format, the GNU tar manual |
| Signed timestamps and large dates in archives | [GNU tar 1.35, Appendix E](https://www.gnu.org/software/tar/manual/tar.pdf#page=222), archives created and listed by GNU tar, and nanosecond round trips through pax |
| Archive input and temporary storage | Local file descriptor counts across repeated image imports, controlled async iterators and the existing scratch storage interface |
| Short archive reads | Plain and gzip images with pax names, using a Node buffer refilled between reads and a decoder that queues input |
| Container images | OCI image, distribution and image layout specifications, the token authentication document of the distribution project, the image format that `docker save` documents |
| Whiteouts in image layers | [OCI image layer changesets](https://github.com/opencontainers/image-spec/blob/main/layer.md#whiteouts), checked with named and opaque markers before and after nested entries on tmpfs and ext4 |
| Sparse disks | an own format, described in `src/fs/sparse-disk.ts` |
| Shared directories | lstat(2), openat(2), statfs(2), the volumes chapter of the Docker manual, trials with a real host |
| The proc filesystem | proc(5), user_namespaces(7) on id maps, the kernel documents on proc and the sysctl directories; layouts compared with the output of a real 6.18 system |
| POSIX message priorities | mq_send(3), mq_receive(3), priority limits observed on Linux 6.18, the existing TypeScript heap and `tools/mqueue-bench.ts` |
| System V message selection | Signed 64-bit selectors checked on Linux with msgget(2), msgsnd(2) and msgrcv(2). Arrival order and per-type queues use the existing TypeScript heap for the lowest type. |
| System V IPC, POSIX message queues | sysvipc(7), shmget(2), shmop(2), shmctl(2), semget(2), semop(2), semctl(2), msgget(2), msgop(2), msgctl(2), mq_overview(7), mq_open(3), mq_notify(3), getrlimit(2); id numbers and error order observed on a real 6.18 system |
| Asynchronous I/O contexts | io_setup(2), io_submit(2), io_getevents(2), io_cancel(2), io_destroy(2) |
| AIO completion queue | Designed here. Checked retries after a failed copy and partial counts after a wait on Linux 6.18.64. Measured with `tools/aio-bench.ts` |
| Keys and keyrings | keyrings(7), add_key(2), request_key(2), keyctl(2), session-keyring(7), user-keyring(7), user-session-keyring(7), persistent-keyring(7); permissions, errors and /proc/keys compared with a real 6.18 system |
| Guard pages, reports about address ranges | madvise(2), the kernel document on proc (PROCMAP_QUERY), programs run on a real 6.18 system |
| Core dumps | core(5), elf(5), `Documentation/admin-guide/sysctl/kernel.rst`, the note types that gdb and readelf show for cores of a real system |
| Control groups | cgroups(7), cgroup_namespaces(7), the kernel document "Control Group v2", files of a real 6.18 system |
| Which cached pages go under memory.min and memory.low | the kernel document "Control Group v2": a parent's protection is shared by what the children use of theirs, and the overage decides how much each gives |
| The sys filesystem | sysfs(5), the kernel's ABI documents, files of a real 6.18 system |
| Watching files of proc, sys and control groups; pressure triggers | poll(2), epoll_ctl(2), proc(5), the kernel documents "Control Group v2" and `Documentation/accounting/psi.rst`; which files can be watched and what they answer tried on a real 6.18 system |
| /proc/config.gz | proc(5), RFC 1951 and RFC 1952 for the compression |
| Process descriptors: PIDFD_GET_INFO | pidfd_open(2), ioctl_pidfd(2), programs run on a real 6.18 system |
| Responses from anonymous files, handles of processes and namespaces | open_by_handle_at(2), ioctl_eventpoll(2), xattr(7), fcntl(2), programs that make every call on every kind of file, run on real systems with 6.17 and 6.18 |
| Landlock | landlock(7), landlock_create_ruleset(2), landlock_add_rule(2), landlock_restrict_self(2), `Documentation/userspace-api/landlock.rst`, `Documentation/security/landlock.rst`, programs run on a real 6.18 system |
| statmount and listmount, open_tree_attr, ioctls of mount namespaces | statmount(2), listmount(2), open_tree(2), mount_setattr(2) of man-pages 6.17, programs run on a real 6.18 system |
| file_getattr and file_setattr | ioctl_xfs_fsgetxattr(2), programs run on a real 6.18 system with tmpfs and ext4 |
| Mounts with mapped owners, capabilities of files in user namespaces | `Documentation/filesystems/idmappings.rst`, mount_setattr(2), capabilities(7), programs run on a real 6.18 system |
| Page faults answered by programs | man-pages: userfaultfd(2), ioctl_userfaultfd(2), UFFDIO_*(2const), `Documentation/admin-guide/mm/userfaultfd.rst`, `Documentation/admin-guide/mm/pagemap.rst`, messages and results of programs run on a real 6.18 system |
| Overlay filesystem | `Documentation/filesystems/overlayfs.rst`, layouts of layers, messages and results of programs run on a real 6.18 system |
| Mounts stacked on a root directory | programs run on a real 6.18 system |
| Security module list and securityfs | `Documentation/userspace-api/lsm.rst`, programs run on a real 6.18 system |
| BPF: instructions, checker, maps, helpers, bpf(2) | RFC 9669, bpf(2), bpf-helpers(7), `Documentation/bpf/`, `Documentation/userspace-api/ebpf/`, numbers and layouts from github.com/cilium/ebpf (MIT), results and messages of about 1,100 calls on a real 6.18 system. The rules for ranges of numbers are our own and were checked with random values |
| Device and packet rules of control groups, the bpf filesystem | cgroups(7), the kernel document "Control Group v2", bpf(2), programs run on a real 6.18 system |
| openat2 | openat2(2), programs run on a real 6.18 system |
| Partition tables | UEFI specification for GPT, the public MBR layout, sfdisk(8), BLKPG and BLKRRPART as seen on a real system |
| Block device ioctls, loop devices, FIEMAP | loop(4), ioctl(2) pages, `Documentation/filesystems/fiemap.rst`, programs run on a real system |
| /proc/kpagecount, kpageflags, kpagecgroup, pagemap | `Documentation/admin-guide/mm/pagemap.rst` |
| Swap: areas, what /proc and smaps show, discarding, MADV_PAGEOUT and MADV_FREE | swapon(2), mkswap(8), madvise(2), proc(5), `Documentation/admin-guide/mm/pagemap.rst`, `Documentation/admin-guide/sysctl/vm.rst`, the kernel document "Control Group v2"; header layout, messages and error order from programs run on a real 6.18 system |
| Which pages go when memory runs short | the clock algorithm of textbooks: pages that were used since the last round stay for one more |
| Process accounting | acct(2), acct(5), proc(5), records of a real 6.18 system |
| io_uring | io_uring(7), io_uring_setup(2), io_uring_enter(2), io_uring_register(2) and the manual pages of the library liburing, numbers and layouts from github.com/tokio-rs/io-uring (MIT), about 900 results of small programs on a real 6.18 system; checked with the tests of liburing |
| io_uring overflow and callbacks | Adapted the existing TypeScript kernel work queue. Checked with in-memory rings and measured with `tools/uring-bench.ts` |
| io_uring provided buffers | recv(2), io_uring_prep_recv(3), io_uring_prep_send(3), io_uring_prep_provide_buffers(3), io_uring_register_buf_ring(3) and the existing TypeScript queue. Checked with guest sockets, pipes and in-memory rings. Measured with `tools/uring-bench.ts` |
| FUSE | fuse(4), `Documentation/filesystems/fuse/fuse.rst`, `fuse-io.rst` and `fuse-passthrough.rst`, numbers and layouts from the library part of github.com/cberner/fuser (MIT), 16 small programs that record what a real 6.18 system asks its server; tried with sshfs, fuse-overlayfs, squashfuse and bindfs |
| Pipes that refer to pages: vmsplice, splice, tee, sendfile | splice(2), vmsplice(2), tee(2), pipe(7), six small programs on a real 6.18 system, one of them with 4800 random steps |
| mseal, droppable mappings, secret memory | `Documentation/userspace-api/mseal.rst`, memfd_secret(2), programs run on real systems with 6.17 and 6.18 |
| Events of processes, statistics of tasks | `Documentation/driver-api/connector.rst`, `Documentation/accounting/taskstats.rst` and `taskstats-struct.rst`, layouts of the Go packages vishvananda/netlink (Apache-2.0) and golang.org/x/sys (BSD), messages of a real 6.18 system |
| System calls that a program handles itself | `Documentation/admin-guide/syscall-user-dispatch.rst`, programs run on a real 6.18 system |
| Program input, output, stream ownership and cleanup | Local Node and Chromium experiments with Web Streams, reusable byte arrays and controlled transfer acknowledgements |
| Output at the stream window boundary | Existing pipe and terminal readiness flags, checked with Alpine programs filling stdout, stderr and a terminal before the first read |
| File ranges and ownership of file, archive and console input | Existing file stream range checks and process input conventions, checked with reusable byte views and Alpine in Node and over a message channel |
| Queued process streams and partial terminal reads | Existing TypeScript work queue and terminal byte queue, checked with Alpine cat, controlled output bursts and short copies in guest memory |
| Guest memory after shutdown | Local Node heap snapshots and repeated boots with weak references to guest memory |
| Init exit status and console completion | Short-lived Alpine init programs in Node, over a message channel and in Chromium, plus CLI runs with redirected output |
| Startup and shutdown cleanup | Local experiments with missing mounts, shared host file handles, failed port forwards and interrupted atomic writes on a persistent disk |
| Sparse disk recovery | The existing disk format and in-memory simulations of failed flushes and interrupted header writes |
| File streams, snapshots and group cloning | The existing file operations, sparse disk format and copy-on-write overlays, exercised with independent Alpine guests |
| Atomic writes during directory moves | Existing directory references and relative file operations, checked with Alpine renames, aborts and persistent disk shutdown |
| Large directories in the library | Existing directory iteration, checked by listing, packing and removing 150,000 names in a guest tmpfs directory |
| Machine statistics and workload limits | Existing scheduler, process, descriptor and page accounting, checked with guest shells and the local workload benchmark |
| Code budgets and module reuse | The local WebAssembly generator, byte comparisons and independent processor tests |
| Storage failure tests | The existing ext4 crash disk, simulated write and flush errors and e2fsck |
| Guest runtime and database checks | Local Alpine runs of Node.js, OpenJDK and PostgreSQL, plus Python SQLite WAL recovery on a cloned disk |
| Disk exports and file replacement | Node filesystem operations and streams, checked with direct paths, hard links, symbolic links, write failures and archived guest files |
| Writable disk claims | Local Node filesystem and process checks with aliases, simultaneous workers and locks left by exited processes |
| Persistent disk errors | Existing filesystem sync and close operations, checked with simulated full disks, failed snapshots and close errors in Node and over a message channel |
| Library archive attributes | Existing VFS attribute calls and pax writer, checked by restoring binary and empty values, capabilities, hard links and image configuration on ext4 |
| Image root attributes and tar listings | Local GNU tar listings with mixed timestamp precision and ext4 round trips with short and long disk configurations |
| Port forwarding at shutdown | Local TCP and UDP listeners, delayed binds, queued datagrams and guest memory collection with open and closed handles |
| Exclusive epoll watches, signalfd masks and timerfd intervals | Behaviour of epoll, poll, signalfd, timerfd and /proc/self/fdinfo on Linux 7.0, checked with guest descriptors and a controlled clock |
| Byte output types | The existing exec encoding contract, checked with named TypeScript options and binary streams |
| Hardware clock | rtc(4), `Documentation/admin-guide/rtc.rst`, `Documentation/ABI/testing/sysfs-class-rtc`, programs run on a real riscv64 system with 6.17 |

Results that the documents leave open, mostly which error comes first, were also
learned by running the tests of the Linux Test Project here and on a real system
and reading what they expect. The tests stay in their own distribution.
