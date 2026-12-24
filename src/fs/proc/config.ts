/** /proc/config.gz: which parts this kernel has, under the names that programs look for. */
import { toBytes } from '../../lib/bytes.ts';
import { StructWriter } from '../../lib/struct.ts';

const YES = `
64BIT RISCV RISCV_ISA_C RISCV_ISA_ZBA RISCV_ISA_ZBB FPU MMU SYSVIPC SYSVIPC_SYSCTL POSIX_MQUEUE POSIX_MQUEUE_SYSCTL
CROSS_MEMORY_ATTACH IKCONFIG IKCONFIG_PROC CGROUPS CGROUP_PIDS CGROUP_FREEZER CGROUP_SCHED FAIR_GROUP_SCHED CFS_BANDWIDTH CPUSETS
MEMCG NAMESPACES UTS_NS TIME_NS IPC_NS USER_NS PID_NS NET_NS CHECKPOINT_RESTORE MULTIUSER FHANDLE POSIX_TIMERS PRINTK FUTEX EPOLL
SIGNALFD TIMERFD EVENTFD SHMEM AIO ADVISE_SYSCALLS MEMBARRIER RSEQ KCMP HIGH_RES_TIMERS BINFMT_ELF BINFMT_SCRIPT BINFMT_MISC COREDUMP
ELF_CORE SECCOMP SECCOMP_FILTER NET PACKET UNIX INET IPV6 IP_MULTICAST BRIDGE VLAN_8021Q VETH TUN MACVLAN DUMMY BLK_DEV BLK_DEV_LOOP
TTY UNIX98_PTYS DEVPTS_FS DEVTMPFS DEVTMPFS_MOUNT TMPFS TMPFS_XATTR TMPFS_POSIX_ACL PROC_FS PROC_SYSCTL PROC_CHILDREN SYSFS EXT4_FS
EXT4_FS_POSIX_ACL EXT4_FS_SECURITY EXT4_USE_FOR_EXT2 FS_POSIX_ACL FILE_LOCKING FSNOTIFY DNOTIFY INOTIFY_USER OVERLAY_FS MEMFD_CREATE KEYS
PERSISTENT_KEYRINGS BIG_KEYS FANOTIFY FANOTIFY_ACCESS_PERMISSIONS
`;
const NO = `
SMP NUMA SWAP MODULES IO_URING USERFAULTFD BPF_SYSCALL QUOTA HUGETLBFS TRANSPARENT_HUGEPAGE MEMORY_FAILURE RT_GROUP_SCHED PREEMPT_RT
KEY_DH_OPERATIONS ASYMMETRIC_KEY_TYPE SECURITY AUDIT KVM XFS_FS BTRFS_FS VSOCKETS IP_SCTP RDS TLS FS_VERITY FS_ENCRYPTION LOCKDEP PROVE_LOCKING KASAN
`;

/** The archive format allows data that is not compressed at all, see RFC 1951 and RFC 1952. */
function gzip(data: Uint8Array): Uint8Array {
  const blocks = Math.ceil(data.length / 0xffff);
  const w = new StructWriter(10 + data.length + blocks * 5 + 8).raw(Uint8Array.of(0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3));
  for (let i = 0; i < blocks; i++) {
    const part = data.subarray(i * 0xffff, (i + 1) * 0xffff);
    w.u8(i === blocks - 1 ? 1 : 0).u16(part.length).u16(~part.length & 0xffff).raw(part);
  }
  let crc = 0xffffffff;
  for (const b of data) {
    crc ^= b;
    for (let i = 0; i < 8; i++) crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
  }
  return w.u32(~crc >>> 0).u32(data.length).bytes;
}

let file: Uint8Array | null = null;
export function configFile(): Uint8Array {
  if (file) return file;
  const words = (s: string): string[] => s.trim().split(/\s+/);
  const lines = [
    '#', '# Linux/riscv 6.18.0 Kernel Configuration', '#',
    ...words(YES).map((n) => `CONFIG_${n}=y`), 'CONFIG_DEFAULT_HOSTNAME="(none)"', 'CONFIG_HZ=100', 'CONFIG_PGTABLE_LEVELS=3',
    ...words(NO).map((n) => `# CONFIG_${n} is not set`), '',
  ];
  return (file = gzip(toBytes(lines.join('\n'))));
}
