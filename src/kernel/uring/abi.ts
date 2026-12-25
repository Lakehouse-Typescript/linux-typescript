/** Numbers and layouts of io_uring(7). */

export const OPS = [
  'NOP', 'READV', 'WRITEV', 'FSYNC', 'READ_FIXED', 'WRITE_FIXED', 'POLL_ADD', 'POLL_REMOVE', 'SYNC_FILE_RANGE', 'SENDMSG',
  'RECVMSG', 'TIMEOUT', 'TIMEOUT_REMOVE', 'ACCEPT', 'ASYNC_CANCEL', 'LINK_TIMEOUT', 'CONNECT', 'FALLOCATE', 'OPENAT', 'CLOSE',
  'FILES_UPDATE', 'STATX', 'READ', 'WRITE', 'FADVISE', 'MADVISE', 'SEND', 'RECV', 'OPENAT2', 'EPOLL_CTL',
  'SPLICE', 'PROVIDE_BUFFERS', 'REMOVE_BUFFERS', 'TEE', 'SHUTDOWN', 'RENAMEAT', 'UNLINKAT', 'MKDIRAT', 'SYMLINKAT', 'LINKAT',
  'MSG_RING', 'FSETXATTR', 'SETXATTR', 'FGETXATTR', 'GETXATTR', 'SOCKET', 'URING_CMD', 'SEND_ZC', 'SENDMSG_ZC', 'READ_MULTISHOT',
  'WAITID', 'FUTEX_WAIT', 'FUTEX_WAKE', 'FUTEX_WAITV', 'FIXED_FD_INSTALL', 'FTRUNCATE', 'BIND', 'LISTEN', 'RECV_ZC', 'EPOLL_WAIT',
  'READV_FIXED', 'WRITEV_FIXED', 'PIPE',
] as const;
export type OpName = (typeof OPS)[number];

// io_uring_setup(2)
export const SETUP_IOPOLL = 1;
export const SETUP_SQPOLL = 2;
export const SETUP_SQ_AFF = 4;
export const SETUP_CQSIZE = 8;
export const SETUP_CLAMP = 0x10;
export const SETUP_ATTACH_WQ = 0x20;
export const SETUP_R_DISABLED = 0x40;
export const SETUP_SUBMIT_ALL = 0x80;
export const SETUP_COOP_TASKRUN = 0x100;
export const SETUP_TASKRUN_FLAG = 0x200;
export const SETUP_SQE128 = 0x400;
export const SETUP_CQE32 = 0x800;
export const SETUP_SINGLE_ISSUER = 0x1000;
export const SETUP_DEFER_TASKRUN = 0x2000;
export const SETUP_NO_MMAP = 0x4000;
export const SETUP_REGISTERED_FD_ONLY = 0x8000;
export const SETUP_NO_SQARRAY = 0x10000;
export const SETUP_HYBRID_IOPOLL = 0x20000;
export const SETUP_CQE_MIXED = 0x40000;
export const SETUP_ALL = 0x7ffff;
/** Everything up to IORING_FEAT_NO_IOWAIT. */
export const FEATURES = 0x3ffff;
export const MAX_ENTRIES = 32768;
export const MAX_CQ_ENTRIES = 65536;

export const OFF_CQ_RING = 0x8000000;
export const OFF_SQES = 0x10000000;
export const OFF_REGION = 0x20000000;
export const OFF_PBUF_RING = 0x80000000;

export const SQ_NEED_WAKEUP = 1;
export const SQ_CQ_OVERFLOW = 2;
export const SQ_TASKRUN = 4;
export const CQ_EVENTFD_DISABLED = 1;

// io_uring_enter(2)
export const ENTER_GETEVENTS = 1;
export const ENTER_ALL = 0xff;
export const ENTER_SQ_WAKEUP = 2;
export const ENTER_SQ_WAIT = 4;
export const ENTER_EXT_ARG = 8;
export const ENTER_REGISTERED_RING = 0x10;
export const ENTER_ABS_TIMER = 0x20;
export const ENTER_EXT_ARG_REG = 0x40;
export const ENTER_NO_IOWAIT = 0x80;

export const SQE_FIXED_FILE = 1;
export const SQE_IO_DRAIN = 2;
export const SQE_IO_LINK = 4;
export const SQE_IO_HARDLINK = 8;
export const SQE_ASYNC = 0x10;
export const SQE_BUFFER_SELECT = 0x20;
export const SQE_CQE_SKIP_SUCCESS = 0x40;
export const SQE_ALL = 0x7f;

export const CQE_F_BUFFER = 1;
export const CQE_F_MORE = 2;
export const CQE_F_SOCK_NONEMPTY = 4;
export const CQE_F_NOTIF = 8;
export const CQE_F_BUF_MORE = 0x10;
export const CQE_F_SKIP = 0x20;
export const CQE_F_32 = 0x8000;
export const CQE_BUFFER_SHIFT = 16;

export const FILE_INDEX_ALLOC = 0xffffffff;

/** A submission queue entry. The kernel keeps a copy, so the program may use its place again. */
export class Sqe {
  private readonly view: DataView;
  readonly op: number;
  readonly flags: number;
  readonly data: bigint;
  constructor(bytes: Uint8Array) {
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
    this.op = this.view.getUint8(0);
    this.flags = this.view.getUint8(1);
    this.data = this.view.getBigUint64(32, true);
  }
  private long(at: number): number {
    return this.view.getUint32(at, true) + this.view.getInt32(at + 4, true) * 2 ** 32;
  }
  get ioprio(): number {
    return this.view.getUint16(2, true);
  }
  get fd(): number {
    return this.view.getInt32(4, true);
  }
  /** Also addr2. Signed. */
  get off(): number {
    return this.long(8);
  }
  get offBig(): bigint {
    return this.view.getBigUint64(8, true);
  }
  get commandOp(): number {
    return this.view.getUint32(8, true);
  }
  /** Also splice_off_in. */
  get addr(): number {
    return this.long(16);
  }
  get addrBig(): bigint {
    return this.view.getBigUint64(16, true);
  }
  get level(): number {
    return this.view.getInt32(16, true);
  }
  get optname(): number {
    return this.view.getInt32(20, true);
  }
  get len(): number {
    return this.view.getUint32(24, true);
  }
  /** The flags of the operation. */
  get opFlags(): number {
    return this.view.getUint32(28, true);
  }
  /** Of a buffer, or the group of buffers to choose from. */
  get bufIndex(): number {
    return this.view.getUint16(40, true);
  }
  get personality(): number {
    return this.view.getUint16(42, true);
  }
  /** Also file_index and optlen. */
  get spliceFd(): number {
    return this.view.getInt32(44, true);
  }
  get addrLen(): number {
    return this.view.getUint16(44, true);
  }
  get addr3(): number {
    return this.long(48);
  }
  get pad(): number {
    return this.long(56);
  }
}
