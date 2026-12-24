/**
 * The on-disk structures, as offsets into them. From the "ext4 Data Structures
 * and Algorithms" part of the kernel documentation. Everything is little-endian,
 * except for the journal.
 */

export const SUPER_OFFSET = 1024;
export const SUPER_SIZE = 1024;
export const SUPER_MAGIC = 0xef53;

export const SB = {
  inodes: 0x0,
  blocksLo: 0x4,
  reservedLo: 0x8,
  freeBlocksLo: 0xc,
  freeInodes: 0x10,
  firstDataBlock: 0x14,
  logBlockSize: 0x18,
  logClusterSize: 0x1c,
  blocksPerGroup: 0x20,
  clustersPerGroup: 0x24,
  inodesPerGroup: 0x28,
  mountTime: 0x2c,
  writeTime: 0x30,
  mountCount: 0x34,
  maxMountCount: 0x36,
  magic: 0x38,
  state: 0x3a,
  errors: 0x3c,
  lastCheck: 0x40,
  creatorOs: 0x48,
  revision: 0x4c,
  reservedUid: 0x50,
  reservedGid: 0x52,
  firstInode: 0x54,
  inodeSize: 0x58,
  groupNumber: 0x5a,
  compat: 0x5c,
  incompat: 0x60,
  roCompat: 0x64,
  uuid: 0x68,
  label: 0x78,
  lastMounted: 0x88,
  reservedGdtBlocks: 0xce,
  journalUuid: 0xd0,
  journalInode: 0xe0,
  journalDevice: 0xe4,
  lastOrphan: 0xe8,
  hashSeed: 0xec,
  hashVersion: 0xfc,
  journalBackupType: 0xfd,
  descSize: 0xfe,
  defaultMountOptions: 0x100,
  firstMetaGroup: 0x104,
  createTime: 0x108,
  journalBackup: 0x10c,
  blocksHi: 0x150,
  reservedHi: 0x154,
  freeBlocksHi: 0x158,
  minExtraSize: 0x15c,
  wantExtraSize: 0x15e,
  flags: 0x160,
  mmpInterval: 0x166,
  mmpBlock: 0x168,
  logGroupsPerFlex: 0x174,
  checksumType: 0x175,
  kbytesWritten: 0x178,
  errorCount: 0x194,
  firstErrorTime: 0x198,
  firstErrorInode: 0x19c,
  firstErrorBlock: 0x1a0,
  firstErrorWhere: 0x1a8,
  lastErrorTime: 0x1cc,
  lastErrorInode: 0x1d0,
  lastErrorBlock: 0x1d8,
  lastErrorWhere: 0x1e0,
  overhead: 0x248,
  backupGroups: 0x24c,
  lostFoundInode: 0x268,
  checksumSeed: 0x270,
  writeTimeHi: 0x274,
  mountTimeHi: 0x275,
  createTimeHi: 0x276,
  lastCheckHi: 0x277,
  firstErrorTimeHi: 0x278,
  lastErrorTimeHi: 0x279,
  orphanFileInode: 0x280,
  checksum: 0x3fc,
} as const;

export const STATE_CLEAN = 1;
export const STATE_ERRORS = 2;

export const HASH_FLAG_SIGNED = 1;
export const HASH_FLAG_UNSIGNED = 2;

export const COMPAT = {
  DIR_PREALLOC: 0x1,
  IMAGIC_INODES: 0x2,
  HAS_JOURNAL: 0x4,
  EXT_ATTR: 0x8,
  RESIZE_INODE: 0x10,
  DIR_INDEX: 0x20,
  SPARSE_SUPER2: 0x200,
  FAST_COMMIT: 0x400,
  ORPHAN_FILE: 0x1000,
} as const;

export const INCOMPAT = {
  COMPRESSION: 0x1,
  FILETYPE: 0x2,
  RECOVER: 0x4,
  JOURNAL_DEV: 0x8,
  META_BG: 0x10,
  EXTENTS: 0x40,
  B64: 0x80,
  MMP: 0x100,
  FLEX_BG: 0x200,
  EA_INODE: 0x400,
  DIRDATA: 0x1000,
  CSUM_SEED: 0x2000,
  LARGEDIR: 0x4000,
  INLINE_DATA: 0x8000,
  ENCRYPT: 0x10000,
  CASEFOLD: 0x20000,
} as const;

export const RO_COMPAT = {
  SPARSE_SUPER: 0x1,
  LARGE_FILE: 0x2,
  BTREE_DIR: 0x4,
  HUGE_FILE: 0x8,
  GDT_CSUM: 0x10,
  DIR_NLINK: 0x20,
  EXTRA_ISIZE: 0x40,
  QUOTA: 0x100,
  BIGALLOC: 0x200,
  METADATA_CSUM: 0x400,
  READONLY: 0x1000,
  PROJECT: 0x2000,
  VERITY: 0x8000,
  ORPHAN_PRESENT: 0x10000,
} as const;

/** What we understand. Any other incompatible feature refuses the mount, any other ro_compat one makes it read-only. */
export const KNOWN_INCOMPAT =
  INCOMPAT.FILETYPE | INCOMPAT.RECOVER | INCOMPAT.META_BG | INCOMPAT.EXTENTS | INCOMPAT.B64 | INCOMPAT.MMP | INCOMPAT.FLEX_BG |
  INCOMPAT.EA_INODE | INCOMPAT.CSUM_SEED | INCOMPAT.LARGEDIR | INCOMPAT.INLINE_DATA;
export const KNOWN_RO_COMPAT =
  RO_COMPAT.SPARSE_SUPER | RO_COMPAT.LARGE_FILE | RO_COMPAT.HUGE_FILE | RO_COMPAT.GDT_CSUM | RO_COMPAT.DIR_NLINK |
  RO_COMPAT.EXTRA_ISIZE | RO_COMPAT.BIGALLOC | RO_COMPAT.METADATA_CSUM | RO_COMPAT.PROJECT | RO_COMPAT.ORPHAN_PRESENT;

/** Group descriptor. The fields from 0x20 on exist only when descriptors have 64 bytes. */
export const GD = {
  blockBitmapLo: 0x0,
  inodeBitmapLo: 0x4,
  inodeTableLo: 0x8,
  freeBlocksLo: 0xc,
  freeInodesLo: 0xe,
  usedDirsLo: 0x10,
  flags: 0x12,
  blockBitmapSumLo: 0x18,
  inodeBitmapSumLo: 0x1a,
  unusedInodesLo: 0x1c,
  checksum: 0x1e,
  blockBitmapHi: 0x20,
  inodeBitmapHi: 0x24,
  inodeTableHi: 0x28,
  freeBlocksHi: 0x2c,
  freeInodesHi: 0x2e,
  usedDirsHi: 0x30,
  unusedInodesHi: 0x32,
  blockBitmapSumHi: 0x38,
  inodeBitmapSumHi: 0x3a,
} as const;

export const GROUP_INODES_UNINIT = 1;
export const GROUP_BLOCKS_UNINIT = 2;
export const GROUP_TABLE_ZEROED = 4;

export const INO = {
  mode: 0x0,
  uidLo: 0x2,
  sizeLo: 0x4,
  atime: 0x8,
  ctime: 0xc,
  mtime: 0x10,
  dtime: 0x14,
  gidLo: 0x18,
  links: 0x1a,
  blocksLo: 0x1c,
  flags: 0x20,
  versionLo: 0x24,
  map: 0x28,
  generation: 0x64,
  xattrBlockLo: 0x68,
  sizeHi: 0x6c,
  blocksHi: 0x74,
  xattrBlockHi: 0x76,
  uidHi: 0x78,
  gidHi: 0x7a,
  checksumLo: 0x7c,
  extraSize: 0x80,
  checksumHi: 0x82,
  ctimeExtra: 0x84,
  mtimeExtra: 0x88,
  atimeExtra: 0x8c,
  crtime: 0x90,
  crtimeExtra: 0x94,
  versionHi: 0x98,
  project: 0x9c,
} as const;

/** Size of the original inode, before the extra fields. */
export const OLD_INODE_SIZE = 128;
/** Bytes of `i_block`: the block map, the root of the extent tree, a short link target or inline data. */
export const MAP_BYTES = 60;
/** Extra fields that we know, up to and including the project id. */
export const EXTRA_SIZE = 32;

export const FL = {
  SECRM: 0x1,
  UNRM: 0x2,
  COMPR: 0x4,
  SYNC: 0x8,
  IMMUTABLE: 0x10,
  APPEND: 0x20,
  NODUMP: 0x40,
  NOATIME: 0x80,
  DIRTY: 0x100,
  COMPRBLK: 0x200,
  NOCOMPR: 0x400,
  ENCRYPT: 0x800,
  INDEX: 0x1000,
  JOURNAL_DATA: 0x4000,
  NOTAIL: 0x8000,
  DIRSYNC: 0x10000,
  TOPDIR: 0x20000,
  HUGE_FILE: 0x40000,
  EXTENTS: 0x80000,
  VERITY: 0x100000,
  EA_INODE: 0x200000,
  EOFBLOCKS: 0x400000,
  DAX: 0x2000000,
  INLINE_DATA: 0x10000000,
  PROJINHERIT: 0x20000000,
  CASEFOLD: 0x40000000,
} as const;

// What FS_IOC_SETFLAGS does with each flag was observed on a real system.
/** What chattr may change in any file. */
export const USER_FLAGS =
  FL.SECRM | FL.UNRM | FL.COMPR | FL.SYNC | FL.IMMUTABLE | FL.APPEND | FL.NODUMP | FL.NOATIME | FL.JOURNAL_DATA | FL.NOTAIL |
  FL.EOFBLOCKS | FL.DAX;
/** What it may change in directories only. */
export const USER_DIRECTORY_FLAGS = FL.DIRSYNC | FL.TOPDIR | FL.PROJINHERIT;
/** Shown to programs, which may hand them back. That changes nothing. */
export const FIXED_FLAGS = FL.DIRTY | FL.COMPRBLK | FL.NOCOMPR | FL.ENCRYPT | FL.INDEX | FL.VERITY | FL.INLINE_DATA;
/** The others tell how a file is stored, and are nobody's business. */
export const VISIBLE_FLAGS = USER_FLAGS | USER_DIRECTORY_FLAGS | FIXED_FLAGS | FL.EXTENTS | FL.CASEFOLD;
/** Flags that new files take over from their directory. Observed with chattr and lsattr. */
export const INHERITED_FLAGS =
  FL.SECRM | FL.UNRM | FL.COMPR | FL.SYNC | FL.NODUMP | FL.NOATIME | FL.NOCOMPR | FL.JOURNAL_DATA | FL.NOTAIL | FL.DIRSYNC |
  FL.DAX | FL.PROJINHERIT;
/** Of those, only for directories. */
export const DIRECTORY_FLAGS = FL.DIRSYNC | FL.PROJINHERIT;

export const ROOT_INODE = 2;
export const RESIZE_INODE = 7;
export const JOURNAL_INODE = 8;

export const EXTENT_MAGIC = 0xf30a;
/** Longest run in one entry. A length above it marks an unwritten run of `length - 32768` blocks. */
export const MAX_EXTENT = 32768;
export const MAX_UNWRITTEN = 32767;

export const XATTR_MAGIC = 0xea020000;
export const ORPHAN_MAGIC = 0x0b10ca04;

/** Type codes in directory entries, indexed by `mode >> 12`. */
export const TYPE_OF_MODE: readonly number[] = [0, 5, 3, 0, 2, 0, 4, 0, 1, 0, 7, 0, 6, 0, 0, 0];
/** And back to what getdents reports. */
export const MODE_OF_TYPE: readonly number[] = [0, 8, 4, 2, 6, 1, 12, 10];
export const TYPE_DIRECTORY = 2;
/** Type of the fake entry that holds the checksum of a directory block. */
export const TYPE_CHECKSUM = 0xde;

/** Links a file may have. */
export const LINK_MAX = 65000;
