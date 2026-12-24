import { EINVAL, EUCLEAN, fail } from '../../kernel/errno.ts';
import { crc32c } from './crc.ts';
import { COMPAT, HASH_FLAG_UNSIGNED, INCOMPAT, OLD_INODE_SIZE, RO_COMPAT, SB, SUPER_MAGIC } from './layout.ts';

/** Everything about a filesystem that does not change while it is mounted. */
export interface Geometry {
  readonly blockSize: number;
  readonly blocks: number;
  /** Block with number 0 of group 0. */
  readonly firstBlock: number;
  /** Blocks per cluster as a power of two. 0 without bigalloc. */
  readonly clusterBits: number;
  readonly blocksPerGroup: number;
  readonly clustersPerGroup: number;
  readonly groups: number;
  readonly inodes: number;
  readonly inodesPerGroup: number;
  readonly inodeSize: number;
  readonly inodesPerBlock: number;
  /** Blocks of one group's inode table. */
  readonly tableBlocks: number;
  readonly firstInode: number;
  readonly descSize: number;
  readonly descsPerBlock: number;
  /** Blocks of the whole descriptor table. */
  readonly descBlocks: number;
  readonly groupsPerFlex: number;
  readonly compat: number;
  readonly incompat: number;
  readonly roCompat: number;
  /** Metadata carries CRC-32C checksums, starting from `seed`. */
  readonly checksums: boolean;
  readonly seed: number;
  /** Only group descriptors have a checksum, CRC-16. */
  readonly oldChecksums: boolean;
  readonly uuid: Uint8Array;
  readonly reservedDescBlocks: number;
  readonly firstMetaGroup: number;
  readonly backupGroups: readonly [number, number];
  readonly hashVersion: number;
  /** Added to the hash version of a directory when names count as unsigned characters. */
  readonly hashUnsigned: boolean;
  readonly hashSeed: Int32Array;
}

const isPowerOfTwo = (n: number): boolean => n > 0 && (n & (n - 1)) === 0;

/** Check and decode a superblock. `why` hears about the reason for a refusal. */
export function readGeometry(sb: DataView, deviceSize: number, why: (message: string) => void): Geometry {
  const refuse = (errno: number, message: string): never => {
    why(message);
    return fail(errno);
  };
  const bad = (message: string): never => refuse(EUCLEAN, message);
  const u32 = (at: number): number => sb.getUint32(at, true);
  const u16 = (at: number): number => sb.getUint16(at, true);
  if (u16(SB.magic) !== SUPER_MAGIC) return refuse(EINVAL, 'no ext4 filesystem found');

  const dynamic = u32(SB.revision) >= 1;
  const compat = dynamic ? u32(SB.compat) : 0;
  const incompat = dynamic ? u32(SB.incompat) : 0;
  const roCompat = dynamic ? u32(SB.roCompat) : 0;
  const checksums = (roCompat & RO_COMPAT.METADATA_CSUM) !== 0;
  const raw = new Uint8Array(sb.buffer, sb.byteOffset, 1024);
  if (checksums) {
    if (sb.getUint8(SB.checksumType) !== 1) return bad('unknown checksum algorithm');
    if (crc32c(-1, raw, 0, SB.checksum) !== sb.getInt32(SB.checksum, true)) return bad('superblock checksum is wrong');
  }

  const logBlock = u32(SB.logBlockSize);
  if (logBlock > 6) return bad('impossible block size');
  if (logBlock > 2) return refuse(EINVAL, `block size ${1024 << logBlock} is larger than a page`);
  const blockSize = 1024 << logBlock;
  const bits = blockSize * 8;
  const wide = (incompat & INCOMPAT.B64) !== 0;
  const blocks = u32(SB.blocksLo) + (wide ? u32(SB.blocksHi) * 2 ** 32 : 0);
  const firstBlock = u32(SB.firstDataBlock);
  const blocksPerGroup = u32(SB.blocksPerGroup);
  const logCluster = u32(SB.logClusterSize);
  const bigalloc = (roCompat & RO_COMPAT.BIGALLOC) !== 0;
  const clusterBits = bigalloc ? logCluster - logBlock : 0;
  if (clusterBits < 0 || clusterBits > 16) return bad('impossible cluster size');
  const clustersPerGroup = bigalloc ? u32(SB.clustersPerGroup) : blocksPerGroup;
  if (clustersPerGroup === 0 || clustersPerGroup > bits || clustersPerGroup % 8 !== 0 || clustersPerGroup * 2 ** clusterBits !== blocksPerGroup)
    return bad('impossible number of blocks per group');
  if (firstBlock > 1 || (firstBlock === 0 && blockSize === 1024 && !bigalloc)) return bad('impossible first block');
  if (blocks <= firstBlock || blocks > 2 ** 48) return bad('impossible number of blocks');
  if (blocks * blockSize > deviceSize) return refuse(EINVAL, `filesystem has ${blocks} blocks, but the device is smaller`);

  const inodeSize = dynamic ? u16(SB.inodeSize) : OLD_INODE_SIZE;
  if (inodeSize < OLD_INODE_SIZE || inodeSize > blockSize || !isPowerOfTwo(inodeSize)) return bad('impossible inode size');
  const inodesPerBlock = blockSize / inodeSize;
  const inodesPerGroup = u32(SB.inodesPerGroup);
  if (inodesPerGroup < inodesPerBlock || inodesPerGroup > bits || inodesPerGroup % 8 !== 0) return bad('impossible number of inodes per group');
  const groups = Math.ceil((blocks - firstBlock) / blocksPerGroup);
  const inodes = u32(SB.inodes);
  if (inodes !== groups * inodesPerGroup) return bad('number of inodes does not match the number of groups');
  const firstInode = dynamic ? u32(SB.firstInode) : 11;
  if (firstInode < 11 || firstInode > inodes) return bad('impossible first inode');

  const descSize = wide ? u16(SB.descSize) : 32;
  if (descSize < 32 || descSize > blockSize || !isPowerOfTwo(descSize) || (wide && descSize < 64)) return bad('impossible descriptor size');
  const descsPerBlock = blockSize / descSize;
  const logFlex = incompat & INCOMPAT.FLEX_BG ? sb.getUint8(SB.logGroupsPerFlex) : 0;
  if (logFlex > 31) return bad('impossible flex group size');
  const descBlocks = Math.ceil(groups / descsPerBlock);
  const firstMetaGroup = incompat & INCOMPAT.META_BG ? u32(SB.firstMetaGroup) : descBlocks;
  if (firstMetaGroup > descBlocks) return bad('impossible first meta group');
  const reservedDescBlocks = compat & COMPAT.RESIZE_INODE ? u16(SB.reservedGdtBlocks) : 0;
  if (reservedDescBlocks > blockSize / 4) return bad('too many reserved descriptor blocks');

  const uuid = raw.slice(SB.uuid, SB.uuid + 16);
  const hashSeed = new Int32Array(4);
  for (let i = 0; i < 4; i++) hashSeed[i] = sb.getInt32(SB.hashSeed + 4 * i, true);
  return {
    blockSize, blocks, firstBlock, clusterBits, blocksPerGroup, clustersPerGroup, groups, inodes, inodesPerGroup, inodeSize,
    inodesPerBlock, firstInode, descSize, descsPerBlock, descBlocks, compat, incompat, roCompat, checksums, uuid, hashSeed,
    firstMetaGroup, reservedDescBlocks,
    tableBlocks: Math.ceil(inodesPerGroup / inodesPerBlock),
    groupsPerFlex: logFlex === 0 ? 1 : 2 ** logFlex,
    // The seed is also needed without checksums, for the hashes of large attribute values.
    seed: incompat & INCOMPAT.CSUM_SEED ? sb.getInt32(SB.checksumSeed, true) : crc32c(-1, uuid),
    oldChecksums: !checksums && (roCompat & RO_COMPAT.GDT_CSUM) !== 0,
    backupGroups: [u32(SB.backupGroups), u32(SB.backupGroups + 4)],
    hashVersion: sb.getUint8(SB.hashVersion),
    hashUnsigned: (u32(SB.flags) & HASH_FLAG_UNSIGNED) !== 0,
  };
}

function isPowerOf(n: number, base: number): boolean {
  while (n % base === 0) n /= base;
  return n === 1;
}

/** Does this group begin with a copy of the superblock? */
export function hasSuper(g: Geometry, group: number): boolean {
  if (group === 0) return true;
  if (g.compat & COMPAT.SPARSE_SUPER2) return group === g.backupGroups[0] || group === g.backupGroups[1];
  if (!(g.roCompat & RO_COMPAT.SPARSE_SUPER)) return true;
  return group === 1 || isPowerOf(group, 3) || isPowerOf(group, 5) || isPowerOf(group, 7);
}

export const groupStart = (g: Geometry, group: number): number => g.firstBlock + group * g.blocksPerGroup;
export const groupBlocks = (g: Geometry, group: number): number => Math.min(g.blocksPerGroup, g.blocks - groupStart(g, group));
export const groupClusters = (g: Geometry, group: number): number => Math.ceil(groupBlocks(g, group) / 2 ** g.clusterBits);

/** Blocks at the start of a group for copies of the superblock and of descriptors. */
export function headerBlocks(g: Geometry, group: number): number {
  // The boot sector, when it is not outside of the groups.
  const boot = group === 0 && g.blockSize === 1024 && g.firstBlock === 0 ? 1 : 0;
  const own = hasSuper(g, group) ? 1 : 0;
  const meta = Math.floor(group / g.descsPerBlock);
  if (meta < g.firstMetaGroup) return boot + (own ? 1 + g.firstMetaGroup + g.reservedDescBlocks : 0);
  const within = group % g.descsPerBlock;
  return boot + own + (within === 0 || within === 1 || within === g.descsPerBlock - 1 ? 1 : 0);
}

/** Where block `index` of the descriptor table is. */
export function descBlock(g: Geometry, index: number): number {
  const superBlock = g.blockSize === 1024 ? 1 : 0;
  if (index < g.firstMetaGroup) return superBlock + 1 + index;
  const group = index * g.descsPerBlock;
  if (group === 0) return superBlock + 1;
  return groupStart(g, group) + (hasSuper(g, group) ? 1 : 0);
}
