import { EINVAL, EOPNOTSUPP, fail } from '../../kernel/errno.ts';
import { isReg } from '../vfs.ts';
import { ExtentTree } from './extents.ts';
import type { MapRun } from './extents.ts';
import { IndirectMap } from './indirect.ts';
import type { Ext4Inode } from './inode.ts';

/** Blocks with a pointer inside of the inode. Anything longer would need new blocks for the map. */
const DIRECT = 12;

/** All blocks of a file, in order. Null when there are more than `most` runs. */
function runsOf(inode: Ext4Inode, most: number): MapRun[] | null {
  const { map, fs } = inode;
  // A damaged map can contain itself, and then has no end worth waiting for.
  let left = (inode.blocks * 512) / fs.blockSize;
  const runs: MapRun[] = [];
  const end = map instanceof IndirectMap ? map.limit : 2 ** 32;
  for (let at = 0; at < end; ) {
    const run = map!.lookup(at);
    const last = runs[runs.length - 1];
    if (run.physical !== 0 && (left -= run.count) < 0) fs.corrupt(`inode ${inode.ino} has more blocks than it says`, inode);
    const joins = last && last.logical + last.count === run.logical && last.physical + last.count === run.physical && last.unwritten === run.unwritten;
    if (joins) last.count += run.count;
    else if (run.physical !== 0 && runs.push({ ...run }) > most) return null;
    at = run.logical + run.count;
  }
  return runs;
}

/**
 * chattr +e and -e: the blocks stay where they are, and get another kind of
 * map. What is possible was observed on a real system: every file of an old
 * filesystem can have extents, but only short ones can go back.
 */
export function convertMap(inode: Ext4Inode, extents: boolean): void {
  const { fs, map } = inode;
  if (extents && !fs.useExtents) fail(EINVAL);
  if (!map || fs.blocksPerCluster > 1) fail(EOPNOTSUPP);
  if (isReg(inode.mode)) {
    // The two kinds of map keep different books about content that is on its way.
    if (extents) inode.coverNewBlocks();
    else inode.pages?.writeOut();
    inode.settle();
  }
  // It has to fit into one operation. Nodes of the new map are at least half full.
  const most = 4 * fs.budget;
  const runs = runsOf(inode, extents ? most * (fs.blockSize / 24) : 1);
  if (!runs) return fail(EOPNOTSUPP);
  if (!extents) {
    const [run] = runs;
    if (run && (run.unwritten || run.logical + run.count > DIRECT)) fail(EOPNOTSUPP);
    if (inode.size > new IndirectMap(inode).limit * fs.blockSize) fail(EOPNOTSUPP);
  }
  const nodes: number[] = [];
  (map as IndirectMap | ExtentTree).forEachNode((nr) => nodes.push(nr));
  if (nodes.length > most) fail(EOPNOTSUPP);
  fs.atomicRetry(() => {
    inode.startMap(extents);
    for (const nr of nodes) inode.releaseMeta(nr);
    for (const run of runs) inode.map!.insert(run.logical, run.physical, run.count, false);
    inode.layoutChangedIn = fs.transaction;
  });
}
