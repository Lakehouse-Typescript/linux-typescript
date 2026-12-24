import type { Disk } from '../fs/devices.ts';
import { isDir, isLink } from '../fs/vfs.ts';
import type { Inode, SuperBlock } from '../fs/vfs.ts';
import type { ImageConfig } from '../image/config.ts';
import { ENXIO, fail } from '../kernel/errno.ts';
import type { Kernel } from '../kernel/kernel.ts';
import type { Task } from '../kernel/task.ts';

/** Is there an ext2, ext3 or ext4 filesystem? */
export function hasExt4(disk: Disk): boolean {
  if (disk.size < 4096) return false;
  const head = new Uint8Array(4096);
  disk.read(0, head);
  return head[1080] === 0x53 && head[1081] === 0xef;
}

/** Mount what holds the root directory: the whole disk, or its largest partition with a filesystem that we know. */
export function mountRoot(kernel: Kernel, t: Task, name: string): SuperBlock {
  const all = [...kernel.devices.allDisks()].filter((d) => d.name === name || d.whole?.name === name);
  const disk = all.filter(hasExt4).sort((a, b) => b.size - a.size)[0] ?? fail(ENXIO);
  return kernel.filesystems.open(t, 'ext4', `/dev/${disk.name}`, '', disk.readOnly, null, disk);
}

/** Such programs only work as process 1. */
export const isInit = (argv: string[]): boolean => /(^|\/)(init|systemd)$/.test(argv[0] ?? '');

/** The init system that an image starts, or that a disk has which was not made from an image. */
export function findInit(root: Inode, config: ImageConfig | null): string[] | null {
  if (config) {
    const argv = [...config.entrypoint, ...config.command];
    return isInit(argv) ? argv : null;
  }
  const path = ['sbin/init', 'usr/sbin/init', 'init'].find((p) => {
    let at: Inode | null = root;
    for (const name of p.split('/')) {
      if (at && isLink(at.mode)) at = at.readlink().replace(/^\//, '').split('/').reduce<Inode | null>((d, n) => (d && isDir(d.mode) ? d.lookup(n) : null), root);
      at = at && isDir(at.mode) ? at.lookup(name) : null;
    }
    return at !== null;
  });
  return path === undefined ? null : [`/${path}`];
}
