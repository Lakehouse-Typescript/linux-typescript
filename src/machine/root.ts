import type { Disk } from '../fs/devices.ts';
import type { SuperBlock } from '../fs/vfs.ts';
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
