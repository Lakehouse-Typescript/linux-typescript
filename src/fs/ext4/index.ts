import type { KernelServices } from '../../kernel/services.ts';
import type { FileSystemType } from '../vfs.ts';
import { Ext4Super } from './filesystem.ts';

export { formatExt4 } from './format.ts';
export type { FormatOptions } from './format.ts';

/**
 * The ext4 filesystem. Its older forms ext2 and ext3 are types of their own,
 * which refuse images with newer features. "ext4" takes all of them.
 */
export function ext4FileSystem(kernel: KernelServices, name: 'ext4' | 'ext3' | 'ext2' = 'ext4'): FileSystemType {
  const type: FileSystemType = {
    name,
    nodev: false,
    userMountable: false,
    idMappable: true,
    mount: (request) => new Ext4Super(kernel, type, request),
  };
  return type;
}
