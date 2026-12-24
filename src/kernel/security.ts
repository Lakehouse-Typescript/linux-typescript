/** Which security modules there are: the lsm_* calls of Documentation/userspace-api/lsm.rst and securityfs. */
import type { FileSystemType, MountRequest, SuperBlock } from '../fs/vfs.ts';
import { TextInode, VirtualDir, VirtualFs } from '../fs/virtual.ts';
import { StructWriter } from '../lib/struct.ts';
import { E2BIG, EFAULT, EINVAL, EOPNOTSUPP, fail } from './errno.ts';
import type { Kernel } from './kernel.ts';
import type { Table } from './sys/common.ts';
import type { Task } from './task.ts';

/** LSM_ID_* */
const MODULES: [string, number][] = [['capability', 100], ['landlock', 110]];

function listModules(t: Task, ids: number, sizeAt: number, flags: number): number {
  if (flags !== 0) fail(EINVAL);
  const room = t.mem.readU32(sizeAt);
  const w = new StructWriter(MODULES.length * 8);
  for (const [, id] of MODULES) w.u64(id);
  t.mem.writeU32(sizeAt, w.bytes.length);
  if (room < w.bytes.length) fail(E2BIG);
  t.mem.write(ids, w.bytes);
  return MODULES.length;
}

const LSM_FLAG_SINGLE = 1;
const CONTEXT_SIZE = 32;

// Neither module keeps a label for each process, so after the checks there is nothing to give or take.
function getAttribute(t: Task, attribute: number, context: number, sizeAt: number, flags: number): number {
  if (attribute === 0 || sizeAt === 0) fail(EINVAL);
  t.mem.readU32(sizeAt);
  if (flags !== 0 && (flags !== LSM_FLAG_SINGLE || context === 0)) fail(EINVAL);
  if (flags === LSM_FLAG_SINGLE && t.mem.readBig(context) === 0n) fail(EINVAL);
  t.mem.writeU32(sizeAt, 0);
  return fail(EOPNOTSUPP);
}
function setAttribute(t: Task, context: number, size: number, flags: number): number {
  if (flags !== 0 || size < CONTEXT_SIZE) fail(EINVAL);
  if (size > 4096) fail(E2BIG);
  if (context === 0) fail(EFAULT);
  t.mem.read(context, size);
  return fail(EOPNOTSUPP);
}

export const securityCalls: Table = {
  lsm_list_modules: (t, ids, size, flags) => listModules(t, ids, size, flags >>> 0),
  lsm_get_self_attr: (t, attribute, context, size, flags) => getAttribute(t, attribute >>> 0, context, size, flags >>> 0),
  lsm_set_self_attr: (t, _attribute, context, size, flags) => setAttribute(t, context, size >>> 0, flags >>> 0),
};

class SecurityFs extends VirtualFs {
  constructor(type: FileSystemType, kernel: Kernel) {
    super(type, kernel, 0x73636673);
    const root = new VirtualDir(this, 0o755);
    root.add('lsm', new TextInode(this, 0o444, { read: () => MODULES.map(([name]) => name).join(',') }));
    this.root = root;
  }
}

export class SecurityFsType implements FileSystemType {
  readonly name = 'securityfs';
  readonly nodev = true;
  readonly userMountable = false;
  private readonly kernel: Kernel;
  private only: SecurityFs | null = null;
  constructor(kernel: Kernel) {
    this.kernel = kernel;
  }
  mount(_request: MountRequest): SuperBlock {
    return (this.only ??= new SecurityFs(this, this.kernel));
  }
}
