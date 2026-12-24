/** Descriptors for maps, programs and links. */
import { AnonFile } from '../../fs/anon.ts';
import type { Mappable } from '../../fs/vfs.ts';
import { O_RDONLY, O_RDWR, O_WRONLY } from '../../fs/vfs.ts';
import { ArrayMap, ProgramMap, RDONLY, RingMap, WRONLY } from './maps.ts';
import type { BpfMap } from './maps.ts';
import { PAGE_SIZE } from '../../cpu/layout.ts';
import { EINVAL, ENOTSUPP, EPERM, ESPIPE, fail } from '../errno.ts';
import type { Kernel } from '../kernel.ts';
import type { TaskContext } from '../context.ts';
import { POLLERR, POLLIN, POLLRDNORM } from '../wait.ts';
import type { WaitQueue } from '../wait.ts';
import type { CgroupLink } from './cgroup.ts';
import { SharedBuffer } from './memory.ts';
import type { Program } from './programs.ts';

abstract class BpfFile extends AnonFile {
  constructor(kernel: Kernel, kind: string, flags: number) {
    super(kernel.filesystems.anonFs, kernel.filesystems.anonInode, kind, flags);
  }
  override seek(): number {
    return fail(ESPIPE);
  }
  override poll(): number {
    return POLLERR;
  }
}

export class MapFile extends BpfFile {
  readonly map: BpfMap;
  constructor(kernel: Kernel, map: BpfMap, flags: number) {
    super(kernel, 'bpf-map', flags & RDONLY ? O_RDONLY : flags & WRONLY ? O_WRONLY : O_RDWR);
    this.map = map.enter();
  }
  override mappable(_task: TaskContext, shared: boolean, writable: boolean, offset = 0, length = 0): Mappable {
    const { map } = this;
    if (!shared) fail(EINVAL);
    if (!(map.region instanceof SharedBuffer)) return fail(map instanceof ArrayMap || map instanceof RingMap ? EINVAL : ENOTSUPP);
    const { region } = map;
    if (map instanceof RingMap) {
      // Everything but the reader's position is read only.
      if (writable && (offset !== 0 || length !== PAGE_SIZE)) fail(EPERM);
      if (offset + length > region.mapped) fail(EINVAL);
      return { pages: region.pages, mayWrite: offset === 0 && length === PAGE_SIZE };
    }
    if (writable && map.frozen) fail(EPERM);
    if (offset + length > region.mapped) fail(EINVAL);
    return { pages: region.pages, mayWrite: !map.frozen };
  }
  override poll(): number {
    if (!(this.map instanceof RingMap)) return POLLERR;
    return this.map.read === this.map.written ? 0 : POLLIN | POLLRDNORM;
  }
  override pollQueues(): readonly WaitQueue[] {
    return this.map instanceof RingMap ? [this.map.queue] : [];
  }
  protected override release(): void {
    this.map.leave();
  }
  override fdInfo(): string {
    const { spec } = this.map;
    const owner = this.map instanceof ProgramMap ? this.map.owner : null;
    return (
      `map_type:\t${spec.type}\nkey_size:\t${spec.keySize}\nvalue_size:\t${spec.valueSize}\nmax_entries:\t${spec.maxEntries}\n` +
      `map_flags:\t0x${spec.flags.toString(16)}\nmap_extra:\t0x${spec.extra.toString(16)}\nmemlock:\t${this.map.charged}\n` +
      `map_id:\t${this.map.id}\nfrozen:\t${this.map.frozen ? 1 : 0}\n${owner === null ? '' : `owner_prog_type:\t${owner}\nowner_jited:\t0\n`}`
    );
  }
}

export class ProgramFile extends BpfFile {
  readonly program: Program;
  constructor(kernel: Kernel, program: Program) {
    super(kernel, 'bpf-prog', O_RDWR);
    this.program = program.hold();
  }
  protected override release(): void {
    this.program.drop();
  }
  override fdInfo(): string {
    const p = this.program;
    return (
      `prog_type:\t${p.type}\nprog_jited:\t0\nprog_tag:\t${p.tag}\nmemlock:\t4096\nprog_id:\t${p.id}\n` +
      `run_time_ns:\t0\nrun_cnt:\t0\nrecursion_misses:\t0\nverified_insns:\t${p.steps}\n`
    );
  }
}

export class LinkFile extends BpfFile {
  readonly link: CgroupLink;
  constructor(kernel: Kernel, link: CgroupLink) {
    super(kernel, 'bpf_link', O_RDONLY);
    this.link = link.hold();
  }
  protected override release(): void {
    this.link.drop();
  }
  override fdInfo(): string {
    const { link } = this;
    return (
      `link_type:\tcgroup\nlink_id:\t${link.id}\nprog_tag:\t${link.program.tag}\nprog_id:\t${link.program.id}\n` +
      `cgroup_id:\t${link.group?.id ?? 0}\nattach_type:\t${link.place}\n`
    );
  }
}
