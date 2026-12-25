/** The proc filesystem, see proc(5). Every mount shows the processes of one PID namespace. */
import { EINVAL, ENOENT, fail } from '../../kernel/errno.ts';
import type { Kernel } from '../../kernel/kernel.ts';
import type { Pid, PidNamespace } from '../../kernel/pid.ts';
import { mayInspect } from '../../kernel/ptrace.ts';
import type { Task } from '../../kernel/task.ts';
import type { ByteString } from '../../lib/bytes.ts';
import type { NetNamespace } from '../../net/namespace.ts';
import { procNetFiles } from '../../net/procfs.ts';
import { dirType } from '../vfs.ts';
import type { DirEmit, FileSystemType, Inode, MountRequest, OpenFile, SuperBlock } from '../vfs.ts';
import { FIXED_MODE, LinkInode, readOnly, TextInode, VirtualDir, VirtualFs } from '../virtual.ts';
import { ProcessDir, Subject } from './pid.ts';
import { NetSysctlDir, NetView, sysctlTree } from './sysctl.ts';
import { sysvFiles } from './sysvipc.ts';
import { fillRoot } from './system.ts';

const HIDE: Record<string, number> = { 0: 0, 1: 1, 2: 2, 4: 4, off: 0, noaccess: 1, invisible: 2, ptraceable: 4 };
/** Cookies of the entries for processes start here. */
const FIRST_PID = 1000;

interface Options {
  hidepid: number;
  gid: number;
  onlyPids: boolean;
}

/** Files of /proc/net that root may open to write, for whatever reason. */
const OPEN_TO_WRITERS = /^(snmp6?|netstat|sockstat6?|softnet_stat|psched|fib_triestat|xfrm_stat|rt_acct|rt_cache|\w+_(matches|targets))$/;

export class ProcFs extends VirtualFs {
  override readonly polling = 'ready';
  readonly ns: PidNamespace;
  options: Options;
  private readonly directories = new WeakMap<Pid, ProcessDir>();
  private readonly netViews = new WeakMap<NetNamespace, NetView>();
  private readonly netFiles = new WeakMap<NetNamespace, Map<string, Inode>>();

  constructor(type: FileSystemType, kernel: Kernel, ns: PidNamespace, options: Options) {
    super(type, kernel, 0x9fa0);
    this.ns = ns;
    this.options = options;
    const root = new ProcRoot(this, 0o555);
    this.root = root;
    if (!options.onlyPids) {
      fillRoot(this, root);
      root.add('sys', sysctlTree(this));
      const ipc = root.dir('sysvipc');
      for (const [name, read] of Object.entries(sysvFiles)) ipc.add(name, new TextInode(this, 0o444, { read, spliceable: false }));
      root.add('mounts', new LinkInode(this, () => 'self/mounts'));
      root.add('net', new LinkInode(this, () => 'self/net'));
    }
    root.add('self', new LinkInode(this, () => String(this.ownPid(this.caller))));
    root.add('thread-self', new LinkInode(this, () => `${this.ownPid(this.caller)}/task/${this.caller.pidRef.in(this.ns)}`));
  }
  private ownPid(t: Task): number {
    return t.process.pid.in(this.ns) || fail(ENOENT);
  }

  /** May `t` see the directory of this process at all, and may it look inside? */
  allows(t: Task, dir: ProcessDir, level: number): boolean {
    const { hidepid, gid } = this.options;
    if (hidepid < level) return true;
    if (hidepid !== 4 && t.cred.inGroup(gid)) return true;
    const target = dir.subject.find();
    return target !== null && mayInspect(t, target);
  }
  directory(pid: Pid): ProcessDir {
    let d = this.directories.get(pid);
    if (!d) this.directories.set(pid, (d = new HiddenProcessDir(new Subject(this, pid, false))));
    return d;
  }

  /** The settings below net/ in /proc/sys, as `ns` has them. */
  netView(ns: NetNamespace): NetView {
    let v = this.netViews.get(ns);
    if (!v) this.netViews.set(ns, (v = new NetView(this, ns)));
    return v;
  }
  netInodes(ns: NetNamespace): Map<string, Inode> {
    let made = this.netFiles.get(ns);
    if (!made) this.netFiles.set(ns, (made = new Map()));
    return made;
  }
  netDir(who: Subject): Inode {
    return new NetDir(this, who, '');
  }

  override revalidate(dir: Inode, name: ByteString, inode: Inode): boolean {
    if (dir instanceof NetDir || dir instanceof NetSysctlDir) return dir.lookup(name) === inode;
    if (!super.revalidate(dir, name, inode)) return false;
    return !(inode instanceof ProcessDir) || inode.subject.single || this.allows(this.caller, inode, 2);
  }
  /** Names of processes that ended do not have to stay in memory. */
  sweep(): void {
    const { children } = this.kernel.filesystems.top(this);
    if (!children) return;
    for (const d of [...children.values()]) if (d.inode instanceof ProcessDir && d.inode.subject.gone) d.forget();
  }
  override remount(readOnly: boolean, options: ByteString): void {
    this.readOnly = readOnly;
    this.options = parseOptions(this.kernel, options, this.options);
  }
  override showOptions(): string {
    const { hidepid, gid, onlyPids } = this.options;
    const names: Record<number, string> = { 1: 'noaccess', 2: 'invisible', 4: 'ptraceable' };
    return `${gid === 0 ? '' : `,gid=${gid}`}${hidepid === 0 ? '' : `,hidepid=${names[hidepid]}`}${onlyPids ? ',subset=pid' : ''}`;
  }
}

class HiddenProcessDir extends ProcessDir {
  override permission(task: unknown): boolean | null {
    return (this.sb as ProcFs).allows(task as Task, this, 1) ? null : false;
  }
}

class ProcRoot extends VirtualDir {
  private get fs(): ProcFs {
    return this.sb as ProcFs;
  }
  override lookup(name: ByteString): Inode | null {
    const fixed = this.names.get(name);
    if (fixed) return fixed;
    if (!/^[1-9]\d*$/.test(name)) return null;
    const pid = this.fs.ns.numbers.get(Number(name));
    // Threads can be opened by number too, though only processes are listed.
    if (!pid || !(pid.process || pid.task)) return null;
    const dir = this.fs.directory(pid);
    return !dir.subject.gone && this.fs.allows(this.fs.caller, dir, 2) ? dir : null;
  }
  override iterate(cookie: number, emit: DirEmit): void {
    let at = 2;
    for (const [name, inode] of this.names) {
      if (at >= cookie && !emit(name, inode.ino, dirType(inode.mode), at + 1)) return;
      at++;
    }
    const numbers = [...this.fs.ns.numbers].filter(([, p]) => p.process && !p.process.reaped).map(([n]) => n).sort((a, b) => a - b);
    for (const n of numbers) {
      if (n + FIRST_PID < cookie) continue;
      const dir = this.lookup(String(n));
      if (dir && !emit(String(n), dir.ino, 4, n + FIRST_PID + 1)) return;
    }
  }
}

/** /proc/PID/net: the view of the network namespace that the process is in. */
class NetDir extends VirtualDir {
  private readonly who: Subject;
  private readonly prefix: string;
  constructor(fs: ProcFs, who: Subject, prefix: string) {
    super(fs, 0o555);
    this.who = who;
    this.prefix = prefix;
    this.fixed = FIXED_MODE;
  }
  private filesOf(net: NetNamespace): Record<string, () => string> {
    const { kernel, ns } = this.sb as ProcFs;
    return procNetFiles(net, (pid) => kernel.initPidns.numbers.get(pid)?.in(ns) ?? 0);
  }
  private get files(): Record<string, () => string> {
    const t = this.who.task;
    return t.exited ? fail(EINVAL) : this.filesOf(t.ns.net);
  }
  override lookup(name: ByteString): Inode | null {
    const { ns } = this.who.task;
    const path = this.prefix + name;
    const { files } = this;
    const isFile = Object.hasOwn(files, path);
    if (!isFile && !Object.keys(files).some((f) => f.startsWith(`${path}/`))) return null;
    const made = (this.sb as ProcFs).netInodes(ns.net);
    let inode = made.get(path);
    if (!inode) {
      const { net } = ns;
      inode = isFile
        ? new TextInode(this.sb, 0o444, { read: () => this.filesOf(net)[path]?.() ?? fail(ENOENT), spliceable: false, ...(OPEN_TO_WRITERS.test(path) ? {} : { open: readOnly }) })
        : new NetDir(this.sb as ProcFs, this.who, `${path}/`);
      made.set(path, inode);
    }
    return inode;
  }
  override iterate(cookie: number, emit: DirEmit): void {
    const names = [...new Set(Object.keys(this.files).filter((f) => f.startsWith(this.prefix)).map((f) => f.slice(this.prefix.length).split('/')[0]!))];
    for (let i = Math.max(0, cookie - 2); i < names.length; i++) {
      const inode = this.lookup(names[i]!);
      if (inode && !emit(names[i]!, inode.ino, dirType(inode.mode), i + 3)) return;
    }
  }
}

function parseOptions(kernel: Kernel, text: ByteString, before: Options): Options {
  const out = { ...before };
  for (const part of text.split(',')) {
    if (part === '') continue;
    const [key, value = ''] = part.split('=');
    if (key === 'hidepid') out.hidepid = HIDE[value] ?? fail(EINVAL);
    else if (key === 'gid' && /^\d+$/.test(value)) out.gid = (kernel.currentTask()?.cred.userns ?? kernel.initUserns).needGid(Number(value));
    else if (key === 'subset' && value === 'pid') out.onlyPids = true;
    else fail(EINVAL);
  }
  return out;
}

export class ProcType implements FileSystemType {
  readonly name = 'proc';
  readonly nodev = true;
  readonly userMountable = true;
  private readonly kernel: Kernel;
  private readonly instances = new Set<WeakRef<ProcFs>>();
  constructor(kernel: Kernel) {
    this.kernel = kernel;
    kernel.processes.onThreadExit.push(() => this.sweep());
    kernel.processes.pidOfDirectory = (file: OpenFile) => (file.inode instanceof ProcessDir && !file.inode.subject.single ? file.inode.subject.pid : null);
  }
  private exits = 0;
  private sweep(): void {
    if (++this.exits % 32 !== 0) return;
    for (const ref of this.instances) {
      const fs = ref.deref();
      if (fs && fs.mounts > 0) fs.sweep();
      else if (!fs) this.instances.delete(ref);
    }
  }
  mount(r: MountRequest): SuperBlock {
    const t = r.task as Task;
    const fs = new ProcFs(this, this.kernel, t.pidRef.ns, parseOptions(this.kernel, r.options, { hidepid: 0, gid: 0, onlyPids: false }));
    this.instances.add(new WeakRef(fs));
    return fs;
  }
}
