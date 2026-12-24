/** Control groups, version 2: the tree and who is in it. The files are in fs/cgroupfs.ts. */
import type { OpenFile } from '../fs/vfs.ts';
import type { UserNamespace } from './cred.ts';
import { EBADF, fail } from './errno.ts';
import type { Task } from './task.ts';

export class Cgroup {
  readonly tree: CgroupTree;
  readonly parent: Cgroup | null;
  readonly name: string;
  readonly id: number;
  readonly children = new Map<string, Cgroup>();
  readonly tasks = new Set<Task>();
  /** Part of the CPU against the others, from cpu.weight. 1 is normal. */
  share = 1;

  constructor(tree: CgroupTree, parent: Cgroup | null, name: string) {
    this.tree = tree;
    this.parent = parent;
    this.name = name;
    this.id = tree.newId();
  }

  add(t: Task): void {
    this.tasks.add(t);
    t.cgroup = this;
  }
  remove(t: Task): void {
    this.tasks.delete(t);
  }

  isBelow(other: Cgroup): boolean {
    for (let at: Cgroup | null = this; at; at = at.parent) if (at === other) return true;
    return false;
  }

  /** Path as seen from `root`, see cgroup_namespaces(7). */
  path(root: Cgroup = this.tree.root): string {
    if (this === root) return '/';
    if (this.isBelow(root)) {
      const names: string[] = [];
      for (let at: Cgroup = this; at !== root; at = at.parent!) names.unshift(at.name);
      return `/${names.join('/')}`;
    }
    let up = root;
    let dots = '';
    while (!this.isBelow(up)) {
      up = up.parent!;
      dots += '/..';
    }
    const rest = this.path(up);
    return rest === '/' ? dots : dots + rest;
  }
}

export class CgroupTree {
  private lastId = 0;
  readonly root: Cgroup;
  readonly controllers = ['cpuset', 'cpu', 'io', 'memory', 'pids'];
  /** Groups that exist. */
  count = 1;
  constructor() {
    this.root = new Cgroup(this, null, '');
  }
  /** Finds the group behind an open directory of the cgroup filesystem. */
  groupOf: (file: OpenFile) => Cgroup | null = () => null;
  /** clone3(CLONE_INTO_CGROUP) */
  moveInto(_t: Task, child: Task, file: OpenFile): void {
    const target = this.groupOf(file) ?? fail(EBADF);
    child.cgroup.remove(child);
    target.add(child);
  }
  newId(): number {
    return ++this.lastId;
  }
}

/** See cgroup_namespaces(7). */
export class CgroupNamespace {
  readonly inum: number;
  readonly userns: UserNamespace;
  readonly root: Cgroup;
  constructor(inum: number, userns: UserNamespace, root: Cgroup) {
    this.inum = inum;
    this.userns = userns;
    this.root = root;
  }
}
