/** The memory policy of a thread, see set_mempolicy(2). It holds for memory that has none of its own. */
import type { MemoryPolicy } from '../mm/vma.ts';
import type { Task } from './task.ts';

const key = Symbol('mempolicy');
const USUAL: MemoryPolicy = { mode: 0, nodes: 0 };

export const policyOf = (t: Task): MemoryPolicy => (t.extra.get(key) as MemoryPolicy | undefined) ?? USUAL;
export const setPolicy = (t: Task, policy: MemoryPolicy): void => void t.extra.set(key, policy);
