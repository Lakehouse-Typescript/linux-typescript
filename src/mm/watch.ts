import type { Talk } from '../kernel/talk.ts';
import type { AddressSpace } from './address-space.ts';

/** Faults on pages that are nowhere yet. */
export const WATCH_MISSING = 1;
/** Stores to pages that were write protected by the watcher. */
export const WATCH_WRITES = 2;
/** Faults on pages that the object has, but this program does not see yet. */
export const WATCH_MINOR = 4;

export const FAULT_IS_WRITE = 1;
export const FAULT_WRITE_PROTECTED = 2;
export const FAULT_MINOR = 4;

/** Somebody in user space who decides what a program finds in its memory, see userfaultfd(2). */
export interface PageWatcher {
  /** Faults are errors for the program, nobody is asked. */
  readonly onlySignals: boolean;
  /** System calls may wait for the watcher too, not just the program's own instructions. */
  readonly servesKernel: boolean;
  /** A store lifts the write protection, nobody is asked. */
  readonly liftsAlone: boolean;
  readonly hearsMoves: boolean;
  readonly hearsUnmaps: boolean;
  /** The watcher of the same memory in a new process, or null when it is not watched there. */
  forChild(child: AddressSpace): PageWatcher | null;
}

/** An access that has to wait until the watcher did something about the page. */
export interface WatchedFault {
  readonly watcher: PageWatcher;
  readonly address: number;
  /** FAULT_… */
  readonly flags: number;
}

/** What a watcher wants to hear after it happened. */
export type WatchedChange =
  | { readonly kind: 'fork'; readonly watcher: PageWatcher; readonly child: PageWatcher }
  | { readonly kind: 'move'; readonly watcher: PageWatcher; readonly from: number; readonly to: number; readonly length: number }
  | { readonly kind: 'unmap'; readonly watcher: PageWatcher; readonly start: number; readonly end: number };

/** Thrown when a system call needs a page that only a watcher can provide. The call starts again after that. */
export class PageNeeded {
  readonly fault: WatchedFault;
  constructor(fault: WatchedFault) {
    this.fault = fault;
  }
}

/** Bytes for a page that is not there yet. They are stored when the call is over. */
export interface LateStore {
  readonly space: AddressSpace;
  readonly addr: number;
  readonly bytes: Uint8Array;
}

/** Set while the kernel does something that can wait for a program in the middle, and start again. */
export interface Patience {
  /** Collects what is stored into pages that are not there yet. Null when that has to wait as well. */
  readonly late: LateStore[] | null;
  readonly talk: Talk;
}
