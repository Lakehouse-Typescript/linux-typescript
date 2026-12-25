/**
 * Calls that need an answer from another program before they can go on.
 *
 * Most of the kernel looks at files without ever waiting. When a file belongs
 * to a filesystem that a program serves (FUSE), looking means asking. So the
 * call stops with AnswerNeeded, waits for the answer, and starts again from the
 * beginning. A Talk keeps what was found out so far: the second time around
 * nobody is asked the same thing again, and what was true the first time stays
 * true until the call is over.
 */
import type { Task } from './task.ts';
import type { Blocking } from './wait.ts';

/** Something that only another program knows. Afterwards it holds the answer. */
export interface Question {
  /** The same question has the same key. */
  readonly key: string;
  /** Not 0 when the answer is an error. */
  readonly errno: number;
  /** Ask, and wait for the answer. */
  wait(t: Task): Blocking<void>;
  /** The answer is not needed any more. */
  release(): void;
}

/** Thrown when a call cannot go on without the answer. */
export class AnswerNeeded {
  readonly question: Question;
  constructor(question: Question) {
    this.question = question;
  }
}

/** Things that must not go away before the call is over. */
interface Held {
  unpin(): void;
}

class Found {
  readonly values: unknown[] = [];
  /** The first one that this round of the call has not used. */
  next = 0;
}

export class Talk {
  readonly task: Task;
  private began = 0;
  private found: Map<string, Found> | null = null;
  private held: Held[] | null = null;
  private questions: Question[] | null = null;
  /** What the running `once` used. */
  private taken: { from: Found; at: number }[] | null = null;

  constructor(task: Task) {
    this.task = task;
  }

  /** When the call began. What was good then is good until its end. */
  get time(): number {
    return (this.began ||= this.task.kernel.now());
  }

  private entry(key: string): Found {
    this.found ??= new Map();
    let f = this.found.get(key);
    if (!f) this.found.set(key, (f = new Found()));
    return f;
  }

  /** Find something out once, and come to the same result whenever the call starts again. */
  once<T>(key: string, find: () => T): T {
    const f = this.entry(key);
    if (f.next < f.values.length) return this.use(f) as T;
    const before = this.taken;
    const taken: { from: Found; at: number }[] = (this.taken = []);
    let value: T;
    try {
      value = find();
    } finally {
      this.taken = before;
    }
    // The answers behind it have done their work.
    for (const { from, at } of taken.reverse()) {
      from.values.splice(at, 1);
      from.next--;
    }
    f.values.push(value);
    return this.use(f) as T;
  }
  private use(f: Found): unknown {
    this.taken?.push({ from: f, at: f.next });
    return f.values[f.next++];
  }

  /** The answer to a question that was asked before. */
  recall(key: string): Question | null {
    const f = this.found?.get(key);
    return f && f.next < f.values.length ? (this.use(f) as Question) : null;
  }
  /** A question was answered: the call starts again. */
  answered(question: Question): void {
    this.entry(question.key).values.push(question);
    (this.questions ??= []).push(question);
  }
  /** The call starts again. */
  again(): void {
    if (this.found) for (const f of this.found.values()) f.next = 0;
  }

  /** Keep something until the call is over. It is pinned already. */
  hold(thing: Held): void {
    (this.held ??= []).push(thing);
  }
  end(): void {
    if (this.held) for (const h of this.held.splice(0)) h.unpin();
    if (this.questions) for (const q of this.questions.splice(0)) q.release();
    this.found = null;
  }
}
