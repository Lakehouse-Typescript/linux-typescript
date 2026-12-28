/**
 * A machine in a worker. `serveMachine` runs next to the machine and
 * `RemoteMachine` stands for it on the other side.
 */
import { LinuxError } from '../error.ts';
import type { ImageConfig } from '../image/config.ts';
import type { Backend, End, FileBackend, ForwardRequest, MachineStats, Started, StartEvents, StartSpec } from './backend.ts';
import type { WinSize } from '../tty/termios.ts';

/** One end of a channel. Workers, and the ports of a MessageChannel, are such. */
export interface Port {
  postMessage(message: unknown, transfer?: Transferable[]): void;
  onmessage: ((event: MessageEvent) => void) | null;
}

interface PlainError {
  code: string | null;
  message: string;
}
type ProgramCall = keyof Started;
type ToMachine =
  | { type: 'file'; id: number; name: keyof FileBackend; args: unknown[] }
  | { type: 'start'; id: number; spec: StartSpec }
  | { type: 'program'; id: number; name: ProgramCall; args: unknown[] }
  | { type: 'forward'; id: number; request: ForwardRequest }
  | { type: 'unforward'; id: number }
  | { type: 'console'; bytes: Uint8Array }
  | { type: 'resize'; size: WinSize }
  | { type: 'snapshot'; id: number }
  | { type: 'stats'; id: number }
  | { type: 'store' }
  | { type: 'shutdown'; id: number; grace: number };
type Question = Extract<ToMachine, { type: 'file' | 'forward' | 'snapshot' | 'stats' | 'shutdown' }>;
type FromMachine =
  | { type: 'result'; id: number; value?: unknown; error?: PlainError }
  | { type: 'event'; id: number; name: keyof StartEvents; args: unknown[]; last: boolean }
  | { type: 'console'; bytes: Uint8Array }
  | { type: 'end'; end: End };

export function plainError(e: unknown): PlainError {
  if (e instanceof LinuxError) return { code: e.code, message: e.message };
  return { code: null, message: e instanceof Error ? e.message : String(e) };
}
export const errorFrom = (e: PlainError): Error => (e.code === null ? new Error(e.message) : new LinuxError(e.code, e.message));

/** Arrays that own all of their memory go over without a copy. */
function whole(args: unknown[]): Transferable[] {
  return args.filter((a) => a instanceof Uint8Array && a.length > 4096 && a.byteLength === a.buffer.byteLength).map((a) => (a as Uint8Array).buffer as ArrayBuffer);
}

/** Do what comes in over the port. `store` brings everything to the disk. */
export function serveMachine(port: Port, machine: Backend & { store(): void }): void {
  const send = (m: FromMachine, transfer: Transferable[] = []): void => port.postMessage(m, transfer);
  const answer = (id: number, what: Promise<unknown>): void => {
    what.then(
      (value) => send({ type: 'result', id, value }, whole([value])),
      (e: unknown) => send({ type: 'result', id, error: plainError(e) }),
    );
  };
  const programs = new Map<number, Started>();
  const forwards = new Map<number, { close(): void }>();

  const start = (id: number, spec: StartSpec): void => {
    // A child can keep any pipe open after the parent has settled. A terminal has no separate stderr.
    let left = spec.terminal ? 3 : 4; // settled and one close per stream
    const tell = (name: keyof StartEvents) => (...args: unknown[]): void => {
      if (name === 'started' && args[1] !== 0) left = 0;
      if (name === 'closed' || name === 'settled') left--;
      if (left === 0) programs.delete(id);
      send({ type: 'event', id, name, args, last: left === 0 }, whole(args));
    };
    const events: StartEvents = {
      started: tell('started'),
      output: tell('output'), closed: tell('closed'), taken: tell('taken'), exited: tell('exited'), settled: tell('settled'),
    };
    // After the end nobody waits for the program any more.
    try {
      const program = machine.start(spec, events);
      if (left > 0) programs.set(id, program);
    } catch (e) {
      if (!(e instanceof LinuxError)) throw e;
    }
  };

  machine.onConsole = (bytes) => send({ type: 'console', bytes }, whole([bytes]));
  void machine.ended.then((end) => {
    programs.clear();
    send({ type: 'end', end });
  });
  port.onmessage = ({ data }: MessageEvent<ToMachine>) => {
    switch (data.type) {
      case 'file': {
        const method = machine.files[data.name] as (...args: unknown[]) => Promise<unknown>;
        // A machine that is off throws at once.
        return answer(data.id, new Promise((resolve) => resolve(method.apply(machine.files, data.args))));
      }
      case 'start': return start(data.id, data.spec);
      case 'program': {
        const p = programs.get(data.id);
        if (p) (p[data.name] as (...args: unknown[]) => void)(...data.args);
        return;
      }
      case 'forward':
        return answer(data.id, machine.forward(data.request).then((f) => {
          forwards.set(data.id, f);
          return f.port;
        }));
      case 'unforward':
        forwards.get(data.id)?.close();
        forwards.delete(data.id);
        return;
      case 'console': return machine.typeOnConsole(data.bytes);
      case 'resize': return machine.resizeConsole(data.size);
      case 'snapshot': return answer(data.id, machine.snapshot());
      case 'stats': return answer(data.id, machine.stats());
      case 'store': return machine.store();
      case 'shutdown': return answer(data.id, machine.shutdown(data.grace));
    }
  };
}

const FILE_CALLS = ['openStream', 'readChunk', 'writeChunk', 'closeStream', 'read', 'write', 'stat', 'list', 'mkdir', 'remove', 'rename', 'symlink', 'readlink', 'chmod', 'chown', 'unpack', 'pack'] as const satisfies (keyof FileBackend)[];

export class RemoteMachine implements Backend {
  readonly config: ImageConfig;
  readonly init: string[] | null;
  readonly files: FileBackend;
  private readonly completion = Promise.withResolvers<End>();
  readonly ended = this.completion.promise;
  private consoleEar: ((bytes: Uint8Array) => void) | null = null;
  private early: Uint8Array[] = [];
  private end: End | null = null;
  private readonly port: Port;
  private readonly onGone: () => void;
  private next = 1;
  private readonly asked = new Map<number, PromiseWithResolvers<unknown>>();
  private readonly programs = new Map<number, StartEvents>();

  /** `onGone` is called when the machine is off and nothing more will come. */
  constructor(port: Port, config: ImageConfig, init: string[] | null, onGone: () => void) {
    this.port = port;
    this.config = config;
    this.init = init;
    this.onGone = onGone;
    const fileCall = (name: keyof FileBackend) => (...args: unknown[]) => {
      // Whole-file operations already own their input. Stream chunks are borrowed.
      const transfer = name === 'write' || name === 'unpack' ? whole(args) : [];
      return this.ask({ type: 'file', id: 0, name, args }, transfer);
    };
    this.files = Object.fromEntries(FILE_CALLS.map((name) => [name, fileCall(name)])) as unknown as FileBackend;
    // Transfer only our copy. The caller may reuse a view into a much larger array.
    this.files.writeChunk = (id, bytes) => {
      const copy = new Uint8Array(bytes);
      return this.ask({ type: 'file', id: 0, name: 'writeChunk', args: [id, copy] }, [copy.buffer]);
    };
    port.onmessage = ({ data }: MessageEvent<FromMachine>) => this.take(data);
  }

  private send(m: ToMachine, transfer: Transferable[] = []): void {
    if (!this.end) this.port.postMessage(m, transfer);
  }
  private offError(): LinuxError {
    return new LinuxError('SHUT_DOWN', this.end?.reason === 'panic' ? `the machine stopped after an error: ${this.end.message}` : 'the machine is off');
  }
  private ask<T>(m: Question, transfer: Transferable[] = []): Promise<T> {
    if (this.end) return Promise.reject(this.offError());
    const id = this.next++;
    const answer = Promise.withResolvers<unknown>();
    this.asked.set(id, answer);
    this.send({ ...m, id }, transfer);
    return answer.promise as Promise<T>;
  }
  private take(m: FromMachine): void {
    switch (m.type) {
      case 'result': {
        const answer = this.asked.get(m.id);
        this.asked.delete(m.id);
        if (m.error) answer?.reject(errorFrom(m.error));
        else answer?.resolve(m.value);
        return;
      }
      case 'event': {
        const events = this.programs.get(m.id);
        if (m.last) this.programs.delete(m.id);
        if (events) (events[m.name] as (...args: unknown[]) => void)(...m.args);
        return;
      }
      case 'console':
        if (this.consoleEar) this.consoleEar(m.bytes);
        else this.early.push(m.bytes);
        return;
      case 'end': return this.over(m.end);
    }
  }
  /** Also for when the worker broke down. */
  over(end: End): void {
    if (this.end) return;
    this.end = end;
    // The answer to `shutdown` comes after this message, and nobody waits longer for it.
    for (const [, answer] of this.asked) answer.reject(this.offError());
    this.asked.clear();
    this.programs.clear();
    this.onGone();
    this.completion.resolve(end);
  }
  set onConsole(ear: (bytes: Uint8Array) => void) {
    this.consoleEar = ear;
    for (const b of this.early.splice(0)) ear(b);
  }

  snapshot(): Promise<Uint8Array> {
    return this.ask({ type: 'snapshot', id: 0 });
  }
  stats(): Promise<MachineStats> {
    return this.ask({ type: 'stats', id: 0 });
  }

  start(spec: StartSpec, events: StartEvents): Started {
    if (this.end) throw this.offError();
    const id = this.next++;
    this.programs.set(id, events);
    this.send({ type: 'start', id, spec });
    const call = (name: ProgramCall) => (...args: unknown[]): void => this.send({ type: 'program', id, name, args }, whole(args));
    // A view would make structured clone copy its entire backing store.
    const write = call('write');
    return { write: (b) => write(b.byteLength === b.buffer.byteLength ? b : new Uint8Array(b)), end: call('end'), more: call('more'), resize: call('resize'), signal: call('signal') };
  }
  async forward(request: ForwardRequest): Promise<{ port: number; close(): void }> {
    const id = this.next;
    const port = await this.ask<number>({ type: 'forward', id, request });
    return { port, close: () => this.send({ type: 'unforward', id }) };
  }
  typeOnConsole(bytes: Uint8Array): void {
    this.send({ type: 'console', bytes }, whole([bytes]));
  }
  resizeConsole(size: WinSize): void {
    this.send({ type: 'resize', size });
  }
  /** Bring everything to the disk soon, because the page may go away. */
  store(): void {
    this.send({ type: 'store' });
  }
  async shutdown(grace: number): Promise<void> {
    if (!this.end) {
      await this.ask({ type: 'shutdown', id: 0, grace }).catch((e: unknown) => {
        if (!this.end) throw e;
      });
    }
    // The worker can be gone before it sends a separate shutdown reply.
    if (this.end?.diskError) throw errorFrom(this.end.diskError);
  }
}
