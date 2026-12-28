/** The page of `linux-ts web`: a terminal with a machine behind it. */
import { FitAddon } from '@xterm/addon-fit';
import { Terminal } from '@xterm/xterm';
import { boot } from '../browser.ts';
import { chunksOf } from '../host/browser.ts';
import type { Linux, LinuxProcess, TerminalSize } from '../browser.ts';
import type { PageConfig } from './config.ts';

const $ = <T extends HTMLElement>(id: string): T => document.getElementById(id) as T;
const [notice, text, bar, again] = [$('notice'), $('text'), $<HTMLProgressElement>('bar'), $<HTMLButtonElement>('again')];

const terminal = new Terminal({
  fontSize: 14, fontFamily: 'ui-monospace, "SF Mono", Menlo, Consolas, "DejaVu Sans Mono", monospace', scrollback: 10000, cursorBlink: true,
  theme: { background: '#16181d', foreground: '#d7dae0', cursor: '#d7dae0', selectionBackground: '#3b4a6b' },
});
const fit = new FitAddon();
terminal.loadAddon(fit);
terminal.open($('terminal'));
fit.fit();
new ResizeObserver(() => fit.fit()).observe($('terminal'));
const size = (): TerminalSize => ({ columns: terminal.cols, rows: terminal.rows });

function show(message: string, options: { progress?: number | null; restart?: boolean; center?: boolean } = {}): void {
  text.textContent = message;
  notice.hidden = false;
  notice.classList.toggle('center', options.center ?? false);
  bar.hidden = options.progress === undefined;
  if (typeof options.progress === 'number') bar.value = options.progress;
  else bar.removeAttribute('value');
  again.hidden = !options.restart;
  if (options.restart) again.focus();
}
again.addEventListener('click', () => location.reload());

const encoder = new TextEncoder();
/** Some programs want bytes from the terminal that are no text. */
const binary = (s: string): Uint8Array => Uint8Array.from(s, (c) => c.charCodeAt(0));

function connectInput(write: (bytes: Uint8Array) => void): void {
  // BusyBox ash reads ahead for 50 ms after a cursor position report. Keep
  // keystrokes out of that read, or they disappear along with the report.
  let pending: Uint8Array[] | null = null;
  const send = (bytes: Uint8Array): void => {
    if (pending) pending.push(bytes);
    else write(bytes);
  };
  terminal.onData((s) => {
    send(encoder.encode(s));
    if (pending || !/^\x1b\[\d+;\d+R$/.test(s)) return;
    pending = [];
    setTimeout(() => {
      const queued = pending!;
      pending = null;
      for (const bytes of queued) write(bytes);
    }, 75);
  });
  terminal.onBinary((s) => send(binary(s)));
  terminal.focus();
}

async function print(output: ReadableStream<Uint8Array>): Promise<void> {
  for await (const value of chunksOf(output)) {
    // The program waits when the terminal is slower.
    await new Promise<void>((shown) => terminal.write(value, shown));
  }
}

async function attach(linux: Linux, program: LinuxProcess): Promise<string> {
  const writer = program.stdin.getWriter();
  writer.closed.catch(() => {});
  connectInput((bytes) => void writer.write(bytes).catch(() => {}));
  terminal.onResize(() => program.resize(size()));
  const printed = print(program.stdout);
  const { exitCode, signal } = await program.done;
  try {
    await linux.shutdown({ timeout: 0 });
  } finally {
    await printed;
  }
  return signal ? `The program was ended by ${signal}.` : `The program ended with exit code ${exitCode}.`;
}

async function useConsole({ console: c, ended }: Linux): Promise<string> {
  c.resize(size());
  connectInput((bytes) => c.write(bytes));
  terminal.onResize(() => c.resize(size()));
  await print(c.output);
  const { reason, message, diskError } = await ended;
  if (diskError) return diskError.message;
  if (reason === 'restart') location.reload();
  return reason === 'panic' ? `The machine stopped after an error: ${message}` : 'The machine is off.';
}

async function main(): Promise<void> {
  show('Starting Linux', { progress: null, center: true });
  const answer = await fetch('config.json');
  const config = (answer.ok ? await answer.json() : {}) as PageConfig;
  const { command, cwd, user, title, ports = [], ...options } = config;
  document.title = title ?? 'linux-ts';
  const linux = await boot({
    ...options,
    init: options.init ?? 'auto',
    onProgress: ({ phase, done, total }) => {
      if (phase === 'unpack') return show('Unpacking the image', { progress: done / total, center: true });
      show(`Loading ${title ?? 'the image'}, ${(done / 2 ** 20).toFixed(1)} of ${(total / 2 ** 20).toFixed(1)} MB`, { progress: done / total, center: true });
    },
    onLog: (line) => console.debug(line),
  });
  // For those who open the console of the browser.
  Object.assign(window, { linux });
  notice.hidden = true;
  for (const p of ports) await linux.forward(p).catch((e: Error) => show(e.message));
  let end: string;
  if (linux.init) end = await useConsole(linux);
  else {
    let argv = command ?? [...linux.config.entrypoint, ...linux.config.command];
    if (argv.length === 0) argv = ['/bin/sh'];
    end = await attach(linux, linux.spawn(argv, { tty: size(), cwd, user, env: { TERM: 'xterm-256color', COLORTERM: 'truecolor' } }));
  }
  show(end, { restart: true });
}

main().catch((e: Error) => {
  console.error(e);
  show(e.message, { restart: true, center: true });
});
