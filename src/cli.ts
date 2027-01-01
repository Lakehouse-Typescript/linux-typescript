#!/usr/bin/env node
import { cliName } from './cli-name.ts';
/** The command `linux-ts`. */
import { readFileSync } from 'node:fs';
import { setFlagsFromString } from 'node:v8';
import { LinuxError } from './error.ts';
import { EXPORT_OPTIONS, exportFiles, images, pull, PULL_OPTIONS, remove } from './cli/images.ts';
import { describe, UsageError } from './cli/options.ts';
import type { OptionSpec } from './cli/options.ts';
import { run, RUN_OPTIONS } from './cli/run.ts';
import { web, WEB_OPTIONS } from './cli/web.ts';

interface Command {
  usage: string;
  help: string;
  options: OptionSpec[];
  more?: string;
  main: (args: string[]) => Promise<number>;
}

const COMMANDS: Record<string, Command> = {
  run: {
    usage: 'run [OPTIONS] IMAGE [COMMAND...]',
    help: 'start a machine and run a program in it',
    options: RUN_OPTIONS,
    more: `IMAGE is the name of a container image like alpine or python:3, a tar archive, or a
disk image. Changes are gone afterwards, unless there is a --disk.
In a terminal, Ctrl-] three times ends the machine.

Examples:
  ${cliName} run alpine
  ${cliName} run -p 8080:80 -v ./site:/www python:3-slim python3 -m http.server 80 -d /www
  ${cliName} run --disk my.img debian
  ${cliName} run ./rootfs.tar /bin/sh`,
    main: run,
  },
  web: {
    usage: 'web [OPTIONS] [IMAGE [COMMAND...]]',
    help: 'open a page with a terminal, where the machine runs in the browser',
    options: WEB_OPTIONS,
    more: `The page gets the image and its network from this command, which runs until Ctrl-C.
With --output it becomes a site of its own for any web server, without a network.

Examples:
  ${cliName} web alpine
  ${cliName} web --disk work -p 8000:80 python:3-slim bash
  ${cliName} web --output site alpine`,
    main: web,
  },
  pull: { usage: 'pull IMAGE...', help: 'download images, or newer versions of them', options: PULL_OPTIONS, main: pull },
  images: { usage: 'images', help: 'list the images that are here', options: [], main: images },
  rm: { usage: 'rm IMAGE...', help: 'delete images that are here', options: [], main: remove },
  export: { usage: 'export [-o FILE] IMAGE', help: 'write the files of an image or a disk to a tar archive', options: EXPORT_OPTIONS, main: exportFiles },
};

function version(): string {
  const { version: v } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version: string };
  return `${cliName} ${v}`;
}
function help(name?: string): string {
  const c = name === undefined ? undefined : COMMANDS[name];
  if (!c) {
    const width = Math.max(...Object.keys(COMMANDS).map((k) => k.length)) + 2;
    return `${cliName} runs Linux programs in a kernel written in TypeScript.

Usage: ${cliName} COMMAND

${Object.entries(COMMANDS).map(([k, v]) => `  ${k.padEnd(width)}${v.help}`).join('\n')}

Options:
  -h, --help     Show this help
  -V, --version  Print the installed version

Example:
  ${cliName} run alpine /bin/echo hello

Use "${cliName} help COMMAND" for command options.
`;
  }
  return `Usage: ${cliName} ${c.usage}\n\n${c.help[0]!.toUpperCase()}${c.help.slice(1)}.\n${c.options.length > 0 ? `\nOptions:\n${describe(c.options)}\n` : ''}${c.more ? `\n${c.more}\n` : ''}`;
}

async function main(args: string[]): Promise<number> {
  const [name, ...rest] = args;
  if (name === undefined || name === 'help' || name === '--help' || name === '-h') {
    process.stdout.write(help(rest[0]));
    return name === undefined ? 2 : 0;
  }
  if (name === 'version' || name === '--version' || name === '-V') {
    process.stdout.write(`${version()}\n`);
    return 0;
  }
  const command = COMMANDS[name];
  if (!command) throw new UsageError(`there is no command "${name}"`);
  if (rest[0] === '--help' || rest[0] === '-h') {
    process.stdout.write(help(name));
    return 0;
  }
  return command.main(rest);
}

// Tells the compiler of V8 which branches are rare. That makes long commands up to a fifth faster. Later versions do it by themselves.
if (/^1[2-3]\./.test(process.versions.v8)) setFlagsFromString('--experimental-wasm-branch-hinting');

try {
  process.exitCode = await main(process.argv.slice(2));
} catch (e) {
  if (e instanceof UsageError) {
    process.stderr.write(`${cliName}: ${e.message}\nSee "${cliName} --help".\n`);
    process.exitCode = 2;
  } else if (e instanceof LinuxError || (e as NodeJS.ErrnoException).code !== undefined) {
    process.stderr.write(`${cliName}: ${(e as Error).message}\n`);
    // The numbers that shells use for programs that cannot be started.
    process.exitCode = { ENOENT: 127, EACCES: 126, ENOEXEC: 126 }[(e as LinuxError).code] ?? 125;
  } else throw e;
}
