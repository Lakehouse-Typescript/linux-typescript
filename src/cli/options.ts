/** Reads command lines. */

export class UsageError extends Error {}

export interface OptionSpec {
  /** Without the dashes: "publish". */
  name: string;
  short?: string;
  /** What the value is called in the help. Options without this are switches. */
  value?: string;
  many?: boolean;
  help: string;
  /** Understood, but not worth a line in the help. */
  hidden?: boolean;
}

export class Options {
  private readonly values = new Map<string, string[]>();
  readonly rest: string[] = [];

  /** `stopEarly`: everything after the first word belongs to that word. */
  constructor(specs: OptionSpec[], args: string[], stopEarly = false) {
    const add = (spec: OptionSpec, value: string): void => {
      if (!spec.many && spec.value !== undefined) this.values.delete(spec.name);
      this.values.set(spec.name, [...(this.values.get(spec.name) ?? []), value]);
    };
    for (let i = 0; i < args.length; i++) {
      const arg = args[i]!;
      const next = (spec: OptionSpec, shown: string): string => {
        if (++i >= args.length) throw new UsageError(`${shown} needs a value: ${spec.value}`);
        return args[i]!;
      };
      if (arg === '--') {
        this.rest.push(...args.slice(i + 1));
        break;
      }
      if (arg.startsWith('--')) {
        const equals = arg.indexOf('=');
        const name = arg.slice(2, equals < 0 ? undefined : equals);
        const spec = specs.find((s) => s.name === name);
        if (!spec) throw new UsageError(`there is no option --${name}`);
        if (spec.value !== undefined) add(spec, equals < 0 ? next(spec, `--${name}`) : arg.slice(equals + 1));
        else if (equals < 0 || arg.slice(equals + 1) === 'true') add(spec, '');
        else if (arg.slice(equals + 1) !== 'false') throw new UsageError(`--${name} takes no value`);
      } else if (arg.length > 1 && arg.startsWith('-')) {
        for (let k = 1; k < arg.length; k++) {
          const spec = specs.find((s) => s.short === arg[k]);
          if (!spec) throw new UsageError(`there is no option -${arg[k]}`);
          if (spec.value === undefined) {
            add(spec, '');
            continue;
          }
          add(spec, k + 1 < arg.length ? arg.slice(k + 1).replace(/^=/, '') : next(spec, `-${arg[k]}`));
          break;
        }
      } else {
        this.rest.push(arg);
        if (!stopEarly) continue;
        this.rest.push(...args.slice(i + 1));
        break;
      }
    }
  }
  has(name: string): boolean {
    return this.values.has(name);
  }
  get(name: string): string | undefined {
    return this.values.get(name)?.at(-1);
  }
  all(name: string): string[] {
    return this.values.get(name) ?? [];
  }
}

export function describe(specs: OptionSpec[]): string {
  const lines = specs.filter((s) => !s.hidden).map((s) => [`${s.short ? `-${s.short}, ` : '    '}--${s.name}${s.value ? ` ${s.value}` : ''}`, s.help] as const);
  const width = Math.max(...lines.map(([left]) => left.length)) + 2;
  return lines.map(([left, right]) => `  ${left.padEnd(width)}${right}`).join('\n');
}

/** "512", "512m", "2G": bytes. A plain number counts in `unit`. */
export function parseSize(text: string, unit: number): number {
  const m = /^(\d+(?:\.\d+)?)\s*([kmgt]?)(?:i?b)?$/i.exec(text);
  if (!m) throw new UsageError(`"${text}" is no size, use something like 512m or 2g`);
  const scale = m[2] ? 1024 ** ('kmgt'.indexOf(m[2].toLowerCase()) + 1) : unit;
  return Math.floor(Number(m[1]) * scale);
}

export interface Published {
  address: string;
  host: number;
  guest: number;
  protocol: 'tcp' | 'udp';
}
/** "8080:80", "127.0.0.1:8080:80", "[::1]:53:53/udp", or one port for both sides. */
export function parsePublish(text: string): Published {
  const m = /^(?:(?:(\[[0-9a-fA-F:.]+\]|[^:[\]]+):)?(\d*):)?(\d+)(?:\/(tcp|udp))?$/.exec(text);
  const port = (s: string): number => {
    const n = Number(s);
    if (n > 65535) throw new UsageError(`there is no port ${s}`);
    return n;
  };
  if (!m || port(m[3]!) === 0) throw new UsageError(`"${text}" is no pair of ports, use HOST:GUEST like 8080:80`);
  const guest = port(m[3]!);
  return { address: m[1]?.replace(/[[\]]/g, '') ?? '127.0.0.1', host: m[2] === undefined ? guest : port(m[2] || '0'), guest, protocol: (m[4] as 'udp' | undefined) ?? 'tcp' };
}

/** "./site:/www" or "./site:/www:ro". */
export function parseVolume(text: string): { host: string; guest: string; readOnly: boolean } {
  // A path on Windows has a colon of its own.
  const m = /^((?:[A-Za-z]:[\\/])?[^:]+):(\/[^:]*)(?::(ro|rw|z|Z))?$/.exec(text);
  if (!m) throw new UsageError(`"${text}" is no volume, use HOST:GUEST like ./site:/www`);
  return { host: m[1]!, guest: m[2]!, readOnly: m[3] === 'ro' };
}
