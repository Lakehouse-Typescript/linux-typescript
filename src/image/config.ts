/** What an image says about how to run it, see the "config" of the OCI image specification. */
export interface ImageConfig {
  /** NAME=value */
  env: string[];
  entrypoint: string[];
  command: string[];
  workingDir: string;
  /** "user", "user:group" or numbers. Empty for root. */
  user: string;
  /** Like "80/tcp". */
  ports: string[];
  /** Like "SIGTERM" or "15". */
  stopSignal: string;
}

/** Where a disk keeps this. Only root of the machine sees attributes of this kind. */
export const CONFIG_ATTRIBUTE = 'trusted.linux-ts.config';

export const emptyConfig = (): ImageConfig => ({ env: [], entrypoint: [], command: [], workingDir: '/', user: '', ports: [], stopSignal: '' });

const strings = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x) => typeof x === 'string') : []);
const text = (v: unknown): string => (typeof v === 'string' ? v : '');

/** From the JSON document that comes with an image. */
export function parseConfig(document: unknown): ImageConfig {
  const c = ((document as { config?: unknown } | null)?.config ?? {}) as Record<string, unknown>;
  return {
    env: strings(c['Env']),
    entrypoint: strings(c['Entrypoint']),
    command: strings(c['Cmd']),
    workingDir: text(c['WorkingDir']) || '/',
    user: text(c['User']),
    ports: Object.keys((c['ExposedPorts'] as object | undefined) ?? {}),
    stopSignal: text(c['StopSignal']),
  };
}
