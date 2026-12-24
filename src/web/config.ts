import type { ForwardOptions, NetworkOptions } from '../api.ts';

/** What the page is told to do, as config.json next to it. */
export interface PageConfig {
  title?: string;
  /** Name of the image, or its address if it begins with "./" or "/". */
  image?: string;
  /** Address of what has images by name and a network. */
  server?: string;
  disk?: string;
  diskSize?: number;
  memory?: number;
  hostname?: string;
  env?: Record<string, string>;
  network?: boolean | NetworkOptions;
  init?: string[] | 'auto';
  command?: string[];
  cwd?: string;
  user?: string;
  ports?: ForwardOptions[];
}
