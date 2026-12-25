/** The options of an overlay mount, see Documentation/filesystems/overlayfs.rst. */
import { CAP_SYS_ADMIN } from '../../kernel/cred.ts';
import type { Cred } from '../../kernel/cred.ts';
import { EINVAL, EPERM, Errno, fail } from '../../kernel/errno.ts';
import type { Kernel } from '../../kernel/kernel.ts';
import type { Task } from '../../kernel/task.ts';
import type { ByteString } from '../../lib/bytes.ts';
import { MS_DIRSYNC, MS_LAZYTIME, MS_MANDLOCK, MS_SYNCHRONOUS, PathRef } from '../mount.ts';
import { isDir } from '../vfs.ts';
import type { MountSetting, MountSettings, Path } from '../vfs.ts';
import { pathString, walk } from '../walk.ts';
import type { Place } from '../walk.ts';

/** A directory that becomes a layer, and how the caller named it. */
export interface LayerSource {
  path: PathRef;
  /** Without the escapes of `lowerdir=`. */
  name: ByteString;
}

export type RedirectMode = 'on' | 'follow' | 'followdata' | 'nofollow';

const ON_OFF = ['on', 'off'];
const VALUES: Record<string, readonly string[]> = {
  redirect_dir: ['on', 'off', 'follow', 'nofollow'],
  index: ON_OFF,
  uuid: ['on', 'off', 'null', 'auto'],
  nfs_export: ON_OFF,
  xino: ['on', 'off', 'auto'],
  metacopy: ON_OFF,
  verity: ['on', 'off', 'require'],
  fsync: ['volatile', 'auto', 'strict'],
};
const FLAGS = new Set(['volatile', 'userxattr', 'default_permissions', 'override_creds', 'nooverride_creds']);
/** Options that mount(2) understands for every filesystem. */
const SYNC: Record<string, number> = { sync: MS_SYNCHRONOUS, dirsync: MS_DIRSYNC, mand: MS_MANDLOCK, lazytime: MS_LAZYTIME };
const GENERAL = new Set(['async', 'nolazytime', 'nomand', 'silent', 'posixacl', 'rw']);

/** "a\,b" is one option with a comma in it. */
function splitOptions(text: ByteString): ByteString[] {
  const out: ByteString[] = [];
  let at = '';
  for (let i = 0; i < text.length; i++) {
    if (text[i] === ',') {
      out.push(at);
      at = '';
      continue;
    }
    at += text[i];
    if (text[i] === '\\' && i + 1 < text.length) at += text[++i];
  }
  out.push(at);
  return out.filter((o) => o !== '');
}
const unescape = (s: ByteString): ByteString => s.replace(/\\([^])/g, '$1');

export class OverlaySettings implements MountSettings {
  private readonly kernel: Kernel;
  private readonly complain: (text: string) => void;
  readonly chosen = new Map<string, string>();
  readonly flags = new Set<string>();
  upper: LayerSource | null = null;
  work: LayerSource | null = null;
  lowers: LayerSource[] = [];
  data: LayerSource[] = [];
  /** The text of `lowerdir=`, or null when layers were added one by one. */
  lowerText: ByteString | null = null;
  readOnly = false;
  syncFlags = 0;

  constructor(kernel: Kernel, complain: (text: string) => void) {
    this.kernel = kernel;
    this.complain = complain;
  }

  /** For the log of the kernel. */
  private refuse(text: string, errno = EINVAL): never {
    this.kernel.log(3, `overlayfs: ${text}`);
    return fail(errno);
  }
  /** For the caller. */
  private bad(text: string): never {
    this.complain(text);
    return fail(EINVAL);
  }

  parse(t: Task, options: ByteString): void {
    for (const part of splitOptions(options)) {
      const eq = part.indexOf('=');
      const key = eq < 0 ? part : part.slice(0, eq);
      // Everybody but `lowerdir`, where a colon can be escaped as well, wants the plain text.
      const value = eq < 0 ? '' : part.slice(eq + 1).replace(/\\,/g, ',');
      this.set(t, { key, kind: eq < 0 ? 'flag' : 'string', value, place: null });
    }
  }

  set(t: Task, { key, kind, value, place }: MountSetting): void {
    if (key === 'ro') this.readOnly = true;
    else if (key in SYNC && kind === 'flag') this.syncFlags |= SYNC[key]!;
    else if (GENERAL.has(key)) return;
    else if (key in VALUES) {
      if (kind !== 'string' || !VALUES[key]!.includes(value)) this.bad(`Bad value for '${key}'`);
      this.chosen.set(key, value);
    } else if (FLAGS.has(key)) {
      if (kind !== 'flag') this.bad(`Bad value for '${key}'`);
      if (key === 'volatile') this.chosen.set('fsync', 'volatile');
      this.flags.add(key);
    } else if (['lowerdir', 'lowerdir+', 'datadir+', 'upperdir', 'workdir'].includes(key)) {
      this.setLayer(t, key, kind, value, place);
    } else {
      this.bad(`Unknown parameter '${key}'`);
    }
  }

  private setLayer(t: Task, key: string, kind: MountSetting['kind'], value: ByteString, place: Path | null): void {
    if (key === 'lowerdir') {
      if (kind !== 'string') this.bad(`Bad value for '${key}'`);
      this.setLowers(t, value);
      return;
    }
    if (kind !== 'file' && (kind !== 'string' || value === '')) this.bad(`Bad value for '${key}'`);
    if (key === 'upperdir' || key === 'workdir') {
      const layer = this.layer(t, unescape(value), place);
      const { upper, work } = this;
      if (key === 'upperdir') {
        if (layer.path.mount.sb.type.name === 'overlay' || layer.path.mount.sb.volatile) {
          layer.path.release();
          this.bad(`filesystem on ${layer.name} not supported as ${key}`);
        }
        upper?.path.release();
        this.upper = layer;
      } else {
        work?.path.release();
        this.work = layer;
      }
      return;
    }
    if (this.lowerText !== null) this.bad('lowerdir+ and datadir+ cannot follow lowerdir');
    if (key === 'lowerdir+' && this.data.length > 0) this.bad('regular lower layers cannot follow data layers');
    (key === 'datadir+' ? this.data : this.lowers).push(this.layer(t, value, place));
  }

  /** "upper:middle:lowest::data" */
  private setLowers(t: Task, text: ByteString): void {
    this.dropLowers();
    if (text === '') return;
    if (text.startsWith(':')) this.refuse('cannot append lower layer');
    this.lowerText = text;
    let data = false;
    for (let i = 0; i <= text.length; ) {
      let name = '';
      for (; i < text.length && text[i] !== ':'; i++) {
        if (text[i] === '\\' && i + 1 < text.length) i++;
        name += text[i];
      }
      if (name === '') {
        this.dropLowers();
        this.refuse('unescaped trailing colons in lowerdir mount option.');
      }
      try {
        (data ? this.data : this.lowers).push(this.layer(t, name, null));
      } catch (e) {
        this.dropLowers();
        throw e;
      }
      if (i === text.length) return;
      i++;
      if (text[i] === ':') {
        data = true;
        i++;
      } else if (data && i < text.length) {
        this.dropLowers();
        this.refuse('regular lower layers cannot follow data lower layers');
      }
    }
  }

  private layer(t: Task, name: ByteString, place: Path | null): LayerSource {
    let at = place as Place | null;
    if (at) {
      name = pathString(at, t.fs.root) ?? name;
    } else {
      try {
        at = walk(t, name);
      } catch (e) {
        if (e instanceof Errno) this.kernel.log(3, `overlayfs: failed to resolve '${name}': ${-e.errno}`);
        throw e;
      }
    }
    if (!isDir(at.dentry.inode.mode)) this.bad(`${name} is not a directory`);
    if (at.mount.sb.remote) this.bad(`${name} is served by a program`);
    return { path: new PathRef(at.mount, at.dentry), name };
  }

  private dropLowers(): void {
    for (const l of [...this.lowers, ...this.data]) l.path.release();
    this.lowers = [];
    this.data = [];
    this.lowerText = null;
  }
  dispose(): void {
    this.dropLowers();
    this.upper?.path.release();
    this.work?.path.release();
    this.upper = this.work = null;
  }
}

/** What the options add up to. */
export interface OverlayOptions {
  redirect: RedirectMode;
  index: boolean;
  metacopy: boolean;
  xino: 'on' | 'off' | 'auto';
  uuid: string;
  verity: string;
  fsync: string;
  userXattrs: boolean;
  defaultPermissions: boolean;
}

/** Bring the options in line with each other. */
export function decideOptions(kernel: Kernel, s: OverlaySettings, cred: Cred): OverlayOptions {
  const note = (text: string): void => kernel.log(6, `overlayfs: ${text}`);
  const refuse = (text: string, errno = EINVAL): never => {
    kernel.log(3, `overlayfs: ${text}`);
    return fail(errno);
  };
  const { chosen } = s;
  const upper = s.upper !== null;
  if (s.lowers.length + s.data.length === 0) refuse("missing 'lowerdir'");
  if (!upper && s.work) {
    note(`option "workdir=${s.work.name}" is useless in a non-upper mount, ignore`);
    s.work.path.release();
    s.work = null;
  }
  if (!upper && chosen.get('index') === 'on') {
    note('option "index=on" is useless in a non-upper mount, ignore');
    chosen.delete('index');
  }
  if (!upper && chosen.get('fsync') === 'volatile') {
    note('option "volatile" is meaningless in a non-upper mount, ignoring it.');
    chosen.delete('fsync');
  }
  if (upper && !s.work) refuse("missing 'workdir'");
  let uuid = chosen.get('uuid') ?? 'auto';
  if (!upper && uuid === 'on') {
    note('option "uuid=on" requires an upper fs, falling back to uuid=null.');
    uuid = 'null';
  } else if (!upper && uuid === 'off') {
    note('The uuid=off requires a single fs for lower and upper, falling back to uuid=null.');
    uuid = 'null';
  }

  const asked = chosen.get('redirect_dir');
  let redirect: RedirectMode = asked === undefined || asked === 'off' ? 'nofollow' : (asked as RedirectMode);
  // Without an upper layer nothing is ever moved.
  if (redirect === 'follow' && !upper) redirect = 'on';
  const metacopy = chosen.get('metacopy') === 'on';
  if (metacopy && redirect !== 'on') {
    if (asked !== undefined) refuse(`conflicting options: metacopy=on,redirect_dir=${redirect}`);
    redirect = 'on';
  }
  let index = chosen.get('index') === 'on';
  if (chosen.get('nfs_export') === 'on') {
    if (chosen.get('index') === 'off') refuse('conflicting options: nfs_export=on,index=off');
    if (metacopy && upper) refuse('conflicting options: nfs_export=on,metacopy=on');
    if (!upper && redirect !== 'nofollow') note('NFS export requires "redirect_dir=nofollow" on non-upper mount, falling back to nfs_export=off.');
    else note('NFS export is not available, falling back to nfs_export=off.');
    index = upper;
  }
  const userXattrs = s.flags.has('userxattr');
  if (userXattrs) {
    if (redirect !== 'nofollow' && asked !== undefined) refuse(`conflicting options: userxattr,redirect_dir=${redirect}`);
    if (metacopy) refuse('conflicting options: userxattr,metacopy=on');
  }
  if (!upper && s.lowers.length + s.data.length < 2) refuse('at least 2 lowerdir are needed while upperdir nonexistent');
  // Root of a user namespace cannot see or leave notes that only the administrator may touch.
  if (!userXattrs && !cred.capable(CAP_SYS_ADMIN, kernel.initUserns)) {
    if (metacopy || (redirect === 'on' && asked === 'on')) refuse('redirect_dir=on and metacopy=on need userxattr in a user namespace', EPERM);
    index = false;
  }
  if (s.data.length > 0 && redirect === 'nofollow') redirect = 'followdata';
  const xino = (chosen.get('xino') ?? 'off') as OverlayOptions['xino'];
  return {
    redirect, index, metacopy, xino, uuid, userXattrs, verity: chosen.get('verity') ?? 'off', fsync: chosen.get('fsync') ?? 'auto',
    defaultPermissions: s.flags.has('default_permissions'),
  };
}
