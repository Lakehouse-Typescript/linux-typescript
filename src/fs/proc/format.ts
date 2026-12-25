import type { Task } from '../../kernel/task.ts';
import type { ByteString } from '../../lib/bytes.ts';
import type { MountNode, PeerGroup } from '../mount.ts';
import {
  MS_DIRSYNC, MS_LAZYTIME, MS_MANDLOCK, MS_NOATIME, MS_NODEV, MS_NODIRATIME, MS_NOEXEC, MS_NOSUID, MS_NOSYMFOLLOW, MS_RDONLY, MS_RELATIME, MS_SYNCHRONOUS,
} from '../mount.ts';
import { devMajor, devMinor } from '../vfs.ts';
import type { SuperBlock } from '../vfs.ts';
import { pathString } from '../walk.ts';
import type { Place } from '../walk.ts';

/** Blanks and the like in names of mount tables are written as octal numbers. */
export const escapeName = (s: ByteString): string => s.replace(/[ \t\n\\#]/g, (c) => `\\${c.charCodeAt(0).toString(8).padStart(3, '0')}`);

const names = (flags: number, table: [number, string][]): string => table.filter(([bit]) => flags & bit).map(([, name]) => `,${name}`).join('');

const mountOptions = (m: MountNode): string =>
  names(m.flags, [
    [MS_NOSUID, 'nosuid'], [MS_NODEV, 'nodev'], [MS_NOEXEC, 'noexec'], [MS_NOATIME, 'noatime'], [MS_NODIRATIME, 'nodiratime'], [MS_RELATIME, 'relatime'],
    [MS_NOSYMFOLLOW, 'nosymfollow'],
  ]) + (m.ids ? ',idmapped' : '');
const syncOptions = (sb: SuperBlock): string =>
  names(sb.syncFlags, [[MS_SYNCHRONOUS, 'sync'], [MS_DIRSYNC, 'dirsync'], [MS_MANDLOCK, 'mand'], [MS_LAZYTIME, 'lazytime']]);

/** Every mount that can be seen from `root`, with the path of its mount point. */
function* visible(root: Place): Generator<[MountNode, ByteString]> {
  const ns = root.mount.namespace;
  if (!ns?.root) return;
  for (const m of ns.list()) {
    const at = pathString({ mount: m, dentry: m.root }, root);
    if (at !== null) yield [m, at];
  }
}

export function mounts(root: Place): string {
  let out = '';
  for (const [m, at] of visible(root)) {
    out += `${escapeName(m.source)} ${escapeName(at)} ${m.sb.typeName} ${m.readOnly ? 'ro' : 'rw'}${syncOptions(m.sb)}${mountOptions(m)}${m.sb.showOptions()} 0 0\n`;
  }
  return out;
}

/** The part of the filesystem that a mount shows. */
export function mountRootPath(m: MountNode, reader: Task): ByteString {
  const seen = m.sb.rootSeenBy(reader, m.root.inode);
  if (seen !== null) return seen;
  let path = '';
  for (let d = m.root; d.parent; d = d.parent) path = `/${d.name}${path}`;
  if (path !== '') return m.root.gone ? `${path}//deleted` : path;
  return m.root.name;
}

/** The closest group above a mount that somebody at `root` can see, see `propagate_from` in proc(5). */
export function upstream(m: MountNode, root: Place): PeerGroup | null {
  const seen = new Set<PeerGroup>();
  for (let group = m.master; group && !seen.has(group); ) {
    seen.add(group);
    const members = [...group.members];
    if (members.some((x) => x.namespace === root.mount.namespace && pathString({ mount: x, dentry: x.root }, root) !== null)) return group;
    group = members.find((x) => x.master)?.master ?? null;
  }
  return null;
}

export function mountInfo(root: Place, reader: Task): string {
  let out = '';
  for (const [m, at] of visible(root)) {
    const { sb } = m;
    let tags = '';
    if (m.peers) tags += ` shared:${m.peers.id}`;
    if (m.master) {
      const from = upstream(m, root);
      tags += ` master:${m.master.id}`;
      if (from && from !== m.master) tags += ` propagate_from:${from.id}`;
    }
    if (m.unbindable) tags += ' unbindable';
    out +=
      `${m.id} ${m.parent?.id ?? m.id} ${devMajor(sb.dev)}:${devMinor(sb.dev)} ${escapeName(mountRootPath(m, reader))} ${escapeName(at)} ` +
      `${m.flags & MS_RDONLY ? 'ro' : 'rw'}${mountOptions(m)}${tags} - ${sb.typeName} ${escapeName(m.source)} ` +
      `${sb.readOnly ? 'ro' : 'rw'}${syncOptions(sb)}${sb.showOptions()}\n`;
  }
  return out;
}

export function mountStats(root: Place): string {
  let out = '';
  for (const [m, at] of visible(root)) out += `device ${escapeName(m.source)} mounted on ${escapeName(at)} with fstype ${m.sb.typeName}\n`;
  return out;
}

export const kB = (pages: number): number => pages * 4;
/** "Name:      123 kB" */
export const kiloLine = (name: string, kilobytes: number, width: number): string => `${name}:${String(kilobytes).padStart(width)} kB\n`;
export const ticks = (ns: number): number => Math.floor(ns / 1e7);
export const hex = (n: number, width = 8): string => n.toString(16).padStart(width, '0');
