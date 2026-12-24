/**
 * Unix sockets can carry each other, even themselves, inside of messages. When
 * the only references to a group of sockets lie in the queues of that group,
 * nobody can ever read them, and counting references does not help.
 */
import type { OpenFile } from '../fs/vfs.ts';
import type { UnixSocket } from './unix.ts';

/** Called whenever a reference went away. Cheap unless the socket is inside of a message. */
export function collectIfStranded(s: UnixSocket): void {
  const { stack } = s.ns;
  const inside = stack.inFlight.get(s);
  if (inside === undefined || s.useCount !== inside || stack.collecting) return;
  stack.collecting = true;
  s.ns.kernel.defer(() => {
    stack.collecting = false;
    collect(stack.inFlight);
  });
}

function* filesIn(s: UnixSocket): Generator<OpenFile> {
  for (const p of s.queue) if (p.files) yield* p.files;
  // Connections that nobody accepted belong to their listener.
  for (const c of s.pending) yield* filesIn(c);
}

function collect(inFlight: ReadonlyMap<OpenFile, number>): void {
  const suspects = new Set<UnixSocket>();
  for (const [file, inside] of inFlight) if ('queue' in file && file.useCount === inside) suspects.add(file as UnixSocket);
  // Count the references that come from suspects. Whoever has others is alive, and so is all that it holds.
  const known = new Map<OpenFile, number>();
  for (const s of suspects) for (const f of filesIn(s)) known.set(f, (known.get(f) ?? 0) + 1);
  const alive: UnixSocket[] = [];
  for (const s of suspects) if ((known.get(s) ?? 0) < s.useCount) alive.push(s);
  for (let s = alive.pop(); s !== undefined; s = alive.pop()) {
    if (!suspects.delete(s)) continue;
    for (const f of filesIn(s)) if (suspects.has(f as UnixSocket)) alive.push(f as UnixSocket);
  }
  for (const s of suspects) s.hold();
  for (const s of suspects) {
    s.empty();
    for (const c of s.pending) c.empty();
  }
  for (const s of suspects) s.drop();
}
