/** Control messages, see cmsg(3). */
import type { OpenFile } from '../fs/vfs.ts';
import type { TaskContext } from '../kernel/context.ts';
import { EINVAL, fail } from '../kernel/errno.ts';
import { StructWriter } from '../lib/struct.ts';
import {
  MSG_CMSG_CLOEXEC, MSG_CTRUNC, SCM_RIGHTS, SO_TIMESTAMP, SO_TIMESTAMP_NEW, SO_TIMESTAMPING, SO_TIMESTAMPING_NEW, SO_TIMESTAMPNS, SO_TIMESTAMPNS_NEW, SOL_SOCKET,
} from './constants.ts';
import type { Message, PeerCred, Socket } from './socket.ts';

const HEADER = 16;
/** Shown for users that do not exist here. */
const NOBODY = 65534;
const align = (n: number): number => (n + 7) & ~7;

export interface ControlMessage {
  level: number;
  type: number;
  data: Uint8Array;
  /** Open files that get a descriptor in the receiving process. */
  files?: OpenFile[];
  /** Credentials, which are translated for the receiving process. */
  cred?: PeerCred;
  /** Called when nobody can receive the message. */
  discard?: () => void;
}

export interface SentControl {
  level: number;
  type: number;
  data: Uint8Array;
}

/** Take apart what a program passed to sendmsg. */
export function parseControl(b: Uint8Array): SentControl[] {
  const out: SentControl[] = [];
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  let at = 0;
  while (at + HEADER <= b.length) {
    const length = dv.getUint32(at, true);
    if (dv.getUint32(at + 4, true) !== 0 || length < HEADER || at + length > b.length) fail(EINVAL);
    out.push({ level: dv.getInt32(at + 8, true), type: dv.getInt32(at + 12, true), data: b.subarray(at + HEADER, at + length) });
    at += align(length);
  }
  return out;
}

export function control(level: number, type: number, data: Uint8Array): ControlMessage {
  return { level, type, data };
}
export function control32(level: number, type: number, v: number): ControlMessage {
  return control(level, type, new StructWriter(4).u32(v).bytes);
}

/** Write control messages to the program's buffer. Returns the space used. */
export function writeControls(task: TaskContext, m: Message, addr: number, room: number): number {
  let at = 0;
  for (const c of m.controls) {
    if (room - at < HEADER) {
      m.result |= MSG_CTRUNC;
      c.discard?.();
      continue;
    }
    let { data } = c;
    if (c.files) {
      data = installFiles(task, c.files, Math.floor((room - at - HEADER) / 4), (m.flags & MSG_CMSG_CLOEXEC) !== 0);
      if (data.length < c.files.length * 4) m.result |= MSG_CTRUNC;
      if (data.length === 0) continue;
    }
    if (c.cred) {
      const { userns } = task.cred;
      const { uid, gid } = c.cred;
      data = new StructWriter(12).u32(c.cred.pid(task)).u32(uid < 0 ? NOBODY : userns.showUid(uid)).u32(gid < 0 ? NOBODY : userns.showGid(gid)).bytes;
    }
    let length = HEADER + data.length;
    if (length > room - at) {
      m.result |= MSG_CTRUNC;
      length = room - at;
      data = data.subarray(0, length - HEADER);
    }
    const w = new StructWriter(length);
    w.u64(length).u32(c.level >>> 0).u32(c.type).raw(data);
    task.mem.write(addr + at, w.bytes);
    at += Math.min(align(length), room - at);
  }
  return at;
}

/** SCM_RIGHTS: as many descriptors as there is room for. The other files are closed. */
function installFiles(task: TaskContext, files: OpenFile[], room: number, closeOnExec: boolean): Uint8Array {
  const fds: number[] = [];
  for (const [i, f] of files.entries()) {
    if (i < room && fds.length === i) {
      try {
        fds.push(task.files.install(f, closeOnExec));
        continue;
      } catch {
        // No free descriptor.
      }
    }
    f.drop();
  }
  const w = new StructWriter(fds.length * 4);
  for (const fd of fds) w.u32(fd);
  return w.bytes;
}

export function rightsMessage(files: OpenFile[]): ControlMessage {
  return { level: SOL_SOCKET, type: SCM_RIGHTS, data: new Uint8Array(0), files, discard: () => files.forEach((f) => f.drop()) };
}

/** Arrival time in the form that the socket asked for. */
export function addTimestamp(s: Socket, m: Message, stamp: bigint): void {
  if (s.wantsStamp) s.lastStamp = stamp || s.ns.kernel.realtime();
  if (s.timestamps === 0 && s.timestamping === 0) return;
  if (stamp === 0n) stamp = s.ns.kernel.realtime();
  const seconds = stamp / 1000000000n;
  const rest = stamp % 1000000000n;
  if (s.timestamps === 1) {
    m.controls.push(control(SOL_SOCKET, s.timestampsNew ? SO_TIMESTAMP_NEW : SO_TIMESTAMP, new StructWriter(16).u64(seconds).u64(rest / 1000n).bytes));
  } else if (s.timestamps === 2) {
    m.controls.push(control(SOL_SOCKET, s.timestampsNew ? SO_TIMESTAMPNS_NEW : SO_TIMESTAMPNS, new StructWriter(16).u64(seconds).u64(rest).bytes));
  }
  // SOF_TIMESTAMPING_RX_SOFTWARE together with SOF_TIMESTAMPING_SOFTWARE.
  if ((s.timestamping & 0x18) === 0x18) {
    m.controls.push(control(SOL_SOCKET, s.timestampsNew ? SO_TIMESTAMPING_NEW : SO_TIMESTAMPING, new StructWriter(48).u64(seconds).u64(rest).bytes));
  }
}
