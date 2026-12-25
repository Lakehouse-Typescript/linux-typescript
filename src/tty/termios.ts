/** Terminal settings, see termios(3). Values of asm-generic. */
import { StructReader, StructWriter } from '../lib/struct.ts';

// Characters in c_cc
export const VINTR = 0;
export const VQUIT = 1;
export const VERASE = 2;
export const VKILL = 3;
export const VEOF = 4;
export const VTIME = 5;
export const VMIN = 6;
export const VSTART = 8;
export const VSTOP = 9;
export const VSUSP = 10;
export const VEOL = 11;
export const VREPRINT = 12;
export const VDISCARD = 13;
export const VWERASE = 14;
export const VLNEXT = 15;
export const VEOL2 = 16;
const NCCS = 19;

// c_iflag
export const IGNBRK = 0o1;
export const BRKINT = 0o2;
export const PARMRK = 0o10;
export const ISTRIP = 0o40;
export const INLCR = 0o100;
export const IGNCR = 0o200;
export const ICRNL = 0o400;
export const IUCLC = 0o1000;
export const IXON = 0o2000;
export const IXANY = 0o4000;
export const IXOFF = 0o10000;
export const IMAXBEL = 0o20000;
export const IUTF8 = 0o40000;

// c_oflag
export const OPOST = 0o1;
export const OLCUC = 0o2;
export const ONLCR = 0o4;
export const OCRNL = 0o10;
export const ONOCR = 0o20;
export const ONLRET = 0o40;
export const TABDLY = 0o14000;

// c_cflag
export const CBAUD = 0o10017;
export const CSIZE = 0o60;
export const CS8 = 0o60;
export const CREAD = 0o200;
export const HUPCL = 0o2000;
export const CLOCAL = 0o4000;
const B38400 = 0o17;

// c_lflag
export const ISIG = 0o1;
export const ICANON = 0o2;
export const XCASE = 0o4;
export const ECHO = 0o10;
export const ECHOE = 0o20;
export const ECHOK = 0o40;
export const ECHONL = 0o100;
export const NOFLSH = 0o200;
export const TOSTOP = 0o400;
export const ECHOCTL = 0o1000;
export const ECHOPRT = 0o2000;
export const ECHOKE = 0o4000;
export const FLUSHO = 0o10000;
export const IEXTEN = 0o100000;
export const EXTPROC = 0o200000;

const SPEEDS = [0, 50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800, 2400, 4800, 9600, 19200, 38400];
const FAST = [57600, 115200, 230400, 460800, 500000, 576000, 921600, 1000000, 1152000, 1500000, 2000000, 2500000, 3000000, 3500000, 4000000];
const BOTHER = 0o10000;

export class Termios {
  iflag = ICRNL | IXON;
  oflag = OPOST | ONLCR;
  cflag = B38400 | CS8 | CREAD | HUPCL;
  lflag = ISIG | ICANON | ECHO | ECHOE | ECHOK | ECHOCTL | ECHOKE | IEXTEN;
  line = 0;
  cc = Uint8Array.of(3, 28, 127, 21, 4, 0, 1, 0, 17, 19, 26, 0, 18, 15, 23, 22, 0, 0, 0);
  ispeed = 38400;
  ospeed = 38400;

  copy(): Termios {
    const t = Object.assign(new Termios(), this);
    t.cc = this.cc.slice();
    return t;
  }
  /** struct termios of TCGETS (36 bytes) or struct termios2 of TCGETS2 (44 bytes). */
  encode(extended: boolean): Uint8Array {
    const w = new StructWriter(extended ? 44 : 36);
    w.u32(this.iflag).u32(this.oflag).u32(this.cflag).u32(this.lflag).u8(this.line).raw(this.cc);
    if (extended) w.u32(this.ispeed).u32(this.ospeed);
    return w.bytes;
  }
  static size(extended: boolean): number {
    return extended ? 44 : 36;
  }
  static decode(b: Uint8Array, old: Termios): Termios {
    const r = new StructReader(b);
    const t = old.copy();
    t.iflag = r.u32();
    t.oflag = r.u32();
    t.cflag = r.u32();
    t.lflag = r.u32();
    t.line = r.u8();
    t.cc = r.raw(NCCS).slice();
    const code = t.cflag & CBAUD;
    if (b.length >= 44 && code === BOTHER) {
      t.ispeed = r.u32();
      t.ospeed = r.u32();
    } else {
      t.ispeed = t.ospeed = (code & 0o10000 ? FAST[(code & 0o17) - 1] : SPEEDS[code]) ?? 38400;
    }
    return t;
  }
}

/** What TIOCSLCKTRMIOS holds in place: each bit that is set, each character that is not 0. */
export class Locks {
  readonly bytes = new Uint8Array(36);

  /** Settings of `next` that are free to change, and the others as they are. */
  apply(next: Termios, now: Termios): Termios {
    const r = new StructReader(this.bytes);
    const out = next.copy();
    for (const flags of ['iflag', 'oflag', 'cflag', 'lflag'] as const) {
      const fixed = r.u32();
      out[flags] = ((next[flags] & ~fixed) | (now[flags] & fixed)) >>> 0;
    }
    if (r.u8()) out.line = now.line;
    r.raw(NCCS).forEach((fixed, i) => {
      if (fixed) out.cc[i] = now.cc[i]!;
    });
    if ((out.cflag & CBAUD) !== (next.cflag & CBAUD)) [out.ispeed, out.ospeed] = [now.ispeed, now.ospeed];
    return out;
  }
}

export interface WinSize {
  rows: number;
  cols: number;
  xpixel: number;
  ypixel: number;
}
