/**
 * The hardware clock, see rtc(4) and Documentation/admin-guide/rtc.rst. It is
 * the clock of the computer around this one, so it goes on while that one
 * sleeps. What a program sets here is only kept as a difference to it.
 */
import { OpenFile } from '../fs/vfs.ts';
import type { Inode, Path } from '../fs/vfs.ts';
import { StructReader, StructWriter } from '../lib/struct.ts';
import type { TaskContext } from './context.ts';
import { CAP_SYS_RESOURCE, CAP_SYS_TIME } from './cred.ts';
import { EACCES, EAGAIN, EBUSY, EINVAL, ENOTTY, ERANGE, ESPIPE, fail, RESTART_IF_ALLOWED } from './errno.ts';
import type { IoBuf } from './iobuf.ts';
import type { Kernel } from './kernel.ts';
import type { Timer } from './services.ts';
import type { Task } from './task.ts';
import { POLLIN, POLLRDNORM, WaitQueue } from './wait.ts';
import type { Blocking, Maybe } from './wait.ts';

const RTC = {
  AIE_ON: 0x7001, AIE_OFF: 0x7002, UIE_ON: 0x7003, UIE_OFF: 0x7004, PIE_ON: 0x7005, PIE_OFF: 0x7006,
  ALM_SET: 0x40247007, ALM_READ: 0x80247008, RD_TIME: 0x80247009, SET_TIME: 0x4024700a, IRQP_READ: 0x8008700b, IRQP_SET: 0x4008700c,
  EPOCH_SET: 0x4008700e, WKALM_SET: 0x4028700f, WKALM_RD: 0x80287010, PARAM_GET: 0x40187013, PARAM_SET: 0x40187014,
} as const;
/** What happened, in the lowest byte of what a program reads. */
const [ANY, PERIODIC, ALARM, UPDATE] = [0x80, 0x40, 0x20, 0x10];
const MAX_FREQUENCY = 8192;
const NS = 1_000_000_000n;
const DAY = 86400;
/** A counter of 64 bits with nanoseconds. */
export const LAST_SECOND = 18446744073;
/** Bits of RTC_PARAM_FEATURES: an alarm, and interrupts at every second. */
const FEATURES = 0x11n;
const TIME_SIZE = 36;

/** struct rtc_time, which has the fields of gmtime(3), but days of the year start with 1. */
export function encodeTime(seconds: number): Uint8Array {
  const d = new Date(seconds * 1000);
  const year = d.getUTCFullYear();
  const dayOfYear = Math.floor((d.getTime() - Date.UTC(year, 0, 0)) / (DAY * 1000));
  const w = new StructWriter(TIME_SIZE);
  for (const n of [d.getUTCSeconds(), d.getUTCMinutes(), d.getUTCHours(), d.getUTCDate(), d.getUTCMonth(), year - 1900, d.getUTCDay(), dayOfYear, 0]) w.u32(n >>> 0);
  return w.bytes;
}
function decodeTime(b: Uint8Array): { seconds: number; clock: number } {
  const r = new StructReader(b);
  const [sec, min, hour, day, month, year] = Array.from({ length: 6 }, () => r.u32() | 0) as [number, number, number, number, number, number];
  const clock = hour * 3600 + min * 60 + sec;
  const inDay = sec >= 0 && sec < 60 && min >= 0 && min < 60 && hour >= 0 && hour < 24;
  const d = new Date(Date.UTC(year + 1900, month, day));
  const exists = year >= 70 && month >= 0 && month < 12 && day >= 1 && d.getUTCMonth() === month;
  return { seconds: inDay && exists ? d.getTime() / 1000 + clock : NaN, clock: inDay ? clock : NaN };
}

/** The clock itself. Alarms go on when nobody has it open. */
export class HardwareClock {
  private readonly kernel: Kernel;
  /** Nanoseconds that it is ahead of the computer around. */
  private ahead = 0n;
  alarm = { enabled: false, time: 0 };
  /** Tell about every new second. */
  updates = false;
  periodic = false;
  frequency = 1;
  maxUserFrequency = 64;
  inUse = false;
  readonly queue = new WaitQueue();
  private happened = 0;
  private count = 0;
  private alarmTimer: Timer | null = null;
  private updateTimer: Timer | null = null;
  private periodicTimer: Timer | null = null;

  constructor(kernel: Kernel) {
    this.kernel = kernel;
  }
  private now(): bigint {
    return this.kernel.clock.outside() + this.ahead;
  }
  get seconds(): number {
    return Number(this.now() / NS);
  }
  set(seconds: number): void {
    this.ahead += BigInt(seconds) * NS - this.now();
    this.armAlarm();
    if (this.updates) this.armUpdates();
  }

  private tell(kind: number): void {
    this.happened |= ANY | kind;
    this.count++;
    this.queue.wake();
  }
  get ready(): boolean {
    return this.count > 0;
  }
  /** Number and kinds of events since the last time. */
  take(): bigint {
    const all = (BigInt(this.count) << 8n) | BigInt(this.happened);
    this.count = this.happened = 0;
    return all;
  }

  /** Monotonic time of a second of this clock. */
  private at(second: number): number {
    return this.kernel.now() + Math.max(0, Number(BigInt(second) * NS - this.now()));
  }
  setAlarm(time: number, enabled: boolean): void {
    this.alarm = { enabled, time };
    this.armAlarm();
  }
  private armAlarm(): void {
    this.alarmTimer?.cancel();
    this.alarmTimer = null;
    const { alarm } = this;
    if (!alarm.enabled) return;
    this.alarmTimer = this.kernel.addTimer(this.at(alarm.time), () => {
      // The computer around may have had its clock set.
      if (this.seconds < alarm.time) return this.armAlarm();
      this.alarm = { ...alarm, enabled: false };
      this.tell(ALARM);
    });
  }
  setUpdates(on: boolean): void {
    if (on === this.updates) return;
    this.updates = on;
    this.armUpdates();
  }
  private armUpdates(): void {
    this.updateTimer?.cancel();
    this.updateTimer = null;
    if (!this.updates) return;
    const next = this.seconds + 1;
    this.updateTimer = this.kernel.addTimer(this.at(next), () => {
      if (this.seconds >= next) this.tell(UPDATE);
      this.armUpdates();
    });
  }
  setPeriodic(on: boolean, frequency = this.frequency): void {
    this.periodicTimer?.cancel();
    this.periodicTimer = null;
    this.periodic = on;
    this.frequency = frequency;
    if (!on) return;
    const start = this.kernel.now();
    const tick = (n: number): void => {
      this.periodicTimer = this.kernel.addTimer(start + (n * 1e9) / frequency, () => {
        // What came due while nobody looked counts too.
        const due = Math.max(n, Math.floor(((this.kernel.now() - start) * frequency) / 1e9));
        this.count += due - n;
        this.tell(PERIODIC);
        tick(due + 1);
      });
    };
    tick(1);
  }
}

export class ClockFile extends OpenFile {
  private readonly clock: HardwareClock;
  constructor(clock: HardwareClock, inode: Inode, path: Path, flags: number) {
    if (clock.inUse) fail(EBUSY);
    super(inode, path, flags);
    this.clock = clock;
    clock.inUse = true;
    clock.take();
  }

  // pread(2) works like read(2), while lseek(2) fails.
  override get seekable(): boolean {
    return true;
  }
  override seek(): number {
    return fail(ESPIPE);
  }

  private give(buf: IoBuf): number {
    const w = new StructWriter(buf.left < 8 ? 4 : 8);
    const events = this.clock.take();
    return buf.put((buf.left < 8 ? w.u32(Number(events & 0xffffffffn)) : w.u64(events)).bytes);
  }
  override read(task: TaskContext, buf: IoBuf, _at: number, nonBlocking: boolean): Maybe<number> {
    const { clock } = this;
    if (buf.left !== 4 && buf.left < 8) return fail(EINVAL);
    if (clock.ready) return this.give(buf);
    if (nonBlocking || this.nonBlocking) return fail(EAGAIN);
    const self = this;
    return (function* (): Blocking<number> {
      while (!clock.ready) if ((yield* task.sleep(clock.queue)) === 'signal') return -RESTART_IF_ALLOWED;
      return self.give(buf);
    })();
  }
  override poll(): number {
    return this.clock.ready ? POLLIN | POLLRDNORM : 0;
  }
  override announces(): boolean {
    return true;
  }
  override pollQueues(): readonly WaitQueue[] {
    return [this.clock.queue];
  }

  override ioctl(task: TaskContext, request: number, arg: number): number {
    const t = task as Task;
    const { clock } = this;
    const { mem } = t;
    /** Fast interrupts are work for the whole machine. */
    const allowed = (frequency: number): void => {
      if (frequency > clock.maxUserFrequency && !t.capable(CAP_SYS_RESOURCE)) fail(EACCES);
    };
    switch (request >>> 0) {
      case RTC.RD_TIME:
        mem.write(arg, encodeTime(clock.seconds));
        return 0;
      case RTC.SET_TIME: {
        if (!t.capable(CAP_SYS_TIME)) fail(EACCES);
        const { seconds } = decodeTime(mem.read(arg, TIME_SIZE));
        if (Number.isNaN(seconds)) fail(EINVAL);
        if (seconds > LAST_SECOND) fail(ERANGE);
        clock.set(seconds);
        return 0;
      }
      case RTC.ALM_READ:
        mem.write(arg, encodeTime(clock.alarm.time));
        return 0;
      case RTC.ALM_SET: {
        // Only the time of the day counts: the next one that is ahead.
        const time = decodeTime(mem.read(arg, TIME_SIZE)).clock;
        if (Number.isNaN(time)) fail(EINVAL);
        const now = clock.seconds;
        const today = now - (now % DAY) + time;
        clock.setAlarm(today < now ? today + DAY : today, false);
        return 0;
      }
      case RTC.WKALM_RD:
        mem.write(arg, new StructWriter(4 + TIME_SIZE).u8(clock.alarm.enabled ? 1 : 0).at(4).raw(encodeTime(clock.alarm.time)).bytes);
        return 0;
      case RTC.WKALM_SET: {
        const b = mem.read(arg, 4 + TIME_SIZE);
        const { seconds } = decodeTime(b.subarray(4));
        if (Number.isNaN(seconds)) fail(EINVAL);
        if (seconds > LAST_SECOND) fail(ERANGE);
        clock.setAlarm(seconds, b[0] !== 0);
        return 0;
      }
      case RTC.AIE_ON:
      case RTC.AIE_OFF:
        clock.setAlarm(clock.alarm.time, request >>> 0 === RTC.AIE_ON);
        return 0;
      case RTC.UIE_ON:
      case RTC.UIE_OFF:
        clock.setUpdates(request >>> 0 === RTC.UIE_ON);
        return 0;
      case RTC.PIE_ON:
        allowed(clock.frequency);
        if (!clock.periodic) clock.setPeriodic(true);
        return 0;
      case RTC.PIE_OFF:
        clock.setPeriodic(false);
        return 0;
      case RTC.IRQP_READ:
        mem.writeU64(arg, BigInt(clock.frequency));
        return 0;
      case RTC.IRQP_SET:
        allowed(arg);
        if (arg < 1 || arg > MAX_FREQUENCY) fail(EINVAL);
        clock.setPeriodic(clock.periodic, arg);
        return 0;
      case RTC.EPOCH_SET:
        // The right is asked for first, and then this clock has no such thing.
        return fail(t.capable(CAP_SYS_TIME) ? ENOTTY : EACCES);
      case RTC.PARAM_GET: {
        const r = new StructReader(mem.read(arg, 24));
        if (Number(r.u64()) !== 0 || r.skip(8).u32() !== 0) fail(EINVAL);
        mem.write(arg, new StructWriter(24).at(8).u64(FEATURES).bytes);
        return 0;
      }
      case RTC.PARAM_SET:
        return fail(EINVAL);
      default:
        return fail(ENOTTY);
    }
  }

  protected override release(): void {
    const { clock } = this;
    clock.setUpdates(false);
    clock.setPeriodic(false);
    clock.inUse = false;
  }
}

/** What /proc/driver/rtc says. */
export function clockReport(clock: HardwareClock): string {
  const text = (seconds: number): [string, string] => {
    const [date, time] = new Date(seconds * 1000).toISOString().split('T') as [string, string];
    return [time.slice(0, 8), date];
  };
  const [time, date] = text(clock.seconds);
  const [alarmTime, alarmDate] = text(clock.alarm.time);
  const yes = (on: boolean): string => (on ? 'yes' : 'no');
  return `rtc_time\t: ${time}\nrtc_date\t: ${date}\nalrm_time\t: ${alarmTime}\nalrm_date\t: ${alarmDate}\nalarm_IRQ\t: ${yes(clock.alarm.enabled)}\n` +
    `alrm_pending\t: no\nupdate IRQ enabled\t: ${yes(clock.updates)}\nperiodic IRQ enabled\t: ${yes(clock.periodic)}\n` +
    `periodic IRQ frequency\t: ${clock.frequency}\nmax user IRQ frequency\t: ${clock.maxUserFrequency}\n24hr\t\t: yes\n`;
}
