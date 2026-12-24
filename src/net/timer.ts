/** A timer that is moved far more often than it fires. */
import type { KernelServices, Timer } from '../kernel/services.ts';

export class LazyTimer {
  private readonly kernel: KernelServices;
  private readonly fire: () => void;
  private armed: Timer | null = null;
  /** When it should fire, Infinity when it is off. */
  deadline = Infinity;

  constructor(kernel: KernelServices, fire: () => void) {
    this.kernel = kernel;
    this.fire = fire;
  }
  get active(): boolean {
    return this.deadline !== Infinity;
  }
  /** Moving the deadline further away costs nothing: the old timer fires, notices and goes back to sleep. */
  set(deadline: number): void {
    this.deadline = deadline;
    if (this.armed !== null) {
      if (this.armed.deadline <= deadline) return;
      this.armed.cancel();
    }
    this.armed = this.kernel.addTimer(deadline, this.expired);
  }
  /** Only makes sense for timers that fire again soon anyway. */
  clear(): void {
    this.deadline = Infinity;
  }
  /** Give the kernel's timer back too. */
  stop(): void {
    this.deadline = Infinity;
    this.armed?.cancel();
    this.armed = null;
  }
  private readonly expired = (): void => {
    this.armed = null;
    if (this.deadline === Infinity) return;
    if (this.deadline > this.kernel.now()) {
      this.armed = this.kernel.addTimer(this.deadline, this.expired);
      return;
    }
    this.deadline = Infinity;
    this.fire();
  };
}
