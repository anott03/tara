// unkernel supports one live kernel per isolate thread. Cloudflare may place
// several Durable Objects in one isolate, and a reset object's promises and
// finally blocks never settle or run. A plain boolean therefore stayed set and
// blocked later boots until the isolate itself was replaced.
//
// The slot below is a lease, not a flag. The owner renews it from a timer in
// its own context; a reset object cancels that timer. A waiter that finds the
// lease silent for leaseMs, and still silent after one more confirmMs wait,
// reclaims it. The extra confirmation gives a live but busy owner's overdue
// timer a chance to run first.

export interface KernelLease {
  readonly token: symbol;
  readonly acquiredAt: number;
  /** Renew the lease now. */
  touch(): void;
  /** Release the slot. Safe to call more than once. */
  release(): void;
}

export class KernelBusyError extends Error {
  readonly code = "KERNEL_BUSY";
  constructor(message = "Another guest kernel is running in this isolate") {
    super(message);
    this.name = "KernelBusyError";
  }
}

interface KernelSlot {
  token: symbol;
  renewed: number;
  timer?: ReturnType<typeof setInterval>;
}

export interface AcquireKernelLeaseOptions {
  /** How long to wait for a live owner to release (or go stale). Default 8 s. */
  timeoutMs?: number;
  /** Maximum number of queued booters. Default 4. */
  maxWaiters?: number;
}

const renewMs = 500;
const leaseMs = 3000;
const confirmMs = 1000;
const waiterStaleMs = 2000;

let slot: KernelSlot | undefined;
const waiters = new Map<symbol, number>(); // ticket -> last poll

function liveHead() {
  const now = Date.now();
  for (const [ticket, seen] of waiters) {
    if (now - seen <= waiterStaleMs) {
      return ticket;
    }
    waiters.delete(ticket); // a waiter whose object was reset mid-wait
  }
  return undefined;
}

async function reclaimIfStale() {
  const held = slot;
  if (!held || Date.now() - held.renewed <= leaseMs) {
    return;
  }
  const seen = held.renewed;
  await new Promise<void>((resolve) => {
    setTimeout(resolve, confirmMs);
  });
  if (slot !== held || held.renewed !== seen) {
    return;
  }
  slot = undefined;
  if (held.timer !== undefined) {
    clearInterval(held.timer);
  }
  // Do not call the old kernel's stop(): its object is gone and stop() may
  // never settle. Booting a new kernel over it works.
}

export async function acquireKernelLease(options: AcquireKernelLeaseOptions = {}): Promise<KernelLease> {
  const timeoutMs = options.timeoutMs ?? 8000;
  const maxWaiters = options.maxWaiters ?? 4;
  liveHead();
  if (waiters.size >= maxWaiters) {
    throw new KernelBusyError("Guest kernel queue full");
  }
  const ticket = Symbol("kernel-waiter");
  waiters.set(ticket, Date.now());
  const deadline = Date.now() + timeoutMs;
  try {
    for (;;) {
      waiters.set(ticket, Date.now());
      if (slot) {
        await reclaimIfStale();
      }
      if (!slot && liveHead() === ticket) {
        break;
      }
      if (Date.now() >= deadline) {
        throw new KernelBusyError();
      }
      await new Promise<void>((resolve) => {
        setTimeout(resolve, 100);
      });
    }
    const mine: KernelSlot = { token: Symbol("kernel-owner"), renewed: Date.now() };
    mine.timer = setInterval(() => {
      mine.renewed = Date.now();
    }, renewMs);
    slot = mine;
    let released = false;
    return {
      token: mine.token,
      acquiredAt: mine.renewed,
      touch() {
        mine.renewed = Date.now();
      },
      release() {
        if (released) {
          return;
        }
        released = true;
        if (mine.timer !== undefined) {
          clearInterval(mine.timer);
        }
        if (slot === mine) {
          slot = undefined;
        }
      },
    };
  } finally {
    waiters.delete(ticket);
  }
}
