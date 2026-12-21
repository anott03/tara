// unkernel's short poll_oneoff waits race a host timer against Atomics.waitAsync.
// In workerd a waitAsync continuation can run outside any request, where
// clearing the timer throws and leaves the guest permanently parked. Keep the
// host timer as the fallback, as Computerplease does for its unkernel guests.
const nativeWait = Atomics.waitAsync;
const probe = new Uint8Array(1);
if (nativeWait) {
  Atomics.waitAsync = ((...args: Parameters<typeof nativeWait>) => {
    const result = nativeWait.apply(Atomics, args);
    if (result.async) {
      result.value = result.value.then((value) => {
        try {
          crypto.getRandomValues(probe);
          return value;
        } catch {
          return new Promise<never>(() => {});
        }
      });
    }
    return result;
  }) as typeof nativeWait;
}

// Hosted Workers freeze performance.now() while JavaScript runs; it only
// advances across I/O. unkernel derives the guest's monotonic clock from it,
// and that clock drives timer interrupts, scheduler preemption and the
// kernel's ~20 ms yield to the host event loop. With a frozen clock, a
// CPU-bound guest process is never preempted and never yields, so it holds the
// Durable Object thread until the runtime resets the object ("exceeded its CPU
// time limit"). Local workerd does not freeze time, so this only shows hosted.
//
// The clock below advances by a calibrated step on every read made while the
// host clock is frozen, and resyncs to the host clock whenever it moves. It
// never goes backwards. The step is the measured host time per read during
// busy runs, so guest time tracks real time.
const minStepMs = 0.02;
const maxStepMs = 2;
const calibrationReads = 32;
const hostNow = performance.now.bind(performance);
let readHost = hostNow;
let lastHost = readHost();
let clock = lastHost;
let frozenReads = 0;
let stepMs = 0.5;

function guestNow(): number {
  const host = readHost();
  if (host !== lastHost) {
    if (frozenReads >= calibrationReads) {
      const measured = (host - lastHost) / frozenReads;
      // Smooth: the interval between host clock updates also includes I/O.
      stepMs = Math.min(maxStepMs, Math.max(minStepMs, stepMs * 0.75 + measured * 0.25));
    }
    lastHost = host;
    frozenReads = 0;
    clock = Math.max(clock, host);
  } else {
    frozenReads++;
    clock += stepMs;
  }
  return clock;
}

performance.now = guestNow;

/** Clock state for /remote/diagnostics. */
export function guestClockStats() {
  return { stepMs, aheadOfHostMs: Math.max(0, clock - hostNow()) };
}

/**
 * Test hook: make the host clock advance only when the event loop runs, as on
 * hosted Workers, so local workerd reproduces hosted guest scheduling.
 */
export function simulateFrozenHostClock() {
  if (readHost !== hostNow) return;
  let frozen = hostNow();
  setInterval(() => {
    frozen = hostNow();
  }, 1);
  readHost = () => frozen;
}
