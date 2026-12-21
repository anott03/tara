// Crypto and fetch() must run in a live Worker request, not from the kernel's
// JSPI syscall path (which can resume outside a request). Jobs queued here are
// performed by a live request calling pump() / pumpWhile(), like
// Computerplease's HostPump.
export class HostPump {
  #jobs: Array<() => Promise<void>> = [];
  #waiters = new Set<() => void>();
  #pumping?: Promise<void>;
  readonly #log: (msg: string) => void;

  constructor(log: (msg: string) => void = () => undefined) {
    this.#log = log;
  }

  add(job: () => Promise<void>) {
    this.#jobs.push(job);
    for (const wake of this.#waiters) {
      wake();
    }
    this.#waiters.clear();
  }

  hasJobs(): boolean {
    return this.#jobs.length > 0;
  }

  wait(): { promise: Promise<void>; cancel: () => void } {
    if (this.#jobs.length) {
      return { promise: Promise.resolve(), cancel() { /* already runnable */ } };
    }
    let resolve!: () => void;
    const promise = new Promise<void>((r) => {
      resolve = r;
    });
    const cancel = () => {
      this.#waiters.delete(resolve);
    };
    this.#waiters.add(resolve);
    return { promise, cancel };
  }

  needed(): Promise<void> {
    return this.wait().promise;
  }

  /**
   * Run queued jobs in the calling live request until none are queued or
   * running. Jobs run concurrently: each connection orders its own work (the
   * TLS server chains its records, the HTTP bridge has a processing guard),
   * so one connection waiting on the guest, such as a paused download, must
   * not stall every other connection's DNS, connects and TLS.
   */
  async pump(): Promise<void> {
    if (this.#pumping) {
      return this.#pumping;
    }
    this.#pumping = (async () => {
      const running = new Set<Promise<void>>();
      try {
        for (;;) {
          for (const job of this.#jobs.splice(0)) {
            const run: Promise<void> = job()
              .catch((error: unknown) => {
                this.#log(`[network] host job failed: ${error instanceof Error ? error.message : String(error)}`);
              })
              .finally(() => running.delete(run));
            running.add(run);
          }
          if (!running.size) {
            if (!this.#jobs.length) {
              return;
            }
            continue;
          }
          const queued = this.wait();
          try {
            await Promise.race([...running, queued.promise]);
          } finally {
            queued.cancel();
          }
        }
      } finally {
        this.#pumping = undefined;
      }
    })();
    return this.#pumping;
  }
}
