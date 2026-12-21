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

  async pump(): Promise<void> {
    // Serialize jobs: TLS record encryption must stay single-file so sequence
    // numbers never race on a connection.
    if (this.#pumping) {
      return this.#pumping;
    }
    this.#pumping = (async () => {
      try {
        while (this.#jobs.length) {
          const jobs = this.#jobs.splice(0);
          for (const job of jobs) {
            try {
              await job();
            } catch (error) {
              this.#log(`[network] host job failed: ${error instanceof Error ? error.message : String(error)}`);
            }
          }
        }
      } finally {
        this.#pumping = undefined;
      }
    })();
    return this.#pumping;
  }
}
