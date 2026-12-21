import type { KernelHandle } from "unkernel/web";

export type LifecycleState = "cold" | "booting" | "running" | "stopping";
export type LogDetails = Record<string, string | number | boolean | null | undefined>;

export interface LifecycleExit {
  code: number;
  reason: string;
  kind: string;
  at: number;
  generation: number;
  unexpected: boolean;
}

/**
 * One guest kernel generation. Persisted, so it survives a Durable Object
 * reset: a generation the next boot finds without an `end` was lost to a
 * reset of the object, not to a guest exit or stop.
 */
export interface GenerationRecord {
  generation: number;
  reason: string;
  bootedAt: number;
  /** Last successful heartbeat; bounds when a reset happened. */
  lastAliveAt?: number;
  endedAt?: number;
  end?: string;
}

/** A platform error seen by the Worker, such as Cloudflare resetting the object. */
export interface PlatformError {
  at: number;
  message: string;
}

const maxHistory = 20;
const maxPlatformErrors = 10;

export interface LifecycleDiagnostics {
  state: LifecycleState;
  generation: number;
  running: boolean;
  booting: boolean;
  stopping: boolean;
  desiredRunning: boolean;
  bootedAt?: number;
  stoppedAt?: number;
  lastExit?: LifecycleExit;
  lastError?: string;
  lastBootError?: string;
  bootAttempts: number;
  bootFailures: number;
  autoBootFailures: number;
  nextRetryAt?: number;
  lastHeartbeatAt?: number;
  lastHeartbeatError?: string;
  heartbeatCount: number;
  heartbeatFailures: number;
  guestUptime?: string;
  alarmAt?: number | null;
  history: Array<GenerationRecord>;
  platformErrors: Array<PlatformError>;
}

export interface GuestLifecycleOptions<Assets> {
  storage?: DurableObjectStorage;
  context?: Pick<DurableObjectState, "waitUntil">;
  boot(assets: Assets, signal: AbortSignal): Promise<KernelHandle>;
  stopVm(vm: KernelHandle): Promise<void>;
  heartbeat?(vm: KernelHandle, signal: AbortSignal): Promise<string | void>;
  onExit?(generation: number, exit: LifecycleExit): void;
  onLog?(message: string, details?: LogDetails): void;
  now?: () => number;
  alarmIntervalMs?: number;
  bootTimeoutMs?: number;
  heartbeatTimeoutMs?: number;
  stopTimeoutMs?: number;
  retryBaseMs?: number;
  retryMaxMs?: number;
}

interface PersistedLifecycle {
  generation?: number;
  desiredRunning?: boolean;
  lastBootAt?: number;
  lastStopAt?: number;
  lastError?: string;
  history?: Array<GenerationRecord>;
  platformErrors?: Array<PlatformError>;
}

interface BootResult {
  vm: KernelHandle;
  generation: number;
}

const STORAGE_KEY = "rex:lifecycle";
const DEFAULT_ALARM_MS = 15_000;
const DEFAULT_BOOT_MS = 120_000;
const DEFAULT_HEARTBEAT_MS = 10_000;
const DEFAULT_STOP_MS = 15_000;
const DEFAULT_RETRY_MS = 30_000;
const MAX_RETRY_MS = 5 * 60_000;

export function formatError(error: unknown): string {
  if (error instanceof Error) {
    return error.message || error.name;
  }
  try {
    return String(error);
  } catch {
    return "unknown error";
  }
}

export function isAbortError(error: unknown): boolean {
  if (!error || typeof error !== "object") {
    return false;
  }
  const { name, code } = error as { name?: unknown; code?: unknown };
  return name === "AbortError" || name === "TimeoutError" || code === "ABORTED" || code === "ETIMEDOUT";
}

export function withTimeout<T>(
  promise: Promise<T>,
  ms: number,
  label: string,
  onTimeout?: (error: Error) => void,
): Promise<T> {
  if (!Number.isFinite(ms) || ms <= 0) {
    return promise;
  }
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      const error = new Error(`${label} timed out after ${ms}ms`);
      error.name = "TimeoutError";
      onTimeout?.(error);
      reject(error);
    }, ms);
  });
  return Promise.race([promise, timeout]).finally(() => {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  });
}

export function raceAbort<T>(promise: Promise<T>, signal: AbortSignal, label: string): Promise<T> {
  const abortError = () => {
    const error = new Error(`${label} aborted: ${formatError(signal.reason)}`);
    error.name = "AbortError";
    return error;
  };
  if (signal.aborted) {
    return Promise.reject(abortError());
  }
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(abortError());
    signal.addEventListener("abort", onAbort, { once: true });
    promise.then(
      (value) => {
        signal.removeEventListener("abort", onAbort);
        resolve(value);
      },
      (error: unknown) => {
        signal.removeEventListener("abort", onAbort);
        reject(error);
      },
    );
  });
}

export class GuestLifecycle<Assets> {
  private readonly now: () => number;
  private readonly alarmMs: number;
  private readonly bootMs: number;
  private readonly heartbeatMs: number;
  private readonly stopMs: number;
  private readonly retryBaseMs: number;
  private readonly retryMaxMs: number;

  private state: LifecycleState = "cold";
  private generation = 0;
  private history: Array<GenerationRecord> = [];
  private platformErrors: Array<PlatformError> = [];
  private vm?: KernelHandle;
  private bootPromise?: Promise<BootResult>;
  private stopPromise?: Promise<void>;
  private desiredRunning = false;
  private loaded = false;
  private loadPromise?: Promise<void>;
  private persistQueue: Promise<void> = Promise.resolve();

  private bootedAt?: number;
  private stoppedAt?: number;
  private lastExit?: LifecycleExit;
  private lastError?: string;
  private lastBootError?: string;
  private bootAttempts = 0;
  private bootFailures = 0;
  private autoBootFailures = 0;
  private nextRetryAt?: number;
  private lastHeartbeatAt?: number;
  private lastHeartbeatError?: string;
  private heartbeatCount = 0;
  private heartbeatFailures = 0;
  private guestUptime?: string;
  private alarmAt: number | null = null;

  constructor(private readonly options: GuestLifecycleOptions<Assets>) {
    const now = options.now;
    this.now = now ? () => now() : () => Date.now();
    this.alarmMs = options.alarmIntervalMs ?? DEFAULT_ALARM_MS;
    this.bootMs = options.bootTimeoutMs ?? DEFAULT_BOOT_MS;
    this.heartbeatMs = options.heartbeatTimeoutMs ?? DEFAULT_HEARTBEAT_MS;
    this.stopMs = options.stopTimeoutMs ?? DEFAULT_STOP_MS;
    this.retryBaseMs = options.retryBaseMs ?? DEFAULT_RETRY_MS;
    this.retryMaxMs = options.retryMaxMs ?? MAX_RETRY_MS;
  }

  private log(message: string, details?: LogDetails) {
    try {
      this.options.onLog?.(message, details);
    } catch {
      // Logging must not affect lifecycle state.
    }
  }

  private noteError(scope: string, error: unknown) {
    this.lastError = formatError(error);
    this.log(`[lifecycle] ${scope}: ${this.lastError}`, { generation: this.generation, state: this.state });
  }

  private recordBoot(generation: number, reason: string) {
    const previous = this.history.at(-1);
    if (previous && previous.end === undefined) {
      previous.end = "object reset: no guest exit or stop was recorded";
    }
    this.history.push({ generation, reason, bootedAt: this.bootedAt ?? this.now() });
    if (this.history.length > maxHistory) {
      this.history.splice(0, this.history.length - maxHistory);
    }
  }

  private recordEnd(generation: number, end: string) {
    const record = this.history.find((entry) => entry.generation === generation);
    if (record && record.end === undefined) {
      record.end = end;
      record.endedAt = this.now();
      void this.persist();
    }
  }

  /** Record an error the Worker saw from the platform, e.g. an object reset. */
  async notePlatformError(message: string): Promise<void> {
    await this.loadPersisted();
    this.platformErrors.push({ at: this.now(), message });
    if (this.platformErrors.length > maxPlatformErrors) {
      this.platformErrors.splice(0, this.platformErrors.length - maxPlatformErrors);
    }
    await this.persist();
  }

  private async loadPersisted(): Promise<void> {
    if (this.loaded) {
      return;
    }
    this.loadPromise ??= (async () => {
      try {
        const saved = await this.options.storage?.get<PersistedLifecycle>(STORAGE_KEY);
        if (saved) {
          if (typeof saved.generation === "number" && Number.isSafeInteger(saved.generation) && saved.generation > this.generation) {
            this.generation = saved.generation;
          }
          this.desiredRunning = !!saved.desiredRunning;
          this.bootedAt ??= saved.lastBootAt;
          this.stoppedAt ??= saved.lastStopAt;
          this.lastError ??= saved.lastError;
          if (!this.history.length && Array.isArray(saved.history)) {
            this.history = saved.history;
          }
          if (!this.platformErrors.length && Array.isArray(saved.platformErrors)) {
            this.platformErrors = saved.platformErrors;
          }
        }
      } catch (error) {
        this.noteError("load", error);
      } finally {
        this.loaded = true;
      }
    })();
    return this.loadPromise;
  }

  private persist(): Promise<void> {
    const saved: PersistedLifecycle = {
      generation: this.generation,
      desiredRunning: this.desiredRunning,
      lastBootAt: this.bootedAt,
      lastStopAt: this.stoppedAt,
      lastError: this.lastError,
      history: this.history,
      platformErrors: this.platformErrors,
    };
    const run = this.persistQueue.then(async () => {
      if (!this.options.storage) {
        return;
      }
      try {
        await this.options.storage.put(STORAGE_KEY, saved);
      } catch (error) {
        this.noteError("persist", error);
      }
    });
    this.persistQueue = run.catch(() => {});
    return run;
  }

  private async setAlarm(delayMs: number): Promise<void> {
    this.alarmAt = this.now() + Math.max(0, delayMs);
    try {
      await this.options.storage?.setAlarm(this.alarmAt);
    } catch (error) {
      this.noteError("setAlarm", error);
    }
  }

  private async clearAlarm(): Promise<void> {
    this.alarmAt = null;
    try {
      await this.options.storage?.deleteAlarm();
    } catch (error) {
      this.noteError("deleteAlarm", error);
    }
  }

  private retryDelay(failures: number): number {
    return Math.min(this.retryMaxMs, this.retryBaseMs * 2 ** Math.min(Math.max(failures - 1, 0), 6));
  }

  private stopDetached(vm: KernelHandle): void {
    const task = this.options.stopVm(vm).catch((error: unknown) => {
      this.log(`[lifecycle] late boot cleanup failed: ${formatError(error)}`);
    });
    try {
      this.options.context?.waitUntil(task);
    } catch {
      void task;
    }
  }

  private async performBoot(
    assets: Assets,
    generation: number,
    reason: "explicit" | "alarm",
  ): Promise<BootResult> {
    this.state = "booting";
    this.bootAttempts++;
    this.lastBootError = undefined;
    const controller = new AbortController();
    let settled = false;
    let adopted = false;
    const raw = Promise.resolve().then(() => this.options.boot(assets, controller.signal));
    raw.then(
      (lateVm) => {
        // Timeout/failure cleanup must stop a late kernel even if a newer
        // generation has already started.
        if (settled && !adopted) {
          this.stopDetached(lateVm);
        }
      },
      () => {},
    );
    try {
      this.options.context?.waitUntil(raw.then(() => {}, () => {}));
    } catch {
      // Tests may not provide a Durable Object context.
    }

    try {
      const vm = await withTimeout(raw, this.bootMs, "Guest boot", (error) => controller.abort(error));
      settled = true;
      this.vm = vm;
      adopted = true;
      if (this.stopPromise) {
        // Keep the handle visible so stopLocked() can stop it.
        this.state = "running";
        throw new Error("Guest stopped during boot");
      }
      this.state = "running";
      this.bootedAt = this.now();
      this.autoBootFailures = 0;
      this.nextRetryAt = undefined;
      this.desiredRunning = true;
      this.lastHeartbeatAt = this.bootedAt;
      this.lastHeartbeatError = undefined;
      this.guestUptime = undefined;
      this.recordBoot(generation, reason);
      const exitWatch = vm.exited.then(
        (result) => this.handleExit(generation, result.code, result.reason, result.kind),
        (error: unknown) => this.handleExit(generation, -1, formatError(error), "error"),
      );
      try {
        this.options.context?.waitUntil(exitWatch.catch(() => {}));
      } catch {
        void exitWatch.catch(() => {});
      }
      await this.persist();
      this.log(`[lifecycle] booted generation ${generation} (${reason})`, { generation, reason });
      await this.setAlarm(this.alarmMs);
      return { vm, generation };
    } catch (error) {
      settled = true;
      if (!(adopted && this.state === "running")) {
        this.state = "cold";
        this.vm = undefined;
        this.bootFailures++;
        this.lastBootError = formatError(error);
        this.lastError = this.lastBootError;
        if (reason === "explicit" && !this.stopPromise) {
          this.desiredRunning = false;
        }
      }
      if (!this.stopPromise) {
        await this.persist();
      }
      this.log(`[lifecycle] boot failed (${reason}): ${formatError(error)}`, { generation, reason });
      throw error;
    }
  }

  private startBoot(assets: Assets, reason: "explicit" | "alarm"): Promise<BootResult> {
    const generation = ++this.generation;
    const promise = this.performBoot(assets, generation, reason);
    this.bootPromise = promise;
    const clear = () => {
      if (this.bootPromise === promise) {
        this.bootPromise = undefined;
      }
    };
    promise.then(clear, clear);
    return promise;
  }

  private handleExit(generation: number, code: number, reason: string, kind: string): void {
    if (generation !== this.generation) {
      return;
    }
    const exit: LifecycleExit = {
      code,
      reason,
      kind,
      at: this.now(),
      generation,
      unexpected: this.state !== "stopping",
    };
    this.lastExit = exit;
    this.recordEnd(generation, exit.unexpected
      ? `guest exited (${kind}, code ${code}): ${reason}`
      : "stopped");
    if (this.state === "stopping") {
      return;
    }
    if (!this.vm || this.state !== "running") {
      return;
    }
    this.vm = undefined;
    this.state = "cold";
    this.stoppedAt = exit.at;
    try {
      this.options.onExit?.(generation, exit);
    } catch (error) {
      this.log(`[lifecycle] onExit failed: ${formatError(error)}`, { generation });
    }
    if (this.desiredRunning && !this.stopPromise) {
      this.autoBootFailures++;
      const delay = this.retryDelay(this.autoBootFailures);
      this.nextRetryAt = this.now() + delay;
      void this.setAlarm(Math.min(this.alarmMs, delay));
    } else if (!this.desiredRunning) {
      void this.clearAlarm();
    }
  }

  async ensure(
    assets: Assets,
    reason: "explicit" | "alarm" = "explicit",
  ): Promise<BootResult> {
    await this.loadPersisted();
    for (;;) {
      if (this.stopPromise) {
        try {
          await this.stopPromise;
        } catch {
          // A timed-out stop stays the gate until the real stop settles.
        }
        continue;
      }
      if (this.bootPromise) {
        return this.bootPromise;
      }
      if (this.state === "running" && this.vm) {
        return { vm: this.vm, generation: this.generation };
      }
      return this.startBoot(assets, reason);
    }
  }

  private async stopLocked(): Promise<void> {
    this.desiredRunning = false;
    this.nextRetryAt = undefined;
    const vm = this.vm;
    const generation = this.generation;
    if (!vm) {
      if (this.state !== "stopping") {
        this.state = "cold";
      }
      this.stoppedAt = this.now();
      await this.persist();
      return;
    }
    this.state = "stopping";
    let stopError: unknown;
    try {
      await this.options.stopVm(vm);
    } catch (error) {
      stopError = error;
      this.noteError("stop", error);
    } finally {
      // Only clear the handle after the real stop settles; a timed-out stop
      // keeps this gate closed so a new kernel cannot overlap the old disk.
      if (this.generation === generation) {
        this.vm = undefined;
        this.state = "cold";
        this.stoppedAt = this.now();
      }
      this.desiredRunning = false;
      this.recordEnd(generation, stopError ? `stopped (error: ${formatError(stopError)})` : "stopped");
      await this.persist();
      this.log(`[lifecycle] stopped generation ${generation}${stopError ? ` (error: ${formatError(stopError)})` : ""}`, {
        generation,
      });
    }
  }

  stop(): Promise<void> {
    this.desiredRunning = false;
    const previous = this.stopPromise;
    const gate = (async () => {
      if (previous) {
        try {
          await previous;
        } catch {
          // A prior stop is best-effort; still perform this stop request.
        }
      }
      await this.loadPersisted();
      this.desiredRunning = false;
      await this.persist();
      await this.clearAlarm();
      const boot = this.bootPromise;
      if (boot) {
        try {
          await boot;
        } catch {
          // Boot failure already reset state; still clear any late handle.
        }
      }
      await this.stopLocked();
    })().finally(() => {
      if (this.stopPromise === gate) {
        this.stopPromise = undefined;
      }
    });
    this.stopPromise = gate;
    return withTimeout(gate, this.stopMs, "Guest stop").catch((error: unknown) => {
      this.noteError("stop timeout", error);
      throw error;
    });
  }

  private async heartbeat(): Promise<void> {
    const vm = this.vm;
    if (!vm || this.state !== "running") {
      return;
    }
    const generation = this.generation;
    const controller = new AbortController();
    try {
      const operation = this.options.heartbeat?.(vm, controller.signal) ?? Promise.resolve();
      const result = await withTimeout(Promise.resolve(operation), this.heartbeatMs, "Guest heartbeat", (error) => {
        controller.abort(error);
      });
      if (generation !== this.generation || this.vm !== vm) {
        return;
      }
      this.lastHeartbeatAt = this.now();
      this.heartbeatCount++;
      const current = this.history.at(-1);
      if (current?.generation === generation && current.end === undefined) {
        current.lastAliveAt = this.lastHeartbeatAt;
        void this.persist();
      }
      this.lastHeartbeatError = undefined;
      if (typeof result === "string") {
        this.guestUptime = result.trim();
      }
    } catch (error) {
      if (generation !== this.generation || this.vm !== vm) {
        return;
      }
      this.lastHeartbeatAt = this.now();
      this.heartbeatFailures++;
      this.lastHeartbeatError = formatError(error);
      this.log(`[lifecycle] heartbeat failed: ${this.lastHeartbeatError}`, { generation });
    }
  }

  async alarm(assets: Assets): Promise<void> {
    await this.loadPersisted();
    if (this.stopPromise || this.state === "stopping") {
      if (this.desiredRunning) {
        await this.setAlarm(this.alarmMs);
      } else {
        await this.clearAlarm();
      }
      return;
    }
    if (this.state === "booting") {
      await this.setAlarm(this.alarmMs);
      return;
    }
    if (this.state === "running" && this.vm) {
      await this.heartbeat();
      await this.setAlarm(this.alarmMs);
      return;
    }
    if (!this.desiredRunning) {
      await this.clearAlarm();
      return;
    }
    const now = this.now();
    if (this.nextRetryAt !== undefined && now < this.nextRetryAt) {
      await this.setAlarm(Math.max(1000, this.nextRetryAt - now));
      return;
    }
    try {
      await this.ensure(assets, "alarm");
    } catch (error) {
      if (!this.desiredRunning || this.stopPromise) {
        await this.clearAlarm();
        return;
      }
      this.autoBootFailures++;
      const delay = this.retryDelay(this.autoBootFailures);
      this.nextRetryAt = this.now() + delay;
      this.log(`[lifecycle] auto-boot failed: ${formatError(error)}`, { generation: this.generation, retryInMs: delay });
      await this.setAlarm(delay);
    }
  }

  async diagnostics(): Promise<LifecycleDiagnostics> {
    await this.loadPersisted();
    let alarmAt = this.alarmAt;
    try {
      alarmAt = await this.options.storage?.getAlarm() ?? alarmAt;
    } catch {
      // Keep the in-memory value if storage is unavailable.
    }
    return {
      state: this.state,
      generation: this.generation,
      running: this.state === "running" && !!this.vm,
      booting: this.state === "booting",
      stopping: this.state === "stopping",
      desiredRunning: this.desiredRunning,
      bootedAt: this.bootedAt,
      stoppedAt: this.stoppedAt,
      lastExit: this.lastExit,
      lastError: this.lastError,
      lastBootError: this.lastBootError,
      bootAttempts: this.bootAttempts,
      bootFailures: this.bootFailures,
      autoBootFailures: this.autoBootFailures,
      nextRetryAt: this.nextRetryAt,
      lastHeartbeatAt: this.lastHeartbeatAt,
      lastHeartbeatError: this.lastHeartbeatError,
      heartbeatCount: this.heartbeatCount,
      heartbeatFailures: this.heartbeatFailures,
      guestUptime: this.guestUptime,
      alarmAt,
      history: this.history,
      platformErrors: this.platformErrors,
    };
  }

  currentVm(): KernelHandle | undefined {
    return this.state === "running" ? this.vm : undefined;
  }
}

export interface DuplexEndpoint {
  readable: ReadableStream<Uint8Array>;
  writable: WritableStream<Uint8Array>;
}

export interface ProxyOptions {
  signal?: AbortSignal;
  handshakeTimeoutMs?: number;
  idleTimeoutMs?: number;
  maxLifetimeMs?: number;
  drainTimeoutMs?: number;
  cleanupTimeoutMs?: number;
  onLog?(message: string, details?: LogDetails): void;
}

export interface ProxyResult {
  reason: "complete" | "aborted" | "timeout" | "error";
  uploadBytes: number;
  downloadBytes: number;
  error?: string;
}

// Full-duplex proxy that preserves TCP half-close: one direction ending closes
// only the peer's writable stream; the other direction continues until it
// ends, fails, or a deadline fires.
export async function proxyDuplex(
  client: DuplexEndpoint,
  guest: DuplexEndpoint,
  options: ProxyOptions = {},
): Promise<ProxyResult> {
  const controller = new AbortController();
  let reason: ProxyResult["reason"] = "complete";
  let proxyError: string | undefined;
  let uploadBytes = 0;
  let downloadBytes = 0;
  let clientBytes = false;
  let uploadDone = false;
  let downloadDone = false;
  let finished = false;

  const timers = new Set<ReturnType<typeof setTimeout>>();
  const arm = (ms: number | undefined, onFire: () => void) => {
    if (ms === undefined || !Number.isFinite(ms) || ms <= 0) {
      return undefined;
    }
    const timer = setTimeout(() => {
      timers.delete(timer);
      onFire();
    }, ms);
    timers.add(timer);
    return timer;
  };
  const disarm = (timer: ReturnType<typeof setTimeout> | undefined) => {
    if (timer !== undefined) {
      clearTimeout(timer);
      timers.delete(timer);
    }
  };
  const abort = (why: ProxyResult["reason"], error?: unknown) => {
    if (finished || controller.signal.aborted) {
      return;
    }
    reason = why;
    if (error !== undefined) {
      proxyError = formatError(error);
    }
    controller.abort(error ?? new Error(`SSH proxy ${why}`));
  };
  const onExternalAbort = () => abort("aborted", options.signal?.reason);
  if (options.signal?.aborted) {
    abort("aborted", options.signal.reason);
  } else {
    options.signal?.addEventListener("abort", onExternalAbort, { once: true });
  }

  const handshakeTimer = arm(options.handshakeTimeoutMs, () => abort("timeout", new Error("SSH handshake timed out")));
  let idleTimer: ReturnType<typeof setTimeout> | undefined;
  const refreshIdle = () => {
    disarm(idleTimer);
    idleTimer = arm(options.idleTimeoutMs, () => abort("timeout", new Error("SSH transport idle timed out")));
  };
  if (options.idleTimeoutMs) {
    refreshIdle();
  }
  arm(options.maxLifetimeMs, () => abort("timeout", new Error("SSH transport lifetime exceeded")));
  let drainTimer: ReturnType<typeof setTimeout> | undefined;
  const armDrain = () => {
    disarm(drainTimer);
    drainTimer = arm(options.drainTimeoutMs, () => abort("timeout", new Error("SSH half-close drain timed out")));
  };

  const clientReader = client.readable.getReader();
  const clientWriter = client.writable.getWriter();
  const guestReader = guest.readable.getReader();
  const guestWriter = guest.writable.getWriter();
  const closeWriter = async (writer: WritableStreamDefaultWriter<Uint8Array>) => {
    try {
      await writer.close();
    } catch (error) {
      if (!controller.signal.aborted) {
        throw error;
      }
    }
  };
  const activity = () => {
    refreshIdle();
  };

  const upload = (async () => {
    try {
      for (;;) {
        if (controller.signal.aborted) {
          return;
        }
        const { done, value } = await clientReader.read();
        if (done) {
          uploadDone = true;
          await closeWriter(guestWriter);
          if (!downloadDone) {
            armDrain();
          }
          return;
        }
        if (!value?.byteLength) {
          continue;
        }
        if (!clientBytes) {
          clientBytes = true;
          disarm(handshakeTimer);
        }
        await guestWriter.write(value);
        uploadBytes += value.byteLength;
        activity();
      }
    } catch (error) {
      if (!controller.signal.aborted) {
        abort("error", error);
      }
    }
  })();

  const download = (async () => {
    try {
      for (;;) {
        if (controller.signal.aborted) {
          return;
        }
        const { done, value } = await guestReader.read();
        if (done) {
          downloadDone = true;
          await closeWriter(clientWriter);
          if (!uploadDone) {
            armDrain();
          }
          return;
        }
        if (!value?.byteLength) {
          continue;
        }
        await clientWriter.write(value);
        downloadBytes += value.byteLength;
        activity();
      }
    } catch (error) {
      if (!controller.signal.aborted) {
        abort("error", error);
      }
    }
  })();

  const pumps = Promise.allSettled([upload, download]);
  await new Promise<void>((resolve) => {
    let done = false;
    const finish = () => {
      if (!done) {
        done = true;
        resolve();
      }
    };
    if (controller.signal.aborted) {
      finish();
      return;
    }
    void pumps.then(finish);
    controller.signal.addEventListener("abort", finish, { once: true });
  });

  finished = true;
  const cleanupMs = options.cleanupTimeoutMs ?? 5000;
  if (controller.signal.aborted) {
    await Promise.race([
      Promise.allSettled([
        clientReader.cancel().catch(() => {}),
        guestReader.cancel().catch(() => {}),
        clientWriter.abort().catch(() => {}),
        guestWriter.abort().catch(() => {}),
      ]),
      new Promise<void>((resolve) => {
        setTimeout(resolve, cleanupMs);
      }),
    ]);
  } else {
    await Promise.race([
      pumps,
      new Promise<void>((resolve) => {
        setTimeout(resolve, cleanupMs);
      }),
    ]);
  }
  disarm(handshakeTimer);
  disarm(idleTimer);
  disarm(drainTimer);
  for (const timer of timers) {
    clearTimeout(timer);
  }
  timers.clear();
  options.signal?.removeEventListener("abort", onExternalAbort);

  const result: ProxyResult = { reason, uploadBytes, downloadBytes };
  if (proxyError) {
    result.error = proxyError;
  }
  if (proxyError || result.reason !== "complete") {
    options.onLog?.("[ssh] transport ended", { ...result });
  }
  return result;
}

export async function closeQuietly(
  close: (() => Promise<void>) | undefined,
  timeoutMs = 5000,
): Promise<void> {
  if (!close) {
    return;
  }
  try {
    await withTimeout(Promise.resolve().then(close), timeoutMs, "Close");
  } catch {
    // Closing is best-effort; callers are already tearing down.
  }
}
