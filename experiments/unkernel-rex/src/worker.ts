import { guestClockStats, simulateFrozenHostClock } from "./workerd-clock.ts";
import { DurableObject, RpcTarget } from "cloudflare:workers";
import { timingSafeEqual } from "node:crypto";
import * as Effect from "effect/Effect";
import kernel from "unkernel/unkernel.wasm";
import { DEFAULT_MEMORY_MIB, guestNetwork, probeRex, pumpGuest, startRemoteRex } from "./guest.ts";
import { guestEgressStats } from "./network.ts";
import { tail, type GuestExecRequest, type GuestExecResult } from "./guest-exec.ts";
import type { FauxStep, RexAgent } from "./agent.ts";
import {
  closeQuietly,
  formatError,
  GuestLifecycle,
  isAbortError,
  proxyDuplex,
  raceAbort,
  withTimeout,
} from "./lifecycle.ts";
import { dataDiskStats } from "./data-disk.ts";
import { runTelemetry } from "./telemetry.ts";
import { bridgeWebSocket } from "./websocket.ts";
import type { GuestSocket, KernelHandle } from "unkernel/web";

export { RexAgent } from "./agent.ts";

interface Env {
  ASSETS: Fetcher;
  MACHINE: DurableObjectNamespace<RexMachine>;
  AGENT?: DurableObjectNamespace<RexAgent>;
  REX_PROBE_TOKEN?: string;
  REX_ALLOWED_IPS?: string;
  REX_REMOTE_TOKEN?: string;
  REX_SSH_PUBLIC_KEY?: string;
  REX_BOOT_TIMEOUT_MS?: string | number;
  REX_STOP_TIMEOUT_MS?: string | number;
  REX_HEARTBEAT_INTERVAL_MS?: string | number;
  REX_ALARM_INTERVAL_MS?: string | number;
  REX_SSH_CONNECT_TIMEOUT_MS?: string | number;
  REX_SSH_HANDSHAKE_TIMEOUT_MS?: string | number;
  REX_SSH_IDLE_TIMEOUT_MS?: string | number;
  REX_SSH_MAX_LIFETIME_MS?: string | number;
  /** Guest RAM in MiB (default DEFAULT_MEMORY_MIB). Cold pages swap to SQLite. */
  REX_GUEST_MEMORY_MIB?: string | number;
  /** Local testing only: freeze the host clock between event-loop turns like hosted Workers. */
  REX_SIMULATE_FROZEN_CLOCK?: string;
  /** Local testing only: send Cloudflare destinations through the fetch bridge, as hosted Workers must. */
  REX_SIMULATE_HOSTED_EGRESS?: string;
  REX_SSH_DRAIN_TIMEOUT_MS?: string | number;
}

type GuestAssets = { getImage(name: string): Promise<Response> };

const images = ["alpine.erofs", "rex.erofs", "ssh.erofs"] as const;
const maxSshConnections = 4;

function envNumber(value: string | number | undefined, fallback: number): number {
  if (value === undefined || value === "") return fallback;
  const parsed = typeof value === "number" ? value : Number(value);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

// Resolve static assets from the incoming Worker's version, rather than the
// Durable Object's independently selected version. Stream the bytes via RPC.
class GuestAssetSource extends RpcTarget {
  constructor(private readonly assets: Fetcher) {
    super();
  }

  getImage(name: string): Promise<Response> {
    if (!images.some((image) => image === name)) {
      return Promise.resolve(new Response("Unknown guest image", { status: 404 }));
    }
    return this.assets.fetch(new Request(`https://assets.invalid/${name}`));
  }
}

/**
 * Measures how late a 250 ms timer fires. Every incoming request waits for the
 * Durable Object thread, so sustained lag here means the guest is starving
 * new SSH connections and RPCs.
 */
class EventLoopLag {
  private readonly windows: number[] = [];
  private currentMaxMs = 0;
  private windowStart = 0;
  private timer: ReturnType<typeof setInterval> | undefined;

  start() {
    if (this.timer) return;
    const intervalMs = 250;
    let expected = Date.now() + intervalMs;
    this.windowStart = Date.now();
    this.timer = setInterval(() => {
      const now = Date.now();
      this.currentMaxMs = Math.max(this.currentMaxMs, now - expected);
      expected = now + intervalMs;
      if (now - this.windowStart >= 10_000) {
        this.windows.push(this.currentMaxMs);
        if (this.windows.length > 18) this.windows.shift();
        this.currentMaxMs = 0;
        this.windowStart = now;
      }
    }, intervalMs);
  }

  /** Max lag in the current window and in each of the last 18 ten-second windows (oldest first). */
  snapshot() {
    return { currentMaxMs: this.currentMaxMs, per10sMaxMs: [...this.windows] };
  }
}

export class RexMachine extends DurableObject<Env> {
  private readonly eventLoopLag = new EventLoopLag();
  private readonly lifecycle: GuestLifecycle<GuestAssets>;
  private sshConnections = 0;
  private reportedDiskErrors = 0;
  private sshSequence = 0;
  /** Recent SSH connection stages, exposed by /remote/diagnostics. */
  private readonly sshEvents: { at: string; id: number; event: string; detail?: unknown }[] = [];
  private readonly activeTransports = new Set<AbortController>();
  private readonly networkKeepers = new Map<KernelHandle, AbortController>();

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    if (env.REX_SIMULATE_FROZEN_CLOCK === "1") simulateFrozenHostClock();
    const bootTimeoutMs = envNumber(env.REX_BOOT_TIMEOUT_MS, 120_000);
    const stopTimeoutMs = envNumber(env.REX_STOP_TIMEOUT_MS, 15_000);
    const alarmIntervalMs = envNumber(env.REX_ALARM_INTERVAL_MS ?? env.REX_HEARTBEAT_INTERVAL_MS, 15_000);
    this.lifecycle = new GuestLifecycle<GuestAssets>({
      storage: this.ctx.storage,
      context: this.ctx,
      boot: (assets) => this.bootRemote(assets),
      stopVm: async (vm) => {
        this.stopNetworkKeeper(vm);
        try {
          await vm.sync({ timeout: 5_000 });
        } catch {
          // Sync is a best-effort durability barrier before stop.
        }
        await vm.stop();
        try {
          await this.ctx.storage.sync();
        } catch (error) {
          console.error("Guest storage sync", formatError(error));
        }
      },
      heartbeat: async (vm, signal) => {
        const exec = vm.exec("/bin/sh", ["-c", "cat /proc/uptime"], {
          user: "root",
          timeout: 5_000,
          signal,
        });
        const result = await pumpGuest(vm, exec);
        if (dataDiskStats.errors > this.reportedDiskErrors) {
          this.reportedDiskErrors = dataDiskStats.errors;
          console.error("Guest data disk error", { errors: dataDiskStats.errors, lastError: dataDiskStats.lastError });
          // Persisted, so the reason survives the isolate reset that often follows.
          await this.lifecycle.notePlatformError(`data disk: ${dataDiskStats.lastError}`).catch(() => {});
        }
        if (result.exitCode !== 0) {
          throw new Error(`heartbeat exit ${result.exitCode}: ${result.stderr || result.stdout}`);
        }
        return result.stdout.trim();
      },
      onExit: () => {
        this.abortNetworkKeepers();
        this.abortTransports("Guest exited");
      },
      onLog: (message, details) => {
        console.log(message, details ?? {});
      },
      bootTimeoutMs,
      stopTimeoutMs,
      alarmIntervalMs,
    });
  }

  private abortTransports(reason: string) {
    for (const controller of this.activeTransports) {
      try {
        controller.abort(new Error(reason));
      } catch {
        // Already aborted.
      }
    }
  }

  private stopNetworkKeeper(vm: KernelHandle) {
    const controller = this.networkKeepers.get(vm);
    if (!controller) return;
    this.networkKeepers.delete(vm);
    try {
      controller.abort(new Error("Guest stopped"));
    } catch {
      // Already aborted.
    }
  }

  private abortNetworkKeepers() {
    for (const [vm, controller] of this.networkKeepers) {
      this.networkKeepers.delete(vm);
      try {
        controller.abort(new Error("Guest exited"));
      } catch {
        // Already aborted.
      }
    }
  }

  // Keep one background pump for guest egress even with no attached client.
  // Each alarm invocation replaces it so the pump runs in a fresh request
  // context; waiters are canceled by pumpWhile() each round, so this does not
  // grow with client count or message count.
  private startNetworkKeeper(vm: KernelHandle) {
    const network = guestNetwork(vm);
    if (!network) return;
    const controller = new AbortController();
    this.networkKeepers.set(vm, controller);
    const stopped = new Promise<void>((resolve) => {
      if (controller.signal.aborted) {
        resolve();
      } else {
        controller.signal.addEventListener("abort", () => resolve(), { once: true });
      }
    });
    const loop = network.pumpWhile(stopped).catch((error: unknown) => {
      if (!controller.signal.aborted) {
        console.error("Guest network pump", formatError(error));
      }
    }).finally(() => {
      if (this.networkKeepers.get(vm) === controller) {
        this.networkKeepers.delete(vm);
      }
    });
    try {
      this.ctx.waitUntil(loop);
    } catch {
      void loop;
    }
  }

  private ensureNetworkKeeper(vm: KernelHandle) {
    if (!this.networkKeepers.has(vm)) {
      this.startNetworkKeeper(vm);
    }
  }

  private restartNetworkKeeper(vm: KernelHandle) {
    this.stopNetworkKeeper(vm);
    this.startNetworkKeeper(vm);
  }

  async prepare(assets: GuestAssets) {
    await this.lifecycle.ensure(assets);
  }

  private async bootRemote(assets: GuestAssets) {
    const publicKey = this.env.REX_SSH_PUBLIC_KEY?.trim();
    const options = {
      http: !!(this.env.REX_ALLOWED_IPS || this.env.REX_REMOTE_TOKEN),
      ssh: publicKey ? {
        publicKey,
        hostKey: await this.ctx.storage.get<string>("sshHostKey"),
        saveHostKey: (key: string) => this.ctx.storage.put("sshHostKey", key),
      } : undefined,
      memoryMiB: envNumber(this.env.REX_GUEST_MEMORY_MIB, DEFAULT_MEMORY_MIB),
      ...(this.env.REX_SIMULATE_HOSTED_EGRESS === "1" ? { cloudflareRawProbeMs: 0 } : null),
      // The guest module may persist its writable disk/lease in DO storage.
      storage: this.ctx.storage,
      context: this.ctx,
    };
    const vm = await runTelemetry(
      startRemoteRex(kernel, assets, options).pipe(
        Effect.withSpan("RexMachine.boot", {
          attributes: {
            "rex.http": options.http,
            "rex.ssh": !!publicKey,
          },
        }),
      ),
    );
    this.ensureNetworkKeeper(vm);
    this.eventLoopLag.start();
    return vm;
  }

  private noteSsh(id: number, event: string, detail?: unknown) {
    this.sshEvents.push({ at: new Date().toISOString(), id, event, ...(detail === undefined ? null : { detail }) });
    if (this.sshEvents.length > 50) this.sshEvents.shift();
    console.log("[ssh]", id, event, detail ?? "");
  }

  /** Lets the Worker's connect() handler report failures that happen outside the DO. */
  async recordSshEvent(event: string, detail?: string) {
    this.noteSsh(0, event, detail);
    if (detail) await this.lifecycle.notePlatformError(`${event}: ${detail}`);
  }

  async ssh(socket: Socket, assets: GuestAssets) {
    const id = ++this.sshSequence;
    const startedAt = Date.now();
    const elapsed = () => Date.now() - startedAt;
    this.noteSsh(id, "received", { active: this.sshConnections });
    if (!this.env.REX_SSH_PUBLIC_KEY) throw new Error("SSH disabled");
    if (this.sshConnections >= maxSshConnections) {
      this.noteSsh(id, "rejected: connection limit", { active: this.sshConnections });
      await closeQuietly(() => socket.close());
      return;
    }
    this.sshConnections++;
    const transportAbort = new AbortController();
    this.activeTransports.add(transportAbort);
    let proxyStarted = false;
    const abortTransport = (reason: string) => {
      if (!transportAbort.signal.aborted) transportAbort.abort(new Error(reason));
    };
    void socket.closed.then(
      () => {
        // Once proxying, the readable/writable pumps handle half-close and
        // resets without treating a client FIN as a full close.
        this.noteSsh(id, "client socket closed", { ms: elapsed(), proxyStarted });
        if (!proxyStarted) abortTransport("Client socket closed");
      },
      (error: unknown) => {
        this.noteSsh(id, "client socket errored", { ms: elapsed(), proxyStarted, error: formatError(error) });
        if (!proxyStarted) abortTransport("Client socket closed");
      },
    );
    let guest: GuestSocket | undefined;
    try {
      const ensure = this.lifecycle.ensure(assets);
      const prepared = await runTelemetry(
        Effect.tryPromise(() => raceAbort(ensure, transportAbort.signal, "SSH prepare")).pipe(
          Effect.withSpan("RexMachine.ssh.prepare"),
        ),
      );
      if (transportAbort.signal.aborted) {
        this.noteSsh(id, "aborted after prepare", { ms: elapsed(), reason: formatError(transportAbort.signal.reason) });
        return;
      }
      const { vm, generation } = prepared;
      this.noteSsh(id, "guest ready", { ms: elapsed(), generation });
      const connectTimeoutMs = envNumber(this.env.REX_SSH_CONNECT_TIMEOUT_MS, 30_000);
      const connectAbort = new AbortController();
      const onTransportAbort = () => connectAbort.abort(transportAbort.signal.reason);
      if (transportAbort.signal.aborted) onTransportAbort();
      else transportAbort.signal.addEventListener("abort", onTransportAbort, { once: true });
      try {
        guest = await runTelemetry(
          Effect.tryPromise(() => pumpGuest(vm, withTimeout(
            vm.connect(2222, { timeout: connectTimeoutMs, signal: connectAbort.signal }),
            connectTimeoutMs + 1_000,
            "Guest SSH connect",
            (error) => connectAbort.abort(error),
          ))).pipe(
            Effect.withSpan("RexMachine.ssh.connect", {
              attributes: { "rex.generation": generation },
            }),
          ),
        );
      } finally {
        transportAbort.signal.removeEventListener("abort", onTransportAbort);
      }
      if (transportAbort.signal.aborted) {
        this.noteSsh(id, "aborted after guest connect", { ms: elapsed(), reason: formatError(transportAbort.signal.reason) });
        return;
      }
      this.noteSsh(id, "guest sshd connected", { ms: elapsed() });
      proxyStarted = true;
      const result = await runTelemetry(
        Effect.tryPromise(() => pumpGuest(vm, proxyDuplex(socket, guest!, {
          signal: transportAbort.signal,
          handshakeTimeoutMs: envNumber(this.env.REX_SSH_HANDSHAKE_TIMEOUT_MS, 15_000),
          idleTimeoutMs: envNumber(this.env.REX_SSH_IDLE_TIMEOUT_MS, 15 * 60_000),
          maxLifetimeMs: envNumber(this.env.REX_SSH_MAX_LIFETIME_MS, 0),
          drainTimeoutMs: envNumber(this.env.REX_SSH_DRAIN_TIMEOUT_MS, 60_000),
          cleanupTimeoutMs: 5_000,
          onLog: (message, details) => console.log(message, details ?? {}),
        }))).pipe(
          Effect.withSpan("RexMachine.ssh.proxy", {
            attributes: { "rex.generation": generation },
          }),
        ),
      );
      this.noteSsh(id, "proxy ended", { ms: elapsed(), ...result });
    } catch (error) {
      this.noteSsh(id, "failed", { ms: elapsed(), error: formatError(error) });
      throw error;
    } finally {
      abortTransport("SSH connection finished");
      this.activeTransports.delete(transportAbort);
      await Promise.allSettled([
        closeQuietly(guest ? () => guest!.close() : undefined),
        closeQuietly(() => socket.close()),
      ]);
      this.sshConnections--;
    }
  }

  /**
   * Run a shell script in the guest for the coding agent (src/agent.ts), as
   * `user` in /home/user unless `cwd` says otherwise. `args` become $1, $2,
   * … so callers never interpolate paths or text into the script. Boots the
   * guest if needed. Output is truncated to its last `maxOutputBytes`.
   */
  async guestExec(request: GuestExecRequest): Promise<GuestExecResult> {
    const { vm } = await this.lifecycle.ensure(new GuestAssetSource(this.env.ASSETS));
    const timeoutMs = Math.min(Math.max(request.timeoutMs ?? 120_000, 1000), 15 * 60_000);
    const maxOutputBytes = request.maxOutputBytes ?? 64 * 1024;
    const started = Date.now();
    try {
      const result = await pumpGuest(vm, vm.exec("/bin/sh", ["-c", request.script, "sh", ...(request.args ?? [])], {
        user: "user",
        cwd: request.cwd ?? "/home/user",
        env: { HOME: "/home/user", USER: "user", LOGNAME: "user", PATH: "/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin", TERM: "dumb" },
        ...(request.input === undefined ? null : { input: request.input }),
        maxBuffer: 16 * 1024 * 1024,
        signal: AbortSignal.timeout(timeoutMs),
      }));
      return {
        exitCode: result.exitCode,
        signal: result.signal,
        stdout: tail(result.stdout, maxOutputBytes),
        stderr: tail(result.stderr, maxOutputBytes),
        durationMs: Date.now() - started,
        timedOut: false,
      };
    } catch (error) {
      const timedOut = Date.now() - started >= timeoutMs;
      return {
        exitCode: null,
        signal: null,
        stdout: "",
        stderr: timedOut ? `Timed out after ${timeoutMs} ms` : formatError(error),
        durationMs: Date.now() - started,
        timedOut,
      };
    }
  }

  async sshFingerprint() {
    if (!this.env.REX_SSH_PUBLIC_KEY) return undefined;
    const vm = this.lifecycle.currentVm();
    if (!vm) return undefined;
    const result = await pumpGuest(vm, vm.exec("/usr/bin/ssh-keygen", ["-lf", "/etc/ssh/ssh_host_ed25519_key"], {
      user: "root",
      timeout: 12_000,
      signal: AbortSignal.timeout(15_000),
    }));
    if (result.exitCode !== 0) throw new Error(`SSH fingerprint: ${result.stderr}`);
    return result.stdout.trim();
  }

  async remoteDiagnostics() {
    const lifecycle = await this.lifecycle.diagnostics();
    const base = {
      ...lifecycle,
      sshConnections: this.sshConnections,
      maxSshConnections,
      sshEvents: this.sshEvents,
      host: {
        eventLoopLag: this.eventLoopLag.snapshot(),
        guestClock: guestClockStats(),
        disk: dataDiskStats,
        jit: this.lifecycle.currentVm()?.stats().jit,
        egress: guestEgressStats(),
      },
    };
    if (!lifecycle.running) return Response.json({ ...base, running: false });
    const vm = this.lifecycle.currentVm();
    if (!vm) return Response.json({ ...base, running: false });
    const result = await pumpGuest(vm, vm.exec("/bin/sh", ["-c", `
      echo '--- uptime ---'; cat /proc/uptime
      echo '--- memory ---'; free -m
      echo '--- Rex processes ---'; ps | grep -E 'rex|sshd' || true
      echo '--- SSH log ---'; tail -n 30 /var/log/sshd.log 2>/dev/null || true
      echo '--- kernel log ---'; dmesg | tail -n 20
    `], { user: "root", timeout: 8_000, signal: AbortSignal.timeout(10_000) }));
    const rex = await pumpGuest(vm, vm.exec("/mnt/rex/rex", ["server", "status"], {
      user: "user",
      timeout: 8_000,
      signal: AbortSignal.timeout(10_000),
    }));
    return Response.json({
      ...base,
      running: true,
      guest: result.stdout,
      rex: rex.stdout,
      rexError: rex.stderr,
      rexExitCode: rex.exitCode,
    });
  }

  async stopRemote() {
    this.abortNetworkKeepers();
    this.abortTransports("Guest stopping");
    try {
      await runTelemetry(
        Effect.tryPromise(() => this.lifecycle.stop()).pipe(
          Effect.withSpan("RexMachine.lifecycle.stop"),
        ),
      );
    } finally {
      this.abortNetworkKeepers();
      this.abortTransports("Guest stopped");
    }
  }

  async alarm() {
    const existing = new Set(this.networkKeepers.keys());
    await this.lifecycle.alarm(new GuestAssetSource(this.env.ASSETS));
    const vm = this.lifecycle.currentVm();
    if (!vm) return;
    // Refresh a keeper created in an older request; a boot triggered by this
    // alarm already installed a fresh one in the current invocation.
    if (existing.has(vm)) this.restartNetworkKeeper(vm);
    else this.ensureNetworkKeeper(vm);
  }

  async fetch(request: Request) {
    const url = new URL(request.url);
    if (url.pathname !== "/probe") {
      const vm = this.lifecycle.currentVm();
      if (!vm) return new Response("Guest unavailable", { status: 503 });
      if (request.headers.get("upgrade")?.toLowerCase() === "websocket") {
        return bridgeWebSocket(request, await pumpGuest(vm, vm.connect(7297)), this.ctx);
      }
      url.protocol = "http:";
      url.host = "127.0.0.1:7297";
      const headers = new Headers(request.headers);
      headers.delete("authorization");
      headers.delete("cookie");
      headers.delete("host");
      return pumpGuest(vm, vm.fetch(new Request(url, { method: request.method, headers, body: request.body })));
    }
    return Response.json({ last: (await this.ctx.storage.get("last")) ?? null });
  }

  async run(memoryMiB: number, assets: GuestAssets) {
    if (memoryMiB !== 64 && memoryMiB !== 96) return Response.json({ error: "Use 64 or 96 MiB" }, { status: 400 });
    const result = await runTelemetry(
      probeRex(kernel, assets, memoryMiB, { storage: this.ctx.storage, context: this.ctx }).pipe(
        Effect.withSpan("RexMachine.probe", { attributes: { "rex.memoryMiB": memoryMiB } }),
      ),
    );
    if ("busy" in result) return Response.json(result, { status: 503 });
    await this.ctx.storage.put("last", result);
    return Response.json(result, { status: result.ok ? 200 : 500 });
  }
}

/** A wait in seconds from a request, as milliseconds, capped at 5 minutes. */
function seconds(value: unknown, fallback: number) {
  return Math.min(Math.max(Number(value ?? fallback) || 0, 0), 300) * 1000;
}

async function readJson<T>(request: Request): Promise<T | undefined> {
  try {
    return await request.json<T>();
  } catch {
    return undefined;
  }
}

/**
 * The coding agent's HTTP API, behind the probe token:
 *   POST /agent/prompt   {"prompt": "...", "waitSeconds"?: n} → {operationId, ...result if done}
 *   GET  /agent/wait?operation=ID&seconds=n                  → result, or {status: "running"}
 *   GET  /agent/messages                                     → the transcript
 *   GET  /agent/status                                       → {busy, pending}
 *   POST /agent/abort
 *   POST /agent/faux     [steps]                             (local tests with REX_AGENT_FAUX=1)
 */
async function handleAgent(request: Request, env: Env): Promise<Response> {
  if (!env.REX_PROBE_TOKEN || request.headers.get("authorization") !== `Bearer ${env.REX_PROBE_TOKEN}`) {
    return new Response("Unauthorized", { status: 401 });
  }
  if (!env.AGENT) return Response.json({ error: "The agent is not deployed" }, { status: 404 });
  const agent = env.AGENT.getByName("rex-agent");
  const { pathname, searchParams } = new URL(request.url);
  const route = `${request.method} ${pathname}`;
  try {
    switch (route) {
      case "POST /agent/prompt": {
        const body = await readJson<{ prompt?: string; operationId?: string; waitSeconds?: number }>(request);
        if (!body?.prompt) return Response.json({ error: "prompt is required" }, { status: 400 });
        const { operationId } = await agent.submit(body.prompt, body.operationId);
        const waitMs = seconds(body.waitSeconds, 0);
        return Response.json(waitMs ? await agent.wait(operationId, waitMs) : { operationId, status: "queued" });
      }
      case "GET /agent/wait": {
        const operationId = searchParams.get("operation");
        if (!operationId) return Response.json({ error: "operation is required" }, { status: 400 });
        return Response.json(await agent.wait(operationId, seconds(searchParams.get("seconds"), 25)));
      }
      case "GET /agent/messages":
        return Response.json(await agent.messages());
      case "GET /agent/status":
        return Response.json(await agent.status());
      case "POST /agent/abort":
        await agent.abortWork();
        return Response.json({ ok: true });
      case "POST /agent/faux": {
        const steps = await readJson<Array<FauxStep>>(request);
        if (!Array.isArray(steps)) return Response.json({ error: "Expected an array of steps" }, { status: 400 });
        await agent.setFauxScript(steps);
        return Response.json({ ok: true });
      }
      default:
        return new Response("Not found", { status: 404 });
    }
  } catch (error) {
    console.error("Agent request", route, formatError(error));
    return Response.json({ error: formatError(error) }, { status: 500 });
  }
}

export default {
  async connect(socket: Socket, env: Env) {
    try {
      if (!env.REX_SSH_PUBLIC_KEY) {
        console.warn("SSH connection rejected: REX_SSH_PUBLIC_KEY is not configured");
        return;
      }
      const info = await socket.opened;
      console.log("SSH connection accepted", { remoteAddress: info.remoteAddress });
      await env.MACHINE.getByName("rex-probe").ssh(socket, new GuestAssetSource(env.ASSETS));
    } catch (error) {
      if (!isAbortError(error)) console.error("SSH connection", formatError(error));
      await env.MACHINE.getByName("rex-probe").recordSshEvent("worker connect() failed", formatError(error)).catch(() => {});
    } finally {
      await closeQuietly(() => socket.close());
    }
  },
  async fetch(request: Request, env: Env) {
    const url = new URL(request.url);
    const { pathname } = url;
    if (pathname.startsWith("/agent/")) return handleAgent(request, env);
    const diagnostics = pathname === "/probe/assets" && request.method === "GET";
    const remoteControl = ["/remote/start", "/remote/stop", "/remote/check", "/remote/diagnostics"].includes(pathname);
    const ip = request.headers.get("cf-connecting-ip");
    const allowedIp = !!ip && !!env.REX_ALLOWED_IPS?.split(",").map((value) => value.trim()).includes(ip);
    if (pathname !== "/probe" && pathname !== "/probe/assets" && !remoteControl) {
      const prefix = pathname.match(/^\/r\/([A-Za-z0-9_-]{32,128})(\/.*)?$/);
      if (prefix) {
        const expected = new TextEncoder().encode(env.REX_REMOTE_TOKEN ?? "");
        const supplied = new TextEncoder().encode(prefix[1]);
        if (expected.length !== supplied.length || !timingSafeEqual(expected, supplied)) {
          return new Response("Forbidden", { status: 403 });
        }
        url.pathname = prefix[2] || "/";
        if (url.pathname === "/probe") return new Response("Not found", { status: 404 });
        request = new Request(url, request);
      } else if (!allowedIp) {
        return new Response("Forbidden", { status: 403 });
      }
      const machine = env.MACHINE.getByName("rex-probe");
      try {
        await machine.prepare(new GuestAssetSource(env.ASSETS));
        return await machine.fetch(request);
      } catch (error) {
        console.error("Remote Rex", error);
        return new Response("Remote Rex unavailable", { status: 502 });
      }
    }
    if (!diagnostics && !remoteControl && (pathname !== "/probe" || !["GET", "POST"].includes(request.method))) return new Response("Not found", { status: 404 });
    if (!env.REX_PROBE_TOKEN || request.headers.get("authorization") !== `Bearer ${env.REX_PROBE_TOKEN}`) {
      return new Response("Unauthorized", { status: 401 });
    }
    if (pathname === "/remote/check") {
      if (request.method !== "GET") return new Response("Method not allowed", { status: 405 });
      return Response.json({ ip, allowedIp, tokenEnabled: !!env.REX_REMOTE_TOKEN });
    }
    if (diagnostics) {
      const assets = await Promise.all(images.filter((name) => name !== "ssh.erofs" || env.REX_SSH_PUBLIC_KEY).map(async (name) => {
        const response = await env.ASSETS.fetch(new Request(`https://assets.invalid/${name}`, { method: "HEAD" }));
        return { name, status: response.status, contentLength: response.headers.get("content-length") };
      }));
      const ok = assets.every(({ status }) => status === 200);
      return Response.json({ ok, assets }, { status: ok ? 200 : 500 });
    }
    const machine = env.MACHINE.getByName("rex-probe");
    if (pathname === "/remote/diagnostics") {
      if (request.method !== "GET") return new Response("Method not allowed", { status: 405 });
      try { return await machine.remoteDiagnostics(); }
      catch (error) { return Response.json({ running: true, error: String(error) }, { status: 502 }); }
    }
    if (remoteControl) {
      if (request.method !== "POST") return new Response("Method not allowed", { status: 405 });
      try {
        if (pathname === "/remote/start") {
          await machine.prepare(new GuestAssetSource(env.ASSETS));
          return Response.json({ ok: true, sshFingerprint: await machine.sshFingerprint() });
        }
        await machine.stopRemote();
        return Response.json({ ok: true });
      } catch (error) {
        console.error("Remote Rex control", error);
        return Response.json({ ok: false, error: String(error) }, { status: 502 });
      }
    }
    if (request.method === "GET") return machine.fetch(request);
    const memoryMiB = Number(new URL(request.url).searchParams.get("memory") ?? 96);
    return machine.run(memoryMiB, new GuestAssetSource(env.ASSETS));
  },
} satisfies ExportedHandler<Env>;
