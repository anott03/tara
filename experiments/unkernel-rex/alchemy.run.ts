import { DurableObject, providers, Spectrum, Worker, Workers } from "@alchemy.run/cloudflare";
import { localState, Stack } from "alchemy";
import { Config, Effect, Redacted } from "effect";
import { stat } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const guestDirectory = join(import.meta.dirname, ".artifacts/guest");

function parseOtelUrl(value: string, label: string): string | undefined {
  if (!value) {
    return undefined;
  }
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error(`${label} must be an absolute HTTPS URL`);
  }
  if (url.protocol !== "https:" || url.username || url.password) {
    throw new Error(`${label} must be an HTTPS URL without embedded credentials`);
  }
  return url.toString();
}

function otlpSignalUrl(base: string | undefined, override: string, signal: string, label: string): string | undefined {
  const explicit = parseOtelUrl(override, label);
  if (explicit) {
    return explicit;
  }
  return base ? `${base.replace(/\/+$/, "")}/v1/${signal}` : undefined;
}

export default Stack(
  "TaraUnkernelRex",
  { providers: providers(), state: localState() },
  Effect.gen(function* () {
    const token = yield* Config.Redacted("REX_PROBE_TOKEN");
    const allowedIps = yield* Config.String("REX_ALLOWED_IPS").pipe(Config.withDefault(""));
    const remoteToken = yield* Config.Redacted("REX_REMOTE_TOKEN").pipe(Config.withDefault(Redacted.make("")));
    const sshPublicKey = yield* Config.String("REX_SSH_PUBLIC_KEY").pipe(Config.withDefault(""));
    const spectrumZoneId = yield* Config.String("REX_SPECTRUM_ZONE_ID").pipe(Config.withDefault(""));
    const spectrumHostname = yield* Config.String("REX_SPECTRUM_HOSTNAME").pipe(Config.withDefault(""));
    const spectrumPort = yield* Config.Int("REX_SPECTRUM_PORT").pipe(Config.withDefault(22));
    const sshMaxLifetime = yield* Config.Int("REX_SSH_MAX_LIFETIME_MS").pipe(Config.withDefault(0));
    const sshIdleTimeout = yield* Config.Int("REX_SSH_IDLE_TIMEOUT_MS").pipe(Config.withDefault(15 * 60_000));
    const heartbeatInterval = yield* Config.Int("REX_ALARM_INTERVAL_MS").pipe(Config.withDefault(15_000));
    const guestMemory = yield* Config.Int("REX_GUEST_MEMORY_MIB").pipe(Config.withDefault(64));
    const agentModel = yield* Config.String("REX_AGENT_MODEL").pipe(Config.withDefault("@cf/deepseek-ai/deepseek-v4.1-flash-1214"));
    const aiGatewayId = yield* Config.String("REX_AI_GATEWAY_ID").pipe(Config.withDefault(""));
    if (guestMemory < 48 || guestMemory > 112) {
      throw new Error("REX_GUEST_MEMORY_MIB must be between 48 and 112 (the Durable Object isolate limit is 128 MB)");
    }
    if (sshMaxLifetime < 0 || sshIdleTimeout <= 0 || heartbeatInterval < 5000 || heartbeatInterval > 60_000) {
      throw new Error("Invalid Rex connection timeout or alarm interval");
    }
    if (spectrumPort < 1 || spectrumPort > 65_535) {
      throw new Error("REX_SPECTRUM_PORT must be between 1 and 65535");
    }
    if (sshPublicKey && !/^ssh-ed25519 [A-Za-z0-9+/=]+(?: [^\r\n]*)?$/.test(sshPublicKey.trim())) {
      throw new Error("REX_SSH_PUBLIC_KEY must be a single OpenSSH Ed25519 public key");
    }
    if ((spectrumZoneId || spectrumHostname) && (!spectrumZoneId || !spectrumHostname || !sshPublicKey)) {
      throw new Error("Spectrum requires REX_SPECTRUM_ZONE_ID, REX_SPECTRUM_HOSTNAME and REX_SSH_PUBLIC_KEY");
    }
    if (spectrumZoneId && !/^[a-f0-9]{32}$/i.test(spectrumZoneId)) {
      throw new Error("REX_SPECTRUM_ZONE_ID must be the 32-character hexadecimal Zone ID from the Cloudflare dashboard (not the Account ID or a placeholder)");
    }
    if (Redacted.value(remoteToken) && !/^[A-Za-z0-9_-]{32,128}$/.test(Redacted.value(remoteToken))) {
      throw new Error("REX_REMOTE_TOKEN must be 32–128 URL-safe characters");
    }
    yield* Effect.promise(async () => {
      for (const name of ["alpine.erofs", "rex.erofs", ...(sshPublicKey ? ["ssh.erofs"] : [])]) {
        const file = await stat(join(guestDirectory, name)).catch(() => undefined);
        if (!file?.isFile() || file.size === 0 || file.size > 25 * 1024 * 1024 || file.size % 512 !== 0) {
          throw new Error(`Missing or invalid guest image ${name} in ${guestDirectory}; run pnpm ${name === "ssh.erofs" ? "prepare:ssh" : "prepare:guest"} first`);
        }
      }
    });
    const otelBase = parseOtelUrl(
      yield* Config.String("REX_OTEL_ENDPOINT").pipe(Config.withDefault("")),
      "REX_OTEL_ENDPOINT",
    );
    const otelTracesUrl = otlpSignalUrl(
      otelBase,
      yield* Config.String("REX_OTEL_TRACES_ENDPOINT").pipe(Config.withDefault("")),
      "traces",
      "REX_OTEL_TRACES_ENDPOINT",
    );
    const otelLogsUrl = otlpSignalUrl(
      otelBase,
      yield* Config.String("REX_OTEL_LOGS_ENDPOINT").pipe(Config.withDefault("")),
      "logs",
      "REX_OTEL_LOGS_ENDPOINT",
    );
    const otelAuthToken = yield* Config.Redacted("REX_OTEL_AUTH_TOKEN").pipe(Config.withDefault(Redacted.make("")));
    const otelAuth = Redacted.value(otelAuthToken);
    if (/[\r\n]/.test(otelAuth)) {
      throw new Error("REX_OTEL_AUTH_TOKEN must be a single header value");
    }
    const otelHeaders: Record<string, Redacted.Redacted<string>> = otelAuth
      ? { authorization: Redacted.make(`Bearer ${otelAuth}`) }
      : {};
    const observabilitySampling = yield* Config.Number("REX_OBSERVABILITY_SAMPLING_RATE").pipe(Config.withDefault(1));
    if (!Number.isFinite(observabilitySampling) || observabilitySampling < 0 || observabilitySampling > 1) {
      throw new Error("REX_OBSERVABILITY_SAMPLING_RATE must be between 0 and 1");
    }
    const tracesDestination = otelTracesUrl
      ? yield* Workers.ObservabilityDestination("OtelTraces", {
        url: otelTracesUrl,
        headers: otelHeaders,
        logpushDataset: "opentelemetry-traces",
        skipPreflightCheck: true,
      })
      : undefined;
    const logsDestination = otelLogsUrl
      ? yield* Workers.ObservabilityDestination("OtelLogs", {
        url: otelLogsUrl,
        headers: otelHeaders,
        logpushDataset: "opentelemetry-logs",
        skipPreflightCheck: true,
      })
      : undefined;
    const worker = yield* Worker("Probe", {
      main: join(import.meta.dirname, "src/worker.ts"),
      // Native `cloudflare:workers` tracing requires >= 2026-07-28.
      compatibility: { date: "2026-11-17", flags: ["nodejs_compat", "no_handle_cross_request_promise_resolution"] },
      build: { input: { resolve: { alias: { ws: fileURLToPath(import.meta.resolve("ws")) } } } },
      limits: { cpuMs: 300_000 },
      assets: { directory: guestDirectory, runWorkerFirst: true, htmlHandling: "none" },
      observability: {
        enabled: true,
        headSamplingRate: observabilitySampling,
        logs: {
          enabled: true,
          invocationLogs: true,
          headSamplingRate: observabilitySampling,
          persist: true,
          ...(logsDestination ? { destinations: [logsDestination.slug] } : null),
        },
        traces: {
          enabled: true,
          headSamplingRate: observabilitySampling,
          persist: true,
          ...(tracesDestination ? { destinations: [tracesDestination.slug] } : null),
        },
      },
      env: {
        MACHINE: DurableObject("RexMachine"),
        AGENT: DurableObject("RexAgent"),
        AI: Workers.AI(),
        REX_AGENT_MODEL: agentModel,
        REX_AI_GATEWAY_ID: aiGatewayId,
        REX_PROBE_TOKEN: token,
        REX_ALLOWED_IPS: allowedIps,
        REX_REMOTE_TOKEN: remoteToken,
        REX_SSH_PUBLIC_KEY: sshPublicKey,
        REX_SSH_MAX_LIFETIME_MS: String(sshMaxLifetime),
        REX_SSH_IDLE_TIMEOUT_MS: String(sshIdleTimeout),
        REX_ALARM_INTERVAL_MS: String(heartbeatInterval),
        REX_GUEST_MEMORY_MIB: String(guestMemory),
      },
    });
    const spectrum = spectrumZoneId && spectrumHostname
      ? yield* Spectrum.Application("RexSsh", {
        zoneId: spectrumZoneId,
        dns: { type: "CNAME", name: spectrumHostname },
        protocol: `tcp/${spectrumPort}`, trafficType: "worker", originWorkerId: worker.workerId,
      })
      : undefined;
    return {
      url: worker.url,
      ssh: spectrumHostname ? `ssh://user@${spectrumHostname}${spectrumPort === 22 ? "" : `:${spectrumPort}`}` : undefined,
      spectrum: spectrum ? { appId: spectrum.appId, protocol: spectrum.protocol, hostname: spectrum.dnsName, originWorkerId: spectrum.originWorkerId } : undefined,
      otelDestinations: tracesDestination || logsDestination
        ? { traces: tracesDestination?.slug, logs: logsDestination?.slug }
        : undefined,
    };
  }),
);
