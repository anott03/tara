import * as Cloudflare from "@alchemy.run/cloudflare";
import * as Alchemy from "alchemy";
import * as Config from "effect/Config";
import * as Effect from "effect/Effect";
import * as Redacted from "effect/Redacted";
import { stat } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const guestDirectory = join(import.meta.dirname, ".artifacts/guest");

export default Alchemy.Stack(
  "TaraUnkernelRex",
  { providers: Cloudflare.providers(), state: Alchemy.localState() },
  Effect.gen(function* () {
    const token = yield* Config.Redacted("REX_PROBE_TOKEN");
    const allowedIps = yield* Config.String("REX_ALLOWED_IPS").pipe(Config.withDefault(""));
    const remoteToken = yield* Config.Redacted("REX_REMOTE_TOKEN").pipe(Config.withDefault(Redacted.make("")));
    const sshPublicKey = yield* Config.String("REX_SSH_PUBLIC_KEY").pipe(Config.withDefault(""));
    const spectrumZoneId = yield* Config.String("REX_SPECTRUM_ZONE_ID").pipe(Config.withDefault(""));
    const spectrumHostname = yield* Config.String("REX_SPECTRUM_HOSTNAME").pipe(Config.withDefault(""));
    const spectrumPort = yield* Config.Int("REX_SPECTRUM_PORT").pipe(Config.withDefault(22));
    if (spectrumPort < 1 || spectrumPort > 65535) throw new Error("REX_SPECTRUM_PORT must be between 1 and 65535");
    if (sshPublicKey && !/^ssh-ed25519 [A-Za-z0-9+/=]+(?: [^\r\n]*)?$/.test(sshPublicKey.trim())) {
      throw new Error("REX_SSH_PUBLIC_KEY must be a single OpenSSH Ed25519 public key");
    }
    if ((spectrumZoneId || spectrumHostname) && (!spectrumZoneId || !spectrumHostname || !sshPublicKey)) {
      throw new Error("Spectrum requires REX_SPECTRUM_ZONE_ID, REX_SPECTRUM_HOSTNAME and REX_SSH_PUBLIC_KEY");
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
    const worker = yield* Cloudflare.Worker("Probe", {
      main: join(import.meta.dirname, "src/worker.ts"),
      compatibility: { date: "2026-11-17", flags: ["nodejs_compat", "no_handle_cross_request_promise_resolution"] },
      build: { input: { resolve: { alias: { ws: fileURLToPath(import.meta.resolve("ws")) } } } },
      limits: { cpuMs: 300_000 },
      assets: { directory: guestDirectory, runWorkerFirst: true, htmlHandling: "none" },
      env: { MACHINE: Cloudflare.DurableObject("RexMachine"), REX_PROBE_TOKEN: token, REX_ALLOWED_IPS: allowedIps, REX_REMOTE_TOKEN: remoteToken, REX_SSH_PUBLIC_KEY: sshPublicKey },
    });
    const spectrum = spectrumZoneId && spectrumHostname
      ? yield* Cloudflare.Spectrum.Application("RexSsh", {
        zoneId: spectrumZoneId,
        dns: { type: "CNAME", name: spectrumHostname },
        protocol: `tcp/${spectrumPort}`, trafficType: "worker", originWorkerId: worker.workerId,
      })
      : undefined;
    return {
      url: worker.url,
      ssh: spectrumHostname ? `ssh://user@${spectrumHostname}${spectrumPort === 22 ? "" : `:${spectrumPort}`}` : undefined,
      spectrum: spectrum ? { appId: spectrum.appId, protocol: spectrum.protocol, hostname: spectrum.dnsName, originWorkerId: spectrum.originWorkerId } : undefined,
    };
  }),
);
