import * as Cloudflare from "@alchemy.run/cloudflare";
import * as Alchemy from "alchemy";
import * as Config from "effect/Config";
import * as Effect from "effect/Effect";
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
    yield* Effect.promise(async () => {
      for (const name of ["alpine.erofs", "rex.erofs"]) {
        const file = await stat(join(guestDirectory, name)).catch(() => undefined);
        if (!file?.isFile() || file.size === 0 || file.size > 25 * 1024 * 1024 || file.size % 512 !== 0) {
          throw new Error(`Missing or invalid guest image ${name} in ${guestDirectory}; run pnpm prepare:guest first`);
        }
      }
    });
    const worker = yield* Cloudflare.Worker("Probe", {
      main: join(import.meta.dirname, "src/worker.ts"),
      compatibility: { date: "2026-11-17", flags: ["nodejs_compat"] },
      build: { input: { resolve: { alias: { ws: fileURLToPath(import.meta.resolve("ws")) } } } },
      limits: { cpuMs: 300_000 },
      assets: { directory: guestDirectory, runWorkerFirst: true, htmlHandling: "none" },
      env: { MACHINE: Cloudflare.DurableObject("RexMachine"), REX_PROBE_TOKEN: token, REX_ALLOWED_IPS: allowedIps },
    });
    return { url: worker.url };
  }),
);
