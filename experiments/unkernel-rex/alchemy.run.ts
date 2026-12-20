import * as Cloudflare from "@alchemy.run/cloudflare";
import * as Alchemy from "alchemy";
import * as Config from "effect/Config";
import * as Effect from "effect/Effect";

export default Alchemy.Stack(
  "TaraUnkernelRex",
  { providers: Cloudflare.providers(), state: Alchemy.localState() },
  Effect.gen(function* () {
    const token = yield* Config.Redacted("REX_PROBE_TOKEN");
    const worker = yield* Cloudflare.Worker("Probe", {
      main: "./src/worker.ts",
      compatibility: { date: "2026-11-17" },
      assets: { directory: "./.artifacts/guest", runWorkerFirst: true },
      env: { MACHINE: Cloudflare.DurableObject("RexMachine"), REX_PROBE_TOKEN: token },
    });
    return { url: worker.url };
  }),
);
