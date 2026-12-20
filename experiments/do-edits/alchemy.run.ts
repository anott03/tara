import * as Cloudflare from "@alchemy.run/cloudflare";
import * as Alchemy from "alchemy";
import { localState } from "alchemy/State";
import { Config, Effect } from "effect";
import type { EditTask, SourceWorkspace } from "./src/worker";

const worker = Cloudflare.Worker("DoEditsWorker", {
  main: "./src/worker.ts",
  compatibility: { date: "2026-11-15" },
  env: {
    WORKSPACES: Cloudflare.DurableObject<SourceWorkspace>("SourceWorkspace", { storage: "sqlite" }),
    TASKS: Cloudflare.DurableObject<EditTask>("EditTask", { storage: "sqlite" }),
    DEMO_TOKEN: Config.Redacted("DEMO_TOKEN"),
  },
  dev: { host: "127.0.0.1", port: 8787 },
});

export default Alchemy.Stack(
  "DoEdits",
  { providers: Cloudflare.providers(), state: localState() },
  Effect.gen(function* () {
    const result = yield* worker;
    return { url: result.url };
  }),
);
