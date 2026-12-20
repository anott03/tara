import * as Cloudflare from "@alchemy.run/cloudflare";
import * as Alchemy from "alchemy";
import * as Config from "effect/Config";
import * as Effect from "effect/Effect";
import type { Workspace } from "./src/worker.ts";

export default Alchemy.Stack(
  "WorkspaceContainerPrototype",
  { providers: Cloudflare.providers(), state: Alchemy.localState() },
  Effect.gen(function* () {
    const token = yield* Config.Redacted("WORKSPACE_TOKEN");
    const worker = yield* Cloudflare.Worker("WorkspaceGateway", {
      main: `${import.meta.dirname}/src/worker.ts`,
      compatibility: { date: "2026-11-17" },
      dev: { host: "127.0.0.1", port: 8790 },
      env: {
        WORKSPACE_TOKEN: token,
        WORKSPACES: Cloudflare.Container<Workspace>("Workspace", {
          className: "Workspace",
          context: `${import.meta.dirname}/container`,
          maxInstances: 4,
          instanceType: "dev",
        }),
      },
    });
    return { url: worker.url };
  }),
);
