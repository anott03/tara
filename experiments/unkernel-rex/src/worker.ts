import { DurableObject } from "cloudflare:workers";
import * as Effect from "effect/Effect";
import kernel from "unkernel/unkernel.wasm";
import { probeRex } from "./guest.ts";

interface Env {
  ASSETS: Fetcher;
  MACHINE: DurableObjectNamespace<RexMachine>;
  REX_PROBE_TOKEN?: string;
}

export class RexMachine extends DurableObject<Env> {
  async fetch(request: Request) {
    if (request.method === "GET") {
      return Response.json({ last: (await this.ctx.storage.get("last")) ?? null });
    }
    const memoryMiB = Number(new URL(request.url).searchParams.get("memory") ?? 96);
    if (memoryMiB !== 64 && memoryMiB !== 96) return Response.json({ error: "Use 64 or 96 MiB" }, { status: 400 });
    const result = await Effect.runPromise(probeRex(kernel, this.env.ASSETS, memoryMiB));
    if ("busy" in result) return Response.json(result, { status: 503 });
    await this.ctx.storage.put("last", result);
    return Response.json(result, { status: result.ok ? 200 : 500 });
  }
}

export default {
  async fetch(request: Request, env: Env) {
    const { pathname } = new URL(request.url);
    if (pathname !== "/probe" || !["GET", "POST"].includes(request.method)) return new Response("Not found", { status: 404 });
    if (!env.REX_PROBE_TOKEN || request.headers.get("authorization") !== `Bearer ${env.REX_PROBE_TOKEN}`) {
      return new Response("Unauthorized", { status: 401 });
    }
    return env.MACHINE.getByName("rex-probe").fetch(request);
  },
} satisfies ExportedHandler<Env>;
