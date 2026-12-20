import { DurableObject, RpcTarget } from "cloudflare:workers";
import * as Effect from "effect/Effect";
import kernel from "unkernel/unkernel.wasm";
import { probeRex } from "./guest.ts";

interface Env {
  ASSETS: Fetcher;
  MACHINE: DurableObjectNamespace<RexMachine>;
  REX_PROBE_TOKEN?: string;
}

const images = ["alpine.erofs", "rex.erofs"] as const;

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

export class RexMachine extends DurableObject<Env> {
  async fetch() {
    return Response.json({ last: (await this.ctx.storage.get("last")) ?? null });
  }

  async run(memoryMiB: number, assets: Pick<GuestAssetSource, "getImage">) {
    if (memoryMiB !== 64 && memoryMiB !== 96) return Response.json({ error: "Use 64 or 96 MiB" }, { status: 400 });
    const result = await Effect.runPromise(probeRex(kernel, assets, memoryMiB));
    if ("busy" in result) return Response.json(result, { status: 503 });
    await this.ctx.storage.put("last", result);
    return Response.json(result, { status: result.ok ? 200 : 500 });
  }
}

export default {
  async fetch(request: Request, env: Env) {
    const { pathname } = new URL(request.url);
    const diagnostics = pathname === "/probe/assets" && request.method === "GET";
    if (!diagnostics && (pathname !== "/probe" || !["GET", "POST"].includes(request.method))) return new Response("Not found", { status: 404 });
    if (!env.REX_PROBE_TOKEN || request.headers.get("authorization") !== `Bearer ${env.REX_PROBE_TOKEN}`) {
      return new Response("Unauthorized", { status: 401 });
    }
    if (diagnostics) {
      const assets = await Promise.all(images.map(async (name) => {
        const response = await env.ASSETS.fetch(new Request(`https://assets.invalid/${name}`, { method: "HEAD" }));
        return { name, status: response.status, contentLength: response.headers.get("content-length") };
      }));
      const ok = assets.every(({ status }) => status === 200);
      return Response.json({ ok, assets }, { status: ok ? 200 : 500 });
    }
    const machine = env.MACHINE.getByName("rex-probe");
    if (request.method === "GET") return machine.fetch(request);
    const memoryMiB = Number(new URL(request.url).searchParams.get("memory") ?? 96);
    return machine.run(memoryMiB, new GuestAssetSource(env.ASSETS));
  },
} satisfies ExportedHandler<Env>;
