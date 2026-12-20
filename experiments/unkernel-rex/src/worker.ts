import { DurableObject, RpcTarget } from "cloudflare:workers";
import * as Effect from "effect/Effect";
import kernel from "unkernel/unkernel.wasm";
import { probeRex, startRemoteRex } from "./guest.ts";
import { bridgeWebSocket } from "./websocket.ts";
import type { KernelHandle } from "unkernel/web";

interface Env {
  ASSETS: Fetcher;
  MACHINE: DurableObjectNamespace<RexMachine>;
  REX_PROBE_TOKEN?: string;
  REX_ALLOWED_IPS?: string;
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
  private remote?: Promise<KernelHandle>;

  async prepare(assets: Pick<GuestAssetSource, "getImage">) {
    if (!this.remote) {
      const pending = Effect.runPromise(startRemoteRex(kernel, assets));
      this.remote = pending;
      pending.then((vm) => {
        this.ctx.waitUntil(vm.exited.finally(() => { if (this.remote === pending) this.remote = undefined; }));
      }, () => { if (this.remote === pending) this.remote = undefined; });
    }
    await this.remote;
  }

  async stopRemote() {
    const pending = this.remote;
    if (pending) {
      const vm = await pending;
      await vm.stop();
      if (this.remote === pending) this.remote = undefined;
    }
  }

  async fetch(request: Request) {
    const url = new URL(request.url);
    if (url.pathname !== "/probe") {
      if (!this.remote) return new Response("Guest unavailable", { status: 503 });
      const vm = await this.remote;
      if (request.headers.get("upgrade")?.toLowerCase() === "websocket") {
        return bridgeWebSocket(request, await vm.connect(7297), this.ctx);
      }
      url.protocol = "http:";
      url.host = "127.0.0.1:7297";
      const headers = new Headers(request.headers);
      headers.delete("authorization");
      headers.delete("cookie");
      headers.delete("host");
      return vm.fetch(new Request(url, { method: request.method, headers, body: request.body }));
    }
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
    const remoteControl = ["/remote/start", "/remote/stop"].includes(pathname);
    if (pathname !== "/probe" && pathname !== "/probe/assets" && !remoteControl) {
      const ip = request.headers.get("cf-connecting-ip");
      if (!ip || !env.REX_ALLOWED_IPS?.split(",").map((value) => value.trim()).includes(ip)) {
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
    if (diagnostics) {
      const assets = await Promise.all(images.map(async (name) => {
        const response = await env.ASSETS.fetch(new Request(`https://assets.invalid/${name}`, { method: "HEAD" }));
        return { name, status: response.status, contentLength: response.headers.get("content-length") };
      }));
      const ok = assets.every(({ status }) => status === 200);
      return Response.json({ ok, assets }, { status: ok ? 200 : 500 });
    }
    const machine = env.MACHINE.getByName("rex-probe");
    if (remoteControl) {
      if (request.method !== "POST") return new Response("Method not allowed", { status: 405 });
      try {
        if (pathname === "/remote/start") await machine.prepare(new GuestAssetSource(env.ASSETS));
        else await machine.stopRemote();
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
