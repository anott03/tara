import "./workerd-clock.ts";
import { DurableObject, RpcTarget } from "cloudflare:workers";
import { timingSafeEqual } from "node:crypto";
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
  REX_REMOTE_TOKEN?: string;
  REX_SSH_PUBLIC_KEY?: string;
}

const images = ["alpine.erofs", "rex.erofs", "ssh.erofs"] as const;
const maxSshConnections = 4;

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
  private sshConnections = 0;

  async prepare(assets: Pick<GuestAssetSource, "getImage">) {
    if (!this.remote) {
      const pending = this.boot(assets);
      this.remote = pending;
      pending.then((vm) => {
        this.ctx.waitUntil(vm.exited.finally(() => { if (this.remote === pending) this.remote = undefined; }));
      }, () => { if (this.remote === pending) this.remote = undefined; });
    }
    await this.remote;
  }

  private async boot(assets: Pick<GuestAssetSource, "getImage">) {
    const publicKey = this.env.REX_SSH_PUBLIC_KEY?.trim();
    return Effect.runPromise(startRemoteRex(kernel, assets, {
      http: !!(this.env.REX_ALLOWED_IPS || this.env.REX_REMOTE_TOKEN),
      ssh: publicKey ? {
        publicKey,
        hostKey: await this.ctx.storage.get<string>("sshHostKey"),
        saveHostKey: (key) => this.ctx.storage.put("sshHostKey", key),
      } : undefined,
    }));
  }

  async ssh(socket: Socket, assets: Pick<GuestAssetSource, "getImage">) {
    if (!this.env.REX_SSH_PUBLIC_KEY) throw new Error("SSH disabled");
    if (this.sshConnections >= maxSshConnections) {
      await socket.close();
      return;
    }
    this.sshConnections++;
    try {
      await this.prepare(assets);
      const vm = await this.remote!;
      const guest = await vm.connect(2222);
      try {
        await Promise.race([
          socket.readable.pipeTo(guest.writable),
          guest.readable.pipeTo(socket.writable),
          socket.closed,
        ]);
      } finally {
        await Promise.allSettled([guest.close(), socket.close()]);
      }
    } finally {
      this.sshConnections--;
    }
  }

  async sshFingerprint() {
    if (!this.env.REX_SSH_PUBLIC_KEY || !this.remote) return undefined;
    const vm = await this.remote;
    const result = await vm.exec("/usr/bin/ssh-keygen", ["-lf", "/etc/ssh/ssh_host_ed25519_key"], { user: "root", timeout: 12_000 });
    if (result.exitCode !== 0) throw new Error(`SSH fingerprint: ${result.stderr}`);
    return result.stdout.trim();
  }

  async remoteDiagnostics() {
    if (!this.remote) return Response.json({ running: false });
    const vm = await this.remote;
    const result = await vm.exec("/bin/sh", ["-c", `
      echo '--- uptime ---'; cat /proc/uptime
      echo '--- memory ---'; free -m
      echo '--- Rex processes ---'; ps | grep -E 'rex|sshd' || true
      echo '--- SSH log ---'; tail -n 30 /var/log/sshd.log 2>/dev/null || true
      echo '--- kernel log ---'; dmesg | tail -n 20
    `], { user: "root", timeout: 8_000, signal: AbortSignal.timeout(10_000) });
    const rex = await vm.exec("/mnt/rex/rex", ["server", "status"], { user: "user", timeout: 8_000, signal: AbortSignal.timeout(10_000) });
    return Response.json({ running: true, guest: result.stdout, rex: rex.stdout, rexError: rex.stderr, rexExitCode: rex.exitCode });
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
  async connect(socket: Socket, env: Env) {
    try {
      if (!env.REX_SSH_PUBLIC_KEY) return;
      await socket.opened;
      await env.MACHINE.getByName("rex-probe").ssh(socket, new GuestAssetSource(env.ASSETS));
    } catch (error) {
      console.error("SSH connection", error);
    } finally {
      await socket.close().catch(() => {});
    }
  },
  async fetch(request: Request, env: Env) {
    const url = new URL(request.url);
    const { pathname } = url;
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
