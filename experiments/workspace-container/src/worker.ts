import { Container } from "@cloudflare/containers";
import * as Schema from "effect/Schema";
import type { Checkpoint } from "../container/checkout/page.ts";

interface Env {
  WORKSPACES: DurableObjectNamespace<Workspace>;
  WORKSPACE_TOKEN?: string;
}

const encoder = new TextEncoder();
const sessionLifetime = 15 * 60;
const checkpointKey = "checkout-checkpoint";
const initial: Checkpoint = {
  revision: 0,
  title: "Workspace preview",
  message: "Run the edit script to change this page.",
};

const decodeEdit = Schema.decodeUnknownSync(Schema.Struct({
  expectedRevision: Schema.Number.check(Schema.isInt(), Schema.isGreaterThanOrEqualTo(0)),
  title: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(100)),
  message: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(300)),
}));

const fromHex = (hex: string) => Uint8Array.from(hex.match(/../g) ?? [], (byte) => Number.parseInt(byte, 16));
const toHex = (bytes: Uint8Array) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
const digest = (value: string) => crypto.subtle.digest("SHA-256", encoder.encode(value));
const sessionKey = (secret: string) => crypto.subtle.importKey(
  "raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"],
);
const sessionPayload = (workspace: string, expires: string) => encoder.encode(`preview:${workspace}:${expires}`);

async function validSession(request: Request, workspace: string, secret: string) {
  const cookie = request.headers.get("Cookie")?.match(/(?:^|;\s*)workspace_preview=(\d{10})\.([a-f\d]{64})(?:;|$)/);
  if (!cookie || Number(cookie[1]) <= Date.now() / 1000) return false;
  const origin = request.headers.get("Origin");
  if (origin !== null && origin !== new URL(request.url).origin) return false;
  return crypto.subtle.verify(
    "HMAC", await sessionKey(secret), fromHex(cookie[2]), sessionPayload(workspace, cookie[1]),
  );
}

async function issueSession(request: Request, workspace: string, secret: string) {
  const expires = String(Math.floor(Date.now() / 1000) + sessionLifetime);
  const signature = await crypto.subtle.sign("HMAC", await sessionKey(secret), sessionPayload(workspace, expires));
  const secure = new URL(request.url).protocol === "https:" ? "; Secure" : "";
  const cookie = `workspace_preview=${expires}.${toHex(new Uint8Array(signature))}; Path=/w/${workspace}/preview/; Max-Age=${sessionLifetime}; HttpOnly; SameSite=Strict${secure}`;
  return new Response(null, { status: 204, headers: { "Set-Cookie": cookie, "Cache-Control": "no-store" } });
}

async function readEdit(request: Request) {
  const reader = request.body?.getReader();
  if (!reader) throw new Error("Missing edit body");
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let text = "";
  let length = 0;
  try {
    for (let chunk = await reader.read(); !chunk.done; chunk = await reader.read()) {
      length += chunk.value.byteLength;
      if (length > 4096) throw new Error("Edit body exceeds limit");
      text += decoder.decode(chunk.value, { stream: true });
    }
    return decodeEdit(JSON.parse(text + decoder.decode()), { onExcessProperty: "error" });
  } catch (error) {
    void reader.cancel().catch(() => {});
    throw error;
  }
}

export class Workspace extends Container<Env> {
  defaultPort = 8080;
  sleepAfter = "5m";
  enableInternet = false;
  private queue: Promise<unknown> = Promise.resolve();

  override fetch(request: Request): Promise<Response> {
    const result = this.queue.then(() => this.handle(request));
    this.queue = result.catch(() => {});
    return result.catch((error) => {
      console.error("Workspace operation failed", error);
      return new Response("Workspace unavailable", { status: 503 });
    });
  }

  private async sync(checkpoint: Checkpoint) {
    const response = await this.containerFetch("http://container/_checkpoint", {
      method: "POST",
      body: JSON.stringify(checkpoint),
    });
    if (response.status !== 204) {
      const detail = await response.text();
      throw new Error(`Checkpoint sync failed (${response.status}): ${detail}`);
    }
  }

  private async handle(request: Request): Promise<Response> {
    const path = new URL(request.url).pathname;
    const checkpoint = await this.ctx.storage.get<Checkpoint>(checkpointKey) ?? initial;
    switch (path) {
      case "/checkpoint":
        return Response.json(checkpoint, { headers: { "Cache-Control": "no-store" } });
      case "/edit": {
        let edit;
        try {
          edit = await readEdit(request);
        } catch {
          return new Response("Invalid edit", { status: 400 });
        }
        if (edit.expectedRevision !== checkpoint.revision) {
          return Response.json({ revision: checkpoint.revision }, { status: 409 });
        }
        const next = { revision: checkpoint.revision + 1, title: edit.title, message: edit.message };
        // Storage is authoritative. A failed sync can be retried by opening preview.
        await this.ctx.storage.put(checkpointKey, next);
        try {
          await this.sync(next);
          return Response.json({ ...next, previewSynced: true });
        } catch (error) {
          console.error("Edit saved; preview sync failed", error);
          return Response.json({ ...next, previewSynced: false }, { status: 202 });
        }
      }
      case "/stop":
        if (this.ctx.container?.running) await this.destroy();
        return new Response(null, { status: 204 });
      case "/preview":
        await this.sync(checkpoint);
        return this.containerFetch("http://container/");
      case "/live":
        await this.sync(checkpoint);
        return this.containerFetch("http://container/live", { headers: { Upgrade: "websocket" } });
      default:
        return new Response("Not found", { status: 404 });
    }
  }
}

const endpoints = new Map([
  ["GET checkpoint", "/checkpoint"],
  ["POST edit", "/edit"],
  ["POST stop", "/stop"],
  ["POST session", "/session"],
  ["GET preview/", "/preview"],
  ["GET preview/live", "/live"],
]);

export default {
  async fetch(request: Request, env: Env) {
    const match = new URL(request.url).pathname.match(/^\/w\/([a-z0-9][a-z0-9-]{0,62})\/(.*)$/);
    const route = match && endpoints.get(`${request.method} ${match[2]}`);
    if (!match || !route) return new Response("Not found", { status: 404 });

    const secret = env.WORKSPACE_TOKEN;
    if (typeof secret !== "string" || !/^[A-Za-z0-9_-]{32,256}$/.test(secret)) {
      return new Response("Authentication unavailable", { status: 503 });
    }
    const auth = request.headers.get("Authorization");
    const preview = route === "/preview" || route === "/live";
    const workspace = match[1];
    const valid = auth !== null
      ? /^Bearer [A-Za-z0-9_-]{32,256}$/.test(auth) &&
        crypto.subtle.timingSafeEqual(await digest(auth.slice(7)), await digest(secret))
      : preview && await validSession(request, workspace, secret);
    if (!valid) return new Response("Unauthorized", { status: 401, headers: { "WWW-Authenticate": "Bearer" } });
    if (route === "/session") return issueSession(request, workspace, secret);

    const upgrade = request.headers.get("Upgrade")?.toLowerCase() === "websocket";
    if (route === "/live" && !upgrade) return new Response("WebSocket upgrade required", { status: 426 });
    if (route !== "/live" && upgrade) return new Response("Not found", { status: 404 });

    const headers = new Headers(request.headers);
    headers.delete("Authorization");
    headers.delete("Cookie");
    const internal = new Request(`http://workspace${route}`, request);
    return env.WORKSPACES.getByName(workspace).fetch(new Request(internal, { headers }));
  },
} satisfies ExportedHandler<Env>;
