import { Buffer } from "node:buffer";
import { Writable } from "node:stream";
import * as ws from "ws";
import type { GuestSocket } from "unkernel/web";

const maxPayload = 16 * 1024 * 1024;
const maxQueuedBytes = 4 * 1024 * 1024;
const handshakeTimeoutMs = 15_000;

// ws exposes its framing primitives at runtime, but @types/ws only describes
// the higher-level TCP client. The guest transport is a vsock byte stream.
const { Receiver, Sender } = ws as unknown as {
  Receiver: new (options: { isServer: boolean; maxPayload: number }) => Writable;
  Sender: new (socket: Writable, extensions: object) => {
    send(data: Buffer | string, options: { binary: boolean; mask: boolean; fin: boolean; compress: boolean }, callback: (error?: Error) => void): void;
    pong(data: Buffer, mask: boolean, callback: (error?: Error) => void): void;
    close(code: number | undefined, data: Buffer, mask: boolean, callback: (error?: Error) => void): void;
  };
};

export async function bridgeWebSocket(request: Request, guest: GuestSocket, ctx: DurableObjectState) {
  const reader = guest.readable.getReader();
  const writer = guest.writable.getWriter();
  const handshakeTimeout = setTimeout(() => {
    void guest.close().catch(() => {});
  }, handshakeTimeoutMs);
  try {
    const url = new URL(request.url);
    const key = Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString("base64");
    const protocols = request.headers.get("sec-websocket-protocol");
    const origin = request.headers.get("origin");
    await writer.write(new TextEncoder().encode([
      `GET ${url.pathname}${url.search} HTTP/1.1`,
      "Host: 127.0.0.1:7297", "Connection: Upgrade", "Upgrade: websocket",
      `Sec-WebSocket-Key: ${key}`, "Sec-WebSocket-Version: 13",
      ...(protocols ? [`Sec-WebSocket-Protocol: ${protocols}`] : []),
      ...(origin ? [`Origin: ${origin}`] : []), "", "",
    ].join("\r\n")));
    let head = Buffer.alloc(0);
    let end = -1;
    while (end === -1) {
      const chunk = await reader.read();
      if (chunk.done) throw new Error("Guest closed WebSocket handshake");
      head = Buffer.concat([head, chunk.value]);
      end = head.indexOf("\r\n\r\n");
      if ((end === -1 ? head.length : end) > 16384) throw new Error("Guest handshake too large");
    }
    const [status, ...lines] = head.subarray(0, end).toString().split("\r\n");
    const headers = new Headers();
    for (const line of lines) {
      const colon = line.indexOf(":");
      if (colon > 0) headers.append(line.slice(0, colon), line.slice(colon + 1).trim());
    }
    const accept = Buffer.from(await crypto.subtle.digest("SHA-1", new TextEncoder().encode(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))).toString("base64");
    if (!status.startsWith("HTTP/1.1 101 ") || headers.get("sec-websocket-accept") !== accept) {
      throw new Error(`Guest refused WebSocket: ${status}`);
    }
    const protocol = headers.get("sec-websocket-protocol");
    if (protocol && !protocols?.split(",").map((value) => value.trim()).includes(protocol)) throw new Error("Unexpected guest subprotocol");
    clearTimeout(handshakeTimeout);
    const [client, server] = Object.values(new WebSocketPair());
    server.accept();
    const receiver = new Receiver({ isServer: false, maxPayload });
    const output = new Writable({
      write(chunk: Buffer, _encoding, callback) {
        writer.write(chunk).then(() => callback(), callback);
      },
    });
    const sender = new Sender(output, {});
    let closing = false;
    let pendingBytes = 0;
    const finish = () => {
      if (closing) return;
      closing = true;
      try { server.close(1011, "Guest connection ended"); } catch { /* already closed */ }
      void reader.cancel().catch(() => {});
      void writer.abort().catch(() => {});
      void guest.close().catch(() => {});
    };
    output.on("error", finish);
    receiver.on("error", finish);
    receiver.on("message", (data: Buffer, binary: boolean) => {
      if (closing || (server.bufferedAmount > 0 && server.bufferedAmount + data.byteLength > maxQueuedBytes)) return finish();
      try { server.send(binary ? new Uint8Array(data) : data.toString()); } catch { finish(); }
    });
    receiver.on("ping", (data: Buffer) => sender.pong(data, true, (error) => { if (error) finish(); }));
    receiver.on("conclude", (code: number, reason: Buffer) => {
      try { server.close(code === 1005 ? 1000 : code, reason.toString()); } catch { finish(); }
    });
    server.addEventListener("message", ({ data }) => {
      if (closing) return;
      const size = typeof data === "string" ? Buffer.byteLength(data) : data.byteLength;
      if (size > maxPayload || pendingBytes > maxQueuedBytes || (pendingBytes > 0 && pendingBytes + size > maxQueuedBytes)) return finish();
      pendingBytes += size;
      sender.send(typeof data === "string" ? data : Buffer.from(data), { binary: typeof data !== "string", mask: true, fin: true, compress: false }, (error) => {
        pendingBytes -= size;
        if (error) finish();
      });
    });
    server.addEventListener("error", finish);
    server.addEventListener("close", ({ code, reason }) => {
      if (closing) return;
      sender.close(code === 1005 || code === 1006 ? undefined : code, Buffer.from(reason), true, finish);
    });
    ctx.waitUntil((async () => {
      try {
        let chunk = head.subarray(end + 4);
        while (!closing) {
          if (chunk.length) await new Promise<void>((resolve, reject) => receiver.write(chunk, (error) => error ? reject(error) : resolve()));
          const next = await reader.read();
          if (next.done) break;
          chunk = Buffer.from(next.value);
        }
      } finally {
        finish();
      }
    })().catch(() => finish()));
    return new Response(null, { status: 101, webSocket: client, headers: protocol ? { "sec-websocket-protocol": protocol } : {} });
  } catch (error) {
    await Promise.allSettled([reader.cancel(), writer.abort(), guest.close()]);
    throw error;
  } finally {
    clearTimeout(handshakeTimeout);
  }
}
