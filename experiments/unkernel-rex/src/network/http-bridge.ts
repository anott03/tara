// HTTP/1.1 bridge for Cloudflare destinations: terminate the guest's TLS 1.3
// (or plain HTTP), perform the request with Worker fetch(), and stream the
// response back. Runs inside HostPump jobs so fetch/crypto are in a live
// Worker request.

import type { NetConnection, NetConnectionEvents } from "unkernel/web";
import type { CertificateIssuer } from "./ca.ts";
import type { HostPump } from "./host-pump.ts";
import { normalizeFetchHost } from "./ip.ts";
import { startTls13Server } from './tls13-server.ts';
import type { TlsServer } from './tls13-server.ts';

const te = new TextEncoder();
const dec = new TextDecoder();

const HOP = new Set([
  "connection", "keep-alive", "proxy-connection", "proxy-authenticate",
  "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade",
  "host", "content-length", "accept-encoding",
]);

const DEFAULT_BODY_LIMIT = 16 * 1024 * 1024;
const DEFAULT_FETCH_TIMEOUT_MS = 60_000;

function copyBytes(data: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(data.length);
  out.set(data);
  return out;
}

function hasHeaderControl(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code === 0 || code === 10 || code === 13) {
      return true;
    }
  }
  return false;
}

function statusText(status: number): string {
  const names: Record<number, string> = {
    200: "OK", 201: "Created", 204: "No Content", 301: "Moved Permanently",
    302: "Found", 304: "Not Modified", 400: "Bad Request", 403: "Forbidden",
    404: "Not Found", 405: "Method Not Allowed", 413: "Payload Too Large",
    429: "Too Many Requests", 500: "Internal Server Error", 501: "Not Implemented",
    502: "Bad Gateway", 503: "Service Unavailable", 504: "Gateway Timeout",
  };
  return names[status] ?? "";
}

/** Host + path only; never query, headers, or body (those can carry credentials). */
function describeReq(method: string, host: string, path: string) {
  const cut = path.search(/[?#]/);
  const clean = cut < 0 ? path : path.slice(0, cut);
  return `${method} ${host}${clean}`;
}

type ChunkedState = { buf: Uint8Array; parts: Array<Uint8Array>; total: number; remain: number; trailers: boolean };

function concatBytes(chunks: Array<Uint8Array>) {
  const out = new Uint8Array(chunks.reduce((n, c) => n + c.length, 0));
  let o = 0;
  for (const c of chunks) { out.set(c, o); o += c.length; }
  return out;
}

function chunkedPush(
  state: ChunkedState,
  data: Uint8Array,
  bodyLimit: number,
): { done: true; body: Uint8Array; rest: Uint8Array } | { error: string } | undefined {
  if (data.length) {
    const n = new Uint8Array(state.buf.length + data.length);
    n.set(state.buf);
    n.set(data, state.buf.length);
    state.buf = n;
  }
  for (;;) {
    if (state.trailers) {
      if (state.buf.length >= 2 && state.buf[0] === 13 && state.buf[1] === 10) {
        return { done: true, body: concatBytes(state.parts), rest: state.buf.subarray(2) };
      }
      const end = indexOfCrlfCrlf(state.buf);
      if (end < 0) {
        if (state.buf.length > 64 * 1024) {return { error: "trailers too large" };}
        return;
      }
      return { done: true, body: concatBytes(state.parts), rest: state.buf.subarray(end + 4) };
    }
    if (state.remain < 0) {
      const line = indexOfCrlf(state.buf);
      if (line < 0) {
        if (state.buf.length > 4096) {return { error: "chunk size line too long" };}
        return;
      }
      const raw = dec.decode(state.buf.subarray(0, line));
      state.buf = state.buf.subarray(line + 2);
      const token = raw.split(";", 1)[0]?.trim() ?? "";
      const size = Number.parseInt(token, 16);
      if (!Number.isFinite(size) || size < 0 || token === "") {return { error: "invalid chunk size" };}
      if (state.total + size > bodyLimit) {return { error: "request body too large" };}
      if (size === 0) {
        state.trailers = true;
        continue;
      }
      state.remain = size;
      continue;
    }
    if (state.buf.length < state.remain + 2) {return;}
    const chunk = state.buf.subarray(0, state.remain);
    const crlf = state.buf.subarray(state.remain, state.remain + 2);
    if (crlf[0] !== 13 || crlf[1] !== 10) {return { error: "invalid chunk framing" };}
    state.parts.push(chunk.slice());
    state.total += chunk.length;
    state.buf = state.buf.subarray(state.remain + 2);
    state.remain = -1;
  }
}

function indexOfCrlf(buf: Uint8Array) {
  for (let i = 0; i + 1 < buf.length; i++) {if (buf[i] === 13 && buf[i + 1] === 10) {return i;}}
  return -1;
}

function indexOfCrlfCrlf(buf: Uint8Array) {
  for (let i = 0; i + 3 < buf.length; i++) {
    if (buf[i] === 13 && buf[i + 1] === 10 && buf[i + 2] === 13 && buf[i + 3] === 10) {return i;}
  }
  return -1;
}

type HttpReq = {
  method: string;
  path: string;
  headers: Array<[string, string]>;
  body: Uint8Array;
  close: boolean;
  host: string;
};

function header(req: Omit<HttpReq, "body">, name: string) {
  const needle = name.toLowerCase();
  for (const [k, v] of req.headers) {if (k.toLowerCase() === needle) {return v;}}
  return undefined;
}

function hostFromHeader(value: string): string {
  const v = value.trim();
  if (v.startsWith("[")) {
    const end = v.indexOf("]");
    return end > 0 ? v.slice(1, end) : v;
  }
  const colon = v.lastIndexOf(":");
  if (colon > 0 && /^\d+$/.test(v.slice(colon + 1))) {return v.slice(0, colon);}
  return v;
}

function parseHead(head: string): Omit<HttpReq, "body"> | { error: number } {
  const lines = head.split("\r\n");
  const start = lines[0]?.split(" ");
  if (!start || start.length < 3) {return { error: 400 };}
  const method = start[0];
  const path = start[1];
  const version = start.slice(2).join(" ");
  if (!method || !path || !version.startsWith("HTTP/")) {return { error: 400 };}
  const headers: Array<[string, string]> = [];
  let host = "";
  let close = version === "HTTP/1.0";
  for (const line of lines.slice(1)) {
    const i = line.indexOf(":");
    if (i < 0) {return { error: 400 };}
    const name = line.slice(0, i).trim();
    const value = line.slice(i + 1).trim();
    if (!name || !/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(name)) {return { error: 400 };}
    if (hasHeaderControl(value)) {return { error: 400 };}
    headers.push([name, value]);
    const lower = name.toLowerCase();
    if (lower === "host") {host = hostFromHeader(value);}
    if (lower === "connection" && value.toLowerCase() === "close") {close = true;}
    if (lower === "connection" && value.toLowerCase() === "keep-alive") {close = false;}
  }
  return { method, path, headers, close, host };
}

/** Egress counters for diagnostics. */
export const egressStats = {
  rawConnections: 0,
  bridgedConnections: 0,
  bridgedRequests: 0,
  bridgedResponseBytes: 0,
  /** Times the guest's TCP stack asked the bridge to stop sending (its send queue was full). */
  bridgePauses: 0,
};

export interface CfHttpBridgeOptions {
  tls: boolean;
  fallbackHost?: string;
  io: HostPump;
  issuer: CertificateIssuer;
  maxRequestBodyBytes?: number;
  fetchTimeoutMs?: number;
  log?: (msg: string) => void;
}

export function cfHttpConnection(events: NetConnectionEvents, opts: CfHttpBridgeOptions): NetConnection {
  const log = opts.log ?? (() => undefined);
  const bodyLimit = opts.maxRequestBodyBytes ?? DEFAULT_BODY_LIMIT;
  const fetchTimeoutMs = opts.fetchTimeoutMs ?? DEFAULT_FETCH_TIMEOUT_MS;
  let closed = false;
  let tls: TlsServer | undefined;
  let headBuf: Uint8Array = new Uint8Array(0);
  let reading:
    | { kind: "length"; req: Omit<HttpReq, "body">; need: number; chunks: Array<Uint8Array> }
    | { kind: "chunked"; req: Omit<HttpReq, "body">; state: ChunkedState }
    | undefined;
  const queue: Array<Uint8Array> = [];
  let processing = false;
  let sni = "";
  // Backpressure: the guest's TCP stack pauses us once its send queue is
  // full. Stop reading the fetch body until it resumes; otherwise a download
  // faster than the guest can absorb accumulates in isolate memory.
  let paused = false;
  let wakeWriters: Array<() => void> = [];
  const wake = () => {
    const writers = wakeWriters;
    wakeWriters = [];
    for (const writer of writers) {writer();}
  };
  const whenWritable = async () => {
    while (paused && !closed) {
      await new Promise<void>((resolve) => { wakeWriters.push(resolve); });
    }
  };
  egressStats.bridgedConnections++;

  const fail = (error: Error | null) => {
    if (closed) {return;}
    closed = true;
    wake();
    tls?.destroy();
    if (!error) {events.onEnd();}
    events.onClose(error);
  };

  const sendPlain = async (data: Uint8Array | string) => {
    if (closed || !data.length) {return;}
    const bytes = typeof data === "string" ? te.encode(data) : data;
    if (tls) {await tls.send(bytes);}
    else {events.onData(bytes);}
  };

  async function simple(req: { close: boolean; method?: string }, status: number, body: string) {
    const b = te.encode(body);
    const head = te.encode(
      `HTTP/1.1 ${status} ${statusText(status)}\r\nContent-Type: text/plain\r\nContent-Length: ${b.length}\r\nConnection: ${req.close ? "close" : "keep-alive"}\r\n\r\n`,
    );
    if (req.method === "HEAD") {await sendPlain(head);}
    else {
      const out = new Uint8Array(head.length + b.length);
      out.set(head);
      out.set(b, head.length);
      await sendPlain(out);
    }
    if (req.close) {fail(null);}
  }

  async function answer(req: HttpReq) {
    const rawHost = req.host || sni || opts.fallbackHost || "";
    const host = normalizeFetchHost(rawHost);
    if (!host) {return await simple(req, 400, "invalid host\n");}
    let path = req.path;
    if (/^https?:\/\//i.test(path)) {
      let u: URL;
      try { u = new URL(path); } catch { return await simple(req, 400, "bad request target\n"); }
      if (normalizeFetchHost(u.hostname) !== host) {return await simple(req, 400, "host mismatch\n");}
      path = `${u.pathname}${u.search}`;
    } else if (!path.startsWith("/")) {
      path = `/${path}`;
    }
    if (req.method === "CONNECT") {return await simple(req, 405, "CONNECT not supported\n");}
    const url = `${opts.tls ? "https" : "http"}://${host}${path}`;
    const headers = new Headers();
    try {
      for (const [k, v] of req.headers) {if (!HOP.has(k.toLowerCase())) {headers.append(k, v);}}
      if (!headers.has("Host")) {headers.set("Host", host);}
    } catch {
      return await simple(req, 400, "bad headers\n");
    }
    const label = describeReq(req.method, host, path);
    const started = Date.now();
    egressStats.bridgedRequests++;
    const requestBody = req.method === "GET" || req.method === "HEAD" ? undefined : copyBytes(req.body);
    let res: Response;
    try {
      res = await fetch(url, {
        method: req.method,
        headers,
        body: requestBody,
        redirect: "manual",
        signal: AbortSignal.timeout(fetchTimeoutMs),
      });
    } catch (error) {
      const name = error instanceof Error ? error.name : "Error";
      log(`[egress] ${label} fetch failed ${Date.now() - started}ms ${name}`);
      return await simple(req, 502, "fetch failed\n");
    }
    log(`[egress] ${label} ${res.status} ${Date.now() - started}ms`);
    if (closed) { res.body?.cancel().catch(() => undefined); return; }
    const noBody = req.method === "HEAD" || res.status === 204 || res.status === 304 || res.status < 200;
    const parts: Array<string> = [`HTTP/1.1 ${res.status} ${res.statusText || statusText(res.status)}`.trimEnd()];
    const skip = new Set(["connection", "keep-alive", "transfer-encoding", "content-length"]);
    for (const [k, v] of res.headers) {if (!skip.has(k.toLowerCase())) {parts.push(`${k}: ${v}`);}}
    if (!noBody) {parts.push("Transfer-Encoding: chunked");}
    else if (req.method === "HEAD") {
      const len = res.headers.get("content-length");
      if (len !== null) {parts.push(`Content-Length: ${len}`);}
    }
    parts.push(`Connection: ${req.close ? "close" : "keep-alive"}`, "", "");
    const RECORD = 14 * 1024;
    let out = te.encode(parts.join("\r\n"));
    const flush = async (force = false) => {
      while (out.length >= RECORD || (force && out.length)) {
        const n = Math.min(out.length, RECORD);
        const chunk = out.subarray(0, n);
        out = out.subarray(n);
        await sendPlain(chunk);
      }
    };
    const append = async (data: Uint8Array | string) => {
      const b = typeof data === "string" ? te.encode(data) : data;
      if (!b.length) {return;}
      const n = new Uint8Array(out.length + b.length);
      n.set(out);
      n.set(b, out.length);
      out = n;
      await flush(false);
    };
    if (!noBody && res.body) {
      const reader: ReadableStreamDefaultReader<unknown> = res.body.getReader();
      try {
        for (;;) {
          await whenWritable();
          if (closed) { await reader.cancel().catch(() => undefined); return; }
          const next = await reader.read();
          if (next.done) {break;}
          const raw = next.value;
          if (!ArrayBuffer.isView(raw)) {
            throw new Error("Unexpected response body chunk");
          }
          const value = new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);
          if (!value.length) {continue;}
          egressStats.bridgedResponseBytes += value.length;
          await append(`${value.length.toString(16)}\r\n`);
          await append(value);
          await append("\r\n");
        }
      } catch (error) {
        fail(error instanceof Error ? error : new Error(String(error)));
        return;
      }
    }
    if (!noBody) {await append("0\r\n\r\n");}
    await flush(true);
    if (req.close) {fail(null);}
  }

  async function pump() {
    if (processing) {return;}
    processing = true;
    try {
      while (!closed && queue.length) {
        const next = queue.shift();
        if (!next) {break;}
        await handleBytes(next);
      }
    } catch (error) {
      fail(error instanceof Error ? error : new Error(String(error)));
    } finally {
      processing = false;
    }
  }

  async function finish(req: Omit<HttpReq, "body">, body: Uint8Array, rest: Uint8Array) {
    reading = undefined;
    headBuf = rest;
    await answer({ ...req, body });
    if (headBuf.length) {await handleBytes(new Uint8Array(0));}
  }

  async function handleBytes(data: Uint8Array) {
    if (reading?.kind === "length") {
      reading.chunks.push(data);
      const have = reading.chunks.reduce((n, c) => n + c.length, 0);
      if (have < reading.need) {return;}
      const body = new Uint8Array(reading.need);
      const leftoverParts: Array<Uint8Array> = [];
      let o = 0;
      for (const c of reading.chunks) {
        if (o < reading.need) {
          const take = Math.min(c.length, reading.need - o);
          body.set(c.subarray(0, take), o);
          o += take;
          if (take < c.length) {leftoverParts.push(c.subarray(take));}
        } else {leftoverParts.push(c);}
      }
      const req = reading.req;
      await finish(req, body, leftoverParts.length ? concatBytes(leftoverParts) : new Uint8Array(0));
      return;
    }
    if (reading?.kind === "chunked") {
      const result = chunkedPush(reading.state, data, bodyLimit);
      if (!result) {return;}
      const req = reading.req;
      if ("error" in result) {
        reading = undefined;
        log(`[egress] ${describeReq(req.method, req.host || sni || opts.fallbackHost || "", req.path)} ${result.error}`);
        await simple({ close: true, method: req.method }, result.error.includes("too large") ? 413 : 400, `${result.error}\n`);
        return;
      }
      await finish(req, result.body, result.rest);
      return;
    }
    if (data.length) {
      const n = new Uint8Array(headBuf.length + data.length);
      n.set(headBuf);
      n.set(data, headBuf.length);
      headBuf = n;
    }
    const split = indexOfCrlfCrlf(headBuf);
    if (split < 0) {
      if (headBuf.length > 64 * 1024) {throw new Error("HTTP header too large");}
      return;
    }
    const head = dec.decode(headBuf.subarray(0, split));
    const after = headBuf.subarray(split + 4);
    headBuf = new Uint8Array(0);
    const parsed = parseHead(head);
    if ("error" in parsed) {
      await simple({ close: true }, parsed.error, "bad request\n");
      return;
    }
    if (header(parsed, "upgrade")?.toLowerCase().includes("websocket")) {
      log(`[egress] ${describeReq(parsed.method, parsed.host || sni || opts.fallbackHost || "", parsed.path)} websocket upgrade rejected`);
      await simple({ close: true, method: parsed.method }, 501, "websocket upgrades are not supported\n");
      return;
    }
    if (header(parsed, "transfer-encoding")?.toLowerCase().includes("chunked")) {
      const state: ChunkedState = { buf: new Uint8Array(0), parts: [], total: 0, remain: -1, trailers: false };
      const result = chunkedPush(state, after, bodyLimit);
      if (result && "error" in result) {
        log(`[egress] ${describeReq(parsed.method, parsed.host || sni || opts.fallbackHost || "", parsed.path)} ${result.error}`);
        await simple({ close: true, method: parsed.method }, result.error.includes("too large") ? 413 : 400, `${result.error}\n`);
        return;
      }
      if (result && "done" in result) {
        await finish(parsed, result.body, result.rest);
        return;
      }
      reading = { kind: "chunked", req: parsed, state };
      return;
    }
    const len = Number(header(parsed, "content-length") ?? "0");
    if (!Number.isFinite(len) || len < 0 || !Number.isInteger(len)) {
      await simple({ close: true, method: parsed.method }, 400, "bad content-length\n");
      return;
    }
    if (len > bodyLimit) {
      await simple({ close: true, method: parsed.method }, 413, "request body too large\n");
      return;
    }
    if (after.length >= len) {
      await finish(parsed, after.subarray(0, len), after.subarray(len));
    } else {
      reading = { kind: "length", req: parsed, need: len, chunks: [after] };
    }
  }

  const onCleartext = (data: Uint8Array) => {
    queue.push(data);
    opts.io.add(pump);
  };

  if (opts.tls) {
    tls = startTls13Server({
      events,
      onCleartext,
      onHello(name) { sni = name; },
      onOpen() { /* TCP already accepted; HTTP follows */ },
      onClose(error) { fail(error); },
      io: opts.io,
      issuer: opts.issuer,
      fallbackHost: opts.fallbackHost,
    });
  }

  queueMicrotask(() => { if (!closed) {events.onConnect();} });

  return {
    write(data: Uint8Array) {
      if (closed) {return;}
      if (tls) {tls.write(data);}
      else {onCleartext(data);}
    },
    end() { fail(null); },
    destroy() {
      if (closed) {return;}
      closed = true;
      wake();
      tls?.destroy();
    },
    pause() {
      if (!paused) {egressStats.bridgePauses++;}
      paused = true;
    },
    resume() {
      paused = false;
      wake();
    },
    buffered: 0,
  };
}
