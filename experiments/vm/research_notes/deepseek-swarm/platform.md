# Cloudflare Platform Constraints for Long-Lived Interactive SSH Sessions on Workers

Research notes — official Cloudflare docs (developers.cloudflare.com), fetched 2026-12-20 (docs pages carry `dateModified` between 2026-07 and 2026-12-18).

Scope: hosting a long-lived interactive SSH session on Cloudflare Workers using Spectrum TCP → Worker `connect()` handler → (optionally) Durable Object over RPC/`connect()`, and the platform limits that bound session lifetime, DO lifetime, billing, and Spectrum availability.

---

## TL;DR / Bottom line

1. **Spectrum → Worker `connect()` is the only public path for inbound TCP/SSH to a Worker.** It is a **public beta**. On Pro/Business zones without Spectrum Enterprise you get **one TCP + one UDP Worker-origin application per zone, single port each, no TLS termination, no advanced options**. Enterprise requires the Spectrum Enterprise add-on (UDP needs UDP included).
2. **A Worker `connect()` handler has no hard wall-time limit while the TCP connection stays open** (same as HTTP streaming). The handler must keep its returned promise pending; when it settles, the inbound socket closes.
3. **A Durable Object can serve an interactive session for hours in principle, but it is not guaranteed to stay alive or stay on the same host.** The platform explicitly reserves the right to shut down/evict/relocate DOs on runtime updates, code updates, host placement decisions, and crashes. There are **no shutdown hooks**; design for disconnect/reconnect and persist state incrementally.
4. **The single most important DO lifetime rule for SSH:**
   - Pending I/O / open outbound connections / pending RPC / `waitUntil()` / timers / TCP sockets prevent eviction **for at most 15 minutes per operation** (from when that operation starts), unless a caller is actively connected to the DO (wall-time table: DO RPC/HTTP has **no hard limit while the caller stays connected**).
   - An **open raw TCP socket in a DO only keeps it alive for up to 15 minutes per connection**; after that the socket stops protecting the DO and standard eviction resumes (idle non-hibernateable → evicted after **70–140 s**).
   - Therefore an hours-long SSH session must either (a) keep a live Worker→DO call (`stub.connect()` / pending RPC) held open for the whole session, and/or (b) start new operations periodically to extend the DO's in-memory window. Even then, runtime/code updates can still cut it.
5. **Raw TCP sessions cannot hibernate.** Hibernation requires no request/event in progress, no open outbound connection, no `waitUntil`/I/O, no `setTimeout`/`setInterval`, and no Web Standard WebSocket API. Hibernation is only available for **WebSocket server** connections accepted with `ctx.acceptWebSocket()`.
6. **Runtime updates** give existing Workers requests/connections (including streaming HTTP and WebSocket) **up to 20 minutes** to drain before the old process is terminated. Crashes/resource pressure can interrupt earlier. So even a perfect DO session can be dropped by a routine runtime update; clients must reconnect.
7. **CPU is active CPU only, not wall time.** DO/Worker Paid: 5 min max CPU per invocation, default 30 s; each incoming HTTP request or WebSocket **message** resets the 30 s CPU budget. Waiting on I/O/sockets does not consume CPU. Memory is **128 MB per isolate**.
8. **No numeric Spectrum/Workers TCP idle timeout is published in the docs I found.** Spectrum logs `445` (origin ETIMEDOUT) and `497` (client ETIMEDOUT) for established-connection timeouts; UDP flows have an unspecified idle timeout. Use SSH keepalives (client/server `ServerAliveInterval`/`ClientAliveInterval`) to avoid idle timeout assumptions.
9. **Billing:** DO duration is wall-clock while active/non-hibernateable at 128 MB: 0.128 GB-s per second; $12.50/million GB-s, 400,000 GB-s/month included on Paid (≈868 hours of one always-on DO, so one 24/7 DO ≈ 331,776 GB-s/month fits inside the included allotment). Each RPC call / `connect()` to a DO is one billed request. Workers usage is billed separately from Spectrum.

---

## 1. Inbound TCP / Spectrum → Worker `connect()`

### 1.1 `connect()` handler
URL: https://developers.cloudflare.com/workers/runtime-apis/handlers/connect/

- Receives inbound TCP connections (and UDP flows) as a `Socket`.
- **Public beta**: inbound TCP and UDP traffic to Workers is in public beta. Must be paired with a **Spectrum application with a Worker origin**. Sending an HTTP `CONNECT` request to a Worker's public URL does **not** invoke this handler.
- Syntax: `export default { async connect(socket, env, ctx) { ... } }`.
- `socket`: `socket.protocol` (`"tcp"` or `"udp"`), `socket.readable`, `socket.writable`, `socket.opened` (resolves to `SocketInfo` with `remoteAddress`, `localAddress`), `socket.closed`.
- **Handler invocation:** once per TCP connection (once per UDP flow keyed by client IP + source port).
- **Return value / lifetime:** handler returns `void | Promise<void>`. **Keep the returned promise pending while the Worker is processing the connection.** When the returned promise settles, **the inbound socket closes**.
- **Half-close:** inbound TCP sockets preserve half-closes. When the client closes its writable side, the Worker can continue sending through `socket.writable`. Set `allowHalfOpen: true` on **outbound** TCP sockets when a proxy must preserve this.
- **End of stream:** TCP ends when client closes (FIN/RST); UDP ends on inactivity timeout.
- **TLS:** `socket.startTls()` is **not supported** on inbound sockets delivered by Spectrum (including when Spectrum TLS termination is off). SMTP/IMAP STARTTLS must be proxied to a backend that handles the upgrade.
- **Transfer `Socket` over RPC or service bindings:** **Supported for TCP**; not supported for UDP (pass `Uint8Array` payloads over RPC).
- **Local dev:** configure `[[connect]]` triggers (`protocol`, `port`). For UDP only, optional `idleTimeoutMs` / `maxPendingBytes` simulate flow idle timeouts / burst drops.
- **Addresses:** `remoteAddress` is original client IP:port; `localAddress` is destination IP + Spectrum edge port (or the `host:port` passed to a DO/service-binding `connect()`).

### 1.2 Outbound TCP sockets (`cloudflare:sockets`)
URL: https://developers.cloudflare.com/workers/runtime-apis/tcp-sockets/

- `connect(address, options?)` returns a `Socket` with `readable`/`writable` streams.
- `SocketOptions`: `secureTransport: "off" | "on" | "starttls"`; `allowHalfOpen`; TLS `"on"`/`startTls()` enforce TLS 1.2+, validate against public CA roots; **custom CA, disabling verification, `startTls({ expectedServerHostname })` not supported**.
- `startTls()` not supported on inbound Spectrum sockets.
- **Considerations / hard blocks:**
  - Outbound TCP to **Cloudflare IP ranges is blocked**.
  - `localhost` / private network IPs are disallowed (error `proxy request failed, cannot connect to the specified address`).
  - **Port 25 outbound is prohibited**.
  - TCP loop back to the same Worker is not supported (`TCP Loop detected`).
  - **TCP sockets cannot be created in global scope**; create inside a handler (`fetch()`, `scheduled()`, `queue()`, `alarm()`, `connect()`).
  - **Each open TCP socket counts toward the maximum number of open connections** (see Workers limits).
  - **Created from within a Durable Object:** an open TCP socket keeps the DO in memory and incurs duration charges for **up to 15 minutes per connection**. After 15 min the socket stops keeping the DO alive (**the socket itself continues operating**) and standard eviction rules resume.

### 1.3 Forwarding a socket to a Durable Object / another Worker
URLs:
- https://developers.cloudflare.com/durable-objects/api/stub/ (section `connect`)
- https://developers.cloudflare.com/durable-objects/api/base/ (section `connect`)
- https://developers.cloudflare.com/workers/runtime-apis/rpc/reserved-methods/ (section `connect()`)
- https://developers.cloudflare.com/containers/examples/bidirectional-grpc/ (end-to-end example)

- `connect()` is a **reserved method name**: implement it on a `WorkerEntrypoint` or `DurableObject` to receive a `Socket`.
- Client side: `DurableObjectStub.connect(address, options?)` returns a `Socket` and invokes the DO's `connect()` handler. `address` is a logical `host:port` string or `SocketAddress`; the DO receives it as `socket.localAddress`.
- DO side: `connect(socket)` — **keep the returned promise pending while processing the connection**; when it settles, the inbound socket closes.
- Service bindings: `env.BACKEND.connect("backend:1234")` (TCP only) and another Worker can implement `connect()` or a `WorkerEntrypoint` class method.
- Documented pattern (gRPC/Containers): Worker `connect()` calls `containerStub.connect(...)`, then `Promise.all([socket.readable.pipeTo(doSocket.writable), doSocket.readable.pipeTo(socket.writable)])`, with `allowHalfOpen: true` on both sides, and `socket.close()`/`doSocket.close()` in `finally`.

---

## 2. Spectrum constraints and entitlements

URLs:
- https://developers.cloudflare.com/spectrum/how-to/route-traffic-to-a-worker/
- https://developers.cloudflare.com/spectrum/reference/configuration-options/
- https://developers.cloudflare.com/spectrum/protocols-per-plan/
- https://developers.cloudflare.com/spectrum/reference/limitations/
- https://developers.cloudflare.com/spectrum/reference/settings-by-plan/
- https://developers.cloudflare.com/spectrum/get-started/
- https://developers.cloudflare.com/spectrum/reference/logs/
- https://developers.cloudflare.com/spectrum/reference/troubleshooting/
- https://developers.cloudflare.com/spectrum/about/ftp/ (SFTP note)

### 2.1 Availability / beta
- **Public beta**: Spectrum applications with **Worker origins** (`traffic_type: "worker"`).
- Prerequisites: Cloudflare authoritative DNS for the domain; Worker in same account as zone; Spectrum access per plan.
- **Pro or Business without Spectrum Enterprise:** may create **one TCP and one UDP application with a Worker origin per zone** (in addition to plan-supported applications). Single port each. No TLS termination, no advanced options.
- **Enterprise:** requires the **Spectrum Enterprise add-on** (separate from zone Enterprise plan); for UDP the add-on must include UDP.
- Billing: Workers usage billed separately from the Spectrum subscription.
- **SSH application type:** Protocols-per-plan lists "SSH (one app allowed)" for Pro, Business, Enterprise; SFTP docs say "When setting up a Spectrum application for SSH, select port 22 and TCP." For a **Worker origin**, the supported transport is a **TCP application** (`traffic_type: "worker"`) on a single port — not a special SSH app type.

### 2.2 Worker-origin configuration constraints
- `traffic_type` must be `worker`.
- `origin_worker_id` must be the Worker's **immutable 32-char tag/ID**, not its name.
- `protocol` must specify TCP or UDP on a **single port**; **port ranges not supported**.
- **Pro/Business without Enterprise:** omit `tls`; Spectrum does **not** terminate TLS (passes TCP payload unchanged). Dashboard shows no TLS/advanced options.
- **With Spectrum Enterprise (TCP):** `tls` can be `off` or `flexible`. `flexible` terminates TLS at the edge and sends decrypted payload to the Worker; requires an **advanced certificate or custom certificate** covering the hostname (**Universal SSL is not supported** with Spectrum). Edge ALPN (`edge_alpn_protocols`) also requires Spectrum Enterprise.
- **Do not set** `origin_direct`, `origin_dns`, `origin_port`, `virtual_network_id`, Proxy Protocol, or Argo Smart Routing on Worker-origin apps.
- **Settings-by-plan:** for Worker-origin on Pro/Business without Enterprise, send **only** `dns`, `protocol`, `traffic_type`, `origin_worker_id`. Omit Enterprise-only fields even if false/off: `origin_dns`, `origin_port`, `proxy_protocol`, `ip_firewall`, `tls`, `argo_smart_routing`.
- Each application uses one port.
- Create via dashboard or API/CLI; deploy the Worker before selecting it as the Spectrum origin.

### 2.3 Spectrum general limitations
- **IPv4 hostname quota:** account limited to **10 unique Spectrum hostnames using Cloudflare-managed IPv4** across all zones. IPv6-only apps do not count. Options: BYOIP, IPv6-only, CNAME multiple subdomains to one app, Cloudflare for SaaS.
- **Universal SSL** not compatible with Spectrum; use advanced or custom certs.
- **UDP:** fragmented packets dropped; keep payloads < 1,200 bytes.
- **IP access control:** for TCP/UDP apps, WAF custom rules are not supported; only IP Access Rules (allow/block) apply. (Note: `ip_firewall` is listed as Enterprise-only in settings-by-plan.)
- **Ports:** Cloudflare supports all TCP ports; Spectrum only proxies ports with a configured application.
- **Addresses:** assigned IPv4/IPv6 are not static and may change; resolve via DNS. Anycast from all Cloudflare data centers except China.
- **Health checks / IP Access Rules:** allowlist models can block Cloudflare health check probes; allow Cloudflare IP ranges.
- **DNS conflict:** cannot have a manually-created proxied A/AAAA/CNAME record and a Spectrum app on the same hostname (split-hostname workaround).
- **Cloudflare Tunnel / virtual network origins** exist for direct origins, but Worker-origin apps cannot set `virtual_network_id`.

### 2.4 TCP idle timeouts / timeout observability
- **No numeric TCP idle timeout is documented** on the pages reviewed (connect handler, TCP sockets, Spectrum limitations/config/logs/troubleshooting).
- Spectrum event logs (dataset `spectrum_events`) include connection lifecycle codes:
  - `445` — timeout (`ETIMEDOUT`) on an established connection to origin.
  - `497` — timeout (`ETIMEDOUT`) on an established connection to client.
  - `444`/`499` — RST from origin/client; `498` — client broken pipe (EPIPE); `446` — origin keepalive expired (EHOSTUNREACH).
  - `521` origin refused, `522` origin connect timeout, `523` origin unreachable.
- Troubleshooting notes "clients with very long idle connections" can produce 497; "consider adjusting idle timeout expectations."
- **UDP flows** end on an inactivity timeout (value not specified); local dev can simulate with `idleTimeoutMs`.
- Practical implication: assume an undocumented idle timeout exists somewhere in the edge path; send periodic SSH keepalives / application-level pings and implement reconnect.

---

## 3. Workers platform limits relevant to long-lived sessions

URLs:
- https://developers.cloudflare.com/workers/platform/limits/
- https://developers.cloudflare.com/workers/runtime-apis/websockets/

### 3.1 Plan limits
| Limit | Free | Paid |
| --- | --- | --- |
| CPU time per HTTP request | 10 ms | **5 min** (default **30 s**; `limits.cpu_ms` up to 300000) |
| Memory per isolate | 128 MB | 128 MB |
| Subrequests per invocation | 50 | **10,000** (up to 10M configurable) |
| Simultaneous outgoing connections waiting for headers / request | 6 | 6 |
| Requests/day | 100,000 | No limit |
| Worker size | 64 MiB | 64 MiB |
| Worker startup time | 1 s | 1 s |
| Workers/account | 100 | 500 |

- **CPU time** = active CPU execution only; waiting on network/I/O/KV/DB/sockets does **not** count.
- Exceeding CPU → Error 1102 `Worker exceeded resource limits`, outcome `exceededCpu`.
- **Memory** is per-isolate (not per-invocation), includes JS heap + Wasm; a single isolate can serve many concurrent requests. Exceeding → Error 1102 / `exceededMemory`.
- **Subrequests:** no set time limit on individual subrequests while client connected; outstanding work may be canceled on disconnect unless passed to `ctx.waitUntil()` (extends up to 30 s).
- **Simultaneous open connections:** max 6 connections in the "waiting for response headers" phase per invocation (fetch, KV, Cache, R2, Queues, **TCP socket `connect()`**, outbound WebSockets). Once headers arrive, connection no longer counts toward the 6; many connections can remain open. Service-binding calls share the top-level request's limit.
- **Each open TCP socket counts toward the max number of open connections** (TCP sockets doc). For a single SSH session this is 1 connection; the 6-connection rule applies to the connection-establishment phase.

### 3.2 Duration / wall time
URL: https://developers.cloudflare.com/workers/platform/limits/#duration and #wall-time-limits-by-invocation-type

| Invocation type | Wall time limit | Details |
| --- | --- | --- |
| Incoming HTTP request | **Unlimited** | No hard limit while client remains connected; streaming response body stays active. `waitUntil()` extends up to 30 s after response/disconnect. |
| Cron Trigger | 15 min | |
| Queue consumer | 15 min | |
| DO alarm handler | 15 min | |
| **Durable Objects (RPC / HTTP)** | **Unlimited** | **No hard limit while the caller stays connected to the DO.** DOs remain active while a request, RPC call, response stream, WebSocket, or pending I/O is in flight. |
| Workflows (per step) | Unlimited | Subject to CPU limit. |

- **Runtime updates:** Cloudflare regularly updates the Workers runtime. During routine updates, processes running the previous runtime give existing Workers **requests and connections up to 20 minutes** to finish, including streaming HTTP responses and WebSocket connections. After the grace period, the process terminates remaining requests/connections. Crashes, resource pressure, and shutdowns can interrupt earlier. **Design long-running apps to handle disconnections and safely retry.**
- **WebSocket connection lifetime:** existing WebSocket connections can remain open until the old runtime process exits; connections still open at grace-period end are disconnected. Crashes/shutdowns can disconnect earlier. Design clients to reconnect and restore state.
- WebSocket message size limit: **32 MiB** received (larger → closed with `1009`).

---

## 4. Durable Objects lifecycle, eviction, and hibernation

URLs:
- https://developers.cloudflare.com/durable-objects/concepts/durable-object-lifecycle/
- https://developers.cloudflare.com/durable-objects/best-practices/websockets/
- https://developers.cloudflare.com/durable-objects/platform/limits/
- https://developers.cloudflare.com/durable-objects/platform/pricing/

### 4.1 States
| State | Description |
| --- | --- |
| Active, in-memory | Running in memory, handling incoming requests/events. |
| Idle, in-memory non-hibernateable | Waiting for next event but does not satisfy hibernation criteria. **Evicted after 70–140 s of inactivity** (no requests/events) → inactive. |
| Idle, in-memory hibernateable | Satisfies hibernation criteria. Runtime currently hibernates after **10 s of inactivity** in this state. |
| Hibernated | Removed from memory; hibernatable WebSocket connections stay connected. |
| Inactive | Completely removed from host process; may need cold start (initial state). |

- First request/event to an inactive DO runs `constructor()`, then handler → active in-memory.
- After all requests/events processed, stays idle in-memory for a few seconds (hibernateable or non-hibernateable).
- **Hibernation requires ALL of:**
  1. No `setTimeout` / `setInterval` scheduled callbacks.
  2. No I/O operation or promise passed to `this.ctx.waitUntil()` remains unfinished, and **no outbound connection remains open**.
  3. No WebSocket standard API is used.
  4. No request/event is still being processed.
- After 10 s of no incoming request/event and all conditions met → hibernated. In-memory state is discarded; persist important info to storage.
- Incoming request/event while hibernated reruns `constructor()` and transitions to active.
- Hibernated objects keep WebSocket clients connected; runtime may later transition them to inactive (e.g., to move to another host).

### 4.2 Pending I/O / RPC / waitUntil / timers vs eviction — critical section
From the lifecycle doc (quote):

> **Pending operations prevent eviction**
> Pending I/O and open outbound connections prevent a Durable Object from being evicted. Examples include service binding requests, Durable Object remote procedure call (RPC) calls, outbound `fetch()` requests, `this.ctx.container.monitor()`, promises passed to `this.ctx.waitUntil()`, and pending `setTimeout()` and `setInterval()` timers. TCP sockets and outbound WebSockets also prevent eviction.
>
> **Each operation prevents eviction until it completes or for up to 15 minutes from when it starts, whichever comes first.** Operations started together do not combine their windows. Starting another operation later can extend the Durable Object's time in memory. The limit applies to each operation, not to the total time in memory.
>
> While an operation prevents eviction, the Durable Object continues to incur duration charges. When no operation prevents eviction, the standard eviction rules resume.

Important qualifications / newer behavior:
- **Wall-time table (Workers limits / DO limits):** DO RPC/HTTP has **no hard limit while the caller stays connected**; DO remains active while a request, RPC call, response stream, WebSocket, or pending I/O is in flight.
- **Changelog 2026-10-01 "Pending I/O operations allow Durable Objects to continue long-running work without a connected client"** (https://developers.cloudflare.com/changelog/post/2026-10-01-pending-io-keep-alive/):
  - Durable Objects remain active while handling a request from a connected client.
  - When **no client is connected** (e.g., agent continues job after client disconnects), pending I/O prevents eviction for **up to 15 minutes**.
  - Applies by default for Workers compatibility date **2026-10-01+**; earlier dates need `durable_object_io_tasks_prevent_eviction` compatibility flag; opt out with `durable_object_io_tasks_do_not_prevent_eviction`.
  - Specifically covers: pending service binding requests; pending calls to another DO via RPC or `fetch()`; `this.ctx.container.monitor()`; promises passed to `ctx.waitUntil()`; pending `setTimeout`/`setInterval`. Outbound `fetch()`, TCP sockets, and outbound WebSockets already had protection.
- **Interpretation for SSH:** The docs have a nuanced tension:
  - While the Worker keeps a live connection/RPC to the DO (the Worker's `connect()` handler holds a pending `stub.connect()` pipe for the session), the DO has a **connected caller**, so it remains active with no hard wall-time limit (per wall-time table and changelog).
  - If the caller disconnects and the DO continues working only from pending I/O / `waitUntil` / sockets / timers, each such operation protects it for **at most 15 minutes from start**.
  - A raw TCP socket by itself only protects for 15 minutes per connection; after that standard eviction (70–140 s idle non-hibernateable) applies unless another operation refreshes the window.
  - Note: the lifecycle page's blanket "each operation up to 15 minutes" wording could also be read as capping pending RPC/`connect()` calls; the wall-time table and 2026-10-01 changelog are more specific about the connected-client case. Treat 15 min as the safe bound unless a live caller is held open, and still design for eviction.
- **Profiling** an active DO prevents eviction (does not prevent hibernation).
- **Duration charges:** incurred only when actively running in-memory or idle in-memory non-hibernateable. Idle hibernateable objects are not billed for duration even before hibernation. While an operation prevents eviction, duration charges continue.

### 4.3 Shutdown behavior and code updates
From https://developers.cloudflare.com/durable-objects/concepts/durable-object-lifecycle/#shutdown-behavior

DOs occasionally shut down and restart (constructor reruns) due to:
- Worker code updates (`immediate` strategy, or `deferred` reaching `max_delay`)
- Lack of requests following state transitions
- Cloudflare updates to the Workers runtime system
- Workers runtime decisions on where to host objects

In-flight handling on shutdown:
- **HTTP & RPC requests:** allowed to finish **only if they do not access DO storage**. If a request attempts to access storage, it is **stopped immediately** and returns an error (to maintain global uniqueness). During runtime system updates, in-flight requests have **up to 30 seconds** to complete.
- **WebSocket connections:** terminated automatically on DO shutdown so the new instance can take over.
- **Other invocations (email, cron):** treated similarly to HTTP requests.
- **No shutdown hooks / lifecycle callbacks are provided.** Write state incrementally (storage writes are fast/synchronous) so the object can resume from any point.
- **Code updates:** deploying a new Worker version completes immediately; a `deferred` strategy lets an active DO hibernate before adopting new code (best effort, up to `max_delay`, can reset earlier). `immediate` applies right away. A forced code update disconnects WebSockets attached to the running instance. Hibernation-API WebSockets stay connected when a DO adopts new code **after hibernating**; Web Standard API prevents hibernation so its connections are disconnected when code updates apply.
- **Hibernated objects** may be moved to inactive by runtime decision, restarting lifecycle.

### 4.4 DO limits
URL: https://developers.cloudflare.com/durable-objects/platform/limits/

SQLite-backed DOs (Paid/Free unless noted):
| Feature | Limit |
| --- | --- |
| Objects | Unlimited |
| DO classes per account | 500 Paid / 100 Free |
| Storage per account | Unlimited Paid / 5 GB Free |
| Storage per DO | **10 GB** Paid (Free 1 GB per FAQ) |
| Key + value size | 8 MB combined |
| WebSocket message size | **32 MiB** (received only) |
| CPU per request | **30 s default**, configurable to **5 min** via `limits.cpu_ms` (300000) |
| Simultaneous outgoing connections/request | **6** |
| Outbound HTTP request body | 100 MiB default (413 if exceeded) |
| Requests/sec per DO | soft **1,000 req/s**; single-threaded; overloaded error if queue overflows |

- CPU per DO invocation: each incoming HTTP request or **WebSocket message** resets remaining available CPU time to 30 s. Consuming >30 s compute between incoming network requests increases chance of eviction/reset. (Docs specifically mention HTTP requests and WebSocket messages; raw TCP stream chunks are not explicitly listed as resetting the CPU timer.)
- DOs are single-threaded; many DOs scale horizontally.
- Free plan: SQLite-backed DOs only; 100,000 requests/day, 13,000 GB-s/day.
- Paid: 1M requests/month included + $0.15/million; 400,000 GB-s/month included + $12.50/million GB-s.
  - Each **RPC session** (each method call on a DO stub) is one billed request. A `connect()` call is such an RPC method call. Subsequent calls on a returned `RpcTarget` stub share the session.
  - A request creates a WebSocket; outgoing WS messages free; incoming WS messages billed at **20:1** ratio for compute requests; protocol pings free.
  - `state.setWebSocketAutoResponse()` auto-responses don't incur wall time/duration.
  - Duration billed at 128 MB allocation regardless of actual usage. Example: one always-on DO = 0.128 GB × 86,400 s/day = 11,059.2 GB-s/day ≈ 331,776 GB-s/30 days (within 400k included); ~$4.15/month if beyond included; 1 hour = 460.8 GB-s ≈ $0.00576.

---

## 5. Durable Object RPC and `connect()` for sessions

URLs:
- https://developers.cloudflare.com/workers/runtime-apis/rpc/
- https://developers.cloudflare.com/workers/runtime-apis/rpc/lifecycle/
- https://developers.cloudflare.com/workers/runtime-apis/rpc/reserved-methods/
- https://developers.cloudflare.com/durable-objects/api/stub/
- https://developers.cloudflare.com/durable-objects/api/base/

- RPC requires compatibility date **2024-04-03+** (or `rpc` flag).
- Nearly all Structured Cloneable types, plus functions, `RpcTarget` subclasses, `ReadableStream`/`WritableStream`, `Request`/`Response`, RPC stubs, `AbortSignal` (with flag). Byte-oriented streams only for streams; ownership transfers; flow control applies; supports >32 MiB via streaming.
- **Max serialized RPC value: 32 MiB.**
- **RPC lifecycle / execution context:**
  - Caller execution context ends when handler is done / HTTP response sent / client disconnects; extended by `ctx.waitUntil()`.
  - Callee Worker execution context begins when RPC method invoked; ends when RPC returns unless stubs passed (then extended until stubs disposed and calls returned). If client disconnects, server execution context is canceled immediately.
  - **A Durable Object's method still runs to completion when its call is canceled** (pending I/O belongs to the object, not the call). Use `AbortSignal` if the DO should stop.
  - Disposing a pending RPC call (with `rpc_dispose_cancels_call` flag) cancels the call and rejects caller with `AbortError`; stateless callee's pending I/O canceled; DO still runs to completion.
  - `AbortSignal` passed over RPC: aborts when sender aborts; does not abort when sender's execution context ends/disconnects (dispose call to cancel); holding a signal does not keep execution context open.
  - Stubs auto-disposed at end of event handler/execution context; stubs received as params auto-disposed when call returns unless `dup()`.
  - Forwarding RPC stubs between Workers only lasts until end of execution contexts; cannot persist proxy connection.
- **`connect()` as reserved RPC method** opens a raw TCP socket to a `WorkerEntrypoint` or `DurableObject` and invokes its `connect()` handler. `DurableObjectStub.connect(address, options?)` returns a `Socket`.
- **Socket over RPC:** TCP `Socket` can be transferred over RPC/service bindings (per connect handler compare table). UDP cannot.
- Smart Placement is ignored when making RPC calls (callee runs locally on same machine as caller when using service binding? Actually RPC ignores Smart Placement). DO placement determined by ID; not guaranteed same location as Worker/Container.

---

## 6. WebSocket hibernation

URLs:
- https://developers.cloudflare.com/durable-objects/best-practices/websockets/
- https://developers.cloudflare.com/workers/runtime-apis/websockets/

- Two APIs:
  1. **Hibernation WebSocket API** (recommended): `ctx.acceptWebSocket(server)` + `webSocketMessage` / `webSocketClose` / `webSocketError` handlers.
  2. **Web Standard WebSocket API**: `server.accept()` + `addEventListener`.
- Hibernation benefits: clients remain connected while DO not in memory; billable duration does not accrue during hibernation; DO wakes automatically on message.
- On wake, `constructor()` runs again; in-memory state reset. Persist per-connection state with `serializeAttachment()` / `deserializeAttachment()` (**max serialized size 16,384 bytes**), or storage for larger.
- **Automatic ping/pong:** runtime auto-responds to WebSocket protocol pings; does not interrupt hibernation; `webSocketMessage` not called for control frames.
- **Batching:** each WS message incurs context-switch overhead; batch 10–100 logical messages per frame or every 50–100 ms to reduce overhead. Many small messages can overwhelm a single DO.
- **Hibernation only when DO acts as WebSocket server.** Outgoing WebSockets do not hibernate; an open outbound WebSocket prevents eviction for up to 15 min (connection may remain open after; new I/O can extend DO memory).
- Events such as alarms, incoming requests, and scheduled callbacks (`setTimeout`/`setInterval`) prevent hibernation.
- **Standard API prevents hibernation** and incurs duration for the entire time the WebSocket is connected (pricing footnote: calling `accept()` on a WS incurs duration charges for the entire connection). Use Hibernation API to avoid this.
- WebSocket connections are terminated on DO shutdown; forced code update disconnects attached WebSockets; Hibernation-API WS survive deferred code update if DO hibernated first.
- WebSocket message size 32 MiB received.
- **For SSH over WebSocket:** hibernation could keep an idle session's DO out of memory and reduce cost, but the SSH session is a raw full-duplex byte stream; you'd need to frame it over WS, handle 32 MiB frames, wake DO per message (CPU timer resets per message), and persist state in attachments/storage. Raw TCP `connect()` sessions cannot hibernate at all and incur duration while the DO stays active.

---

## 7. Can a Durable Object serve an interactive SSH session for hours?

### 7.1 What bounds a long-lived SSH session
1. **Worker `connect()` handler:** no hard wall-time limit while TCP connection open. Handler promise must stay pending; if it settles, socket closes. Runtime update grace period up to **20 minutes** for existing Workers connections; crashes/shutdowns can cut earlier.
2. **Spectrum edge:** public beta; no published numeric TCP idle timeout, but ETIMEDOUT statuses (445/497) exist; keepalives recommended. Spectrum app availability/entitlements constrain deployment (Pro/Business one TCP Worker-origin app per zone; Enterprise add-on for TLS termination, ALPN, etc.).
3. **DO eviction:**
   - Open TCP socket keeps DO alive up to **15 minutes per connection**, then standard eviction resumes (70–140 s idle non-hibernateable) unless another operation starts.
   - Pending I/O/RPC/`waitUntil`/timers each protect up to **15 minutes from start**; starting another operation later extends memory time.
   - While a **caller stays connected** to the DO (live RPC/`connect()` call), the DO remains active with **no hard wall-time limit** per wall-time table and 2026-10-01 changelog. This is the viable mechanism for hours-long sessions: Worker `connect()` holds `stub.connect()` open and pipes the socket for the whole session.
   - However, lifecycle page's blanket 15-min per-operation wording is a risk; plan for possible eviction and refresh with periodic operations if possible.
4. **DO shutdowns:**
   - Runtime system updates: in-flight requests up to **30 seconds** to finish; storage access stops immediately.
   - Code updates: `immediate` resets immediately; `deferred` best-effort up to `max_delay`; forced update disconnects WebSockets; raw TCP `connect()` handlers not explicitly guaranteed to survive.
   - Host placement decisions, lack of requests, crashes.
   - No shutdown hooks; state must be persisted incrementally.
5. **CPU:** 30 s default / 5 min max active CPU per invocation; waiting on I/O/sockets doesn't count. Each incoming HTTP request or WS message resets CPU budget; raw TCP data not explicitly listed. An SSH session is mostly idle I/O, so CPU is rarely the bound unless doing heavy crypto/processing in JS.
6. **Memory:** 128 MB per isolate; shared by DOs in same isolate. Streaming/piping keeps memory low; avoid buffering whole streams.
7. **No hibernation for raw TCP:** DO with open TCP connection/session cannot hibernate; duration charges accrue for the whole active session.
8. **Client/network:** mobile/NAT timeouts, Spectrum ETIMEDOUT, broken pipes. Need reconnect logic.

### 7.2 Practical verdict
- **Yes, a DO can serve an interactive SSH session for hours** if:
  - The Worker `connect()` handler keeps a live `DurableObjectStub.connect()` call open for the entire session and pipes both directions (keeping the DO's connected-caller status).
  - The DO session state is resilient to eviction/restart (persist incrementally; no shutdown hooks).
  - The client auto-reconnects and resumes (e.g., tmux/screen/mosh-like on backend or session resumability).
  - SSH keepalives are enabled to avoid idle timeouts.
  - You accept that runtime/code updates can drop sessions (grace up to 20 min at Worker edge; DO in-flight up to 30 s on runtime update; code update policies affect DO).
- **No guarantee of indefinite single-session continuity.** The platform explicitly says DOs shut down for runtime updates, code updates, and placement decisions, and recommends designing for disconnect/reconnect.
- **Cost:** while active, DO duration at 128 MB ≈ $0.00576/hour (~$4.15/30 days) if beyond included 400k GB-s/month; one always-on DO ~331,776 GB-s/month fits within the included Paid allotment. Each RPC session/`connect()` is one billed request. Raw TCP streaming is not billed per chunk like WebSocket messages (WS incoming messages are 20:1 billed).
- **Alternative:** Worker `connect()` → DO `connect()` → Container TCP port (e.g., run `sshd` in a Container). Container lifecycle has its own inactivity timeout (`setInactivityTimeout()`), cold starts, and shutdown behavior; DO still mediates. Container placement not guaranteed same location as DO.

---

## 8. Caveats / gotchas checklist for an SSH-on-Workers design

- [ ] Spectrum Worker origin is **public beta**; Pro/Business non-Enterprise = one TCP Worker-origin app per zone, single port, no TLS termination, no advanced options.
- [ ] For SSH, use a **TCP** Spectrum application on port 22 (or chosen port) with `traffic_type: "worker"`, `origin_worker_id` = Worker tag. Not an HTTP CONNECT.
- [ ] Cannot `startTls()` on inbound Spectrum socket; terminate TLS in the backend or use Spectrum Enterprise `tls: "flexible"` (requires advanced/custom cert; Universal SSL unsupported; ALPN Enterprise-only).
- [ ] Worker `connect()` handler must keep promise pending; otherwise inbound socket closes.
- [ ] Use `allowHalfOpen: true` on outbound/proxy sockets to preserve TCP half-close semantics.
- [ ] Create TCP sockets inside handlers, not global scope.
- [ ] Outbound TCP to Cloudflare IPs/localhost/private blocked; port 25 blocked; no TCP loop to self.
- [ ] Max 6 connections waiting for response headers per invocation; each open TCP socket counts toward max open connections.
- [ ] Runtime updates give existing Worker connections up to 20 min; crashes/resource pressure can interrupt earlier. Client must reconnect.
- [ ] DO raw TCP session cannot hibernate; DO incurs duration while active/non-hibernateable.
- [ ] Open TCP socket in DO only prevents eviction for **15 min per connection**; pending RPC/`waitUntil`/timers/fetch each 15 min from start; starting new ops extends.
- [ ] Keep a live Worker→DO `connect()`/RPC call for the whole session to leverage "no hard limit while caller stays connected"; still design for eviction/shutdown.
- [ ] DO shutdown on runtime updates: in-flight requests up to 30 s, but **storage access stops immediately**; avoid storage in long-lived handlers or persist before/around it. No shutdown hooks.
- [ ] Code update strategy (`immediate` vs `deferred`/`max_delay`) affects DO resets; forced updates disconnect WebSockets.
- [ ] DO CPU: 30 s default per invocation (5 min max via `limits.cpu_ms`); each HTTP request / WS message resets CPU budget; raw TCP chunks not explicitly listed. Avoid heavy JS per byte.
- [ ] Memory 128 MB per isolate; stream/pipeline, don't buffer.
- [ ] No numeric TCP idle timeout published; Spectrum ETIMEDOUT codes 445/497; enable SSH keepalives and reconnect.
- [ ] DO single-threaded, soft 1,000 req/s; one DO per SSH session is natural; many sessions need many DOs.
- [ ] DO storage: 10 GB per SQLite DO; 8 MB key+value; 32 MiB WS message; RPC serialized limit 32 MiB (stream for larger).
- [ ] Spectrum IPv4 hostname quota: 10 unique IPv4 hostnames per account.
- [ ] Spectrum TCP/UDP apps: WAF custom rules unsupported; IP Access Rules only (and `ip_firewall` Enterprise-only per settings-by-plan).
- [ ] Workers usage billed separately from Spectrum subscription.
- [ ] Free plan DOs: SQLite only; 100k req/day; 13k GB-s/day; Workers Free 100k req/day.
- [ ] Billing for DO duration is 128 MB allocation regardless of actual use; WebSocket incoming messages 20:1 billing; outgoing WS free; RPC session = one request.

---

## 9. Source URLs (all fetched)

Workers / TCP / connect:
- https://developers.cloudflare.com/workers/runtime-apis/tcp-sockets/
- https://developers.cloudflare.com/workers/runtime-apis/handlers/connect/
- https://developers.cloudflare.com/workers/platform/limits/
- https://developers.cloudflare.com/workers/runtime-apis/websockets/
- https://developers.cloudflare.com/workers/runtime-apis/rpc/
- https://developers.cloudflare.com/workers/runtime-apis/rpc/lifecycle/
- https://developers.cloudflare.com/workers/runtime-apis/rpc/reserved-methods/

Durable Objects:
- https://developers.cloudflare.com/durable-objects/concepts/durable-object-lifecycle/
- https://developers.cloudflare.com/durable-objects/platform/limits/
- https://developers.cloudflare.com/durable-objects/platform/pricing/
- https://developers.cloudflare.com/durable-objects/best-practices/websockets/
- https://developers.cloudflare.com/durable-objects/api/stub/
- https://developers.cloudflare.com/durable-objects/api/base/
- https://developers.cloudflare.com/durable-objects/best-practices/create-durable-object-stubs-and-send-requests/
- https://developers.cloudflare.com/changelog/post/2026-10-01-pending-io-keep-alive/

Spectrum:
- https://developers.cloudflare.com/spectrum/how-to/route-traffic-to-a-worker/
- https://developers.cloudflare.com/spectrum/reference/configuration-options/
- https://developers.cloudflare.com/spectrum/protocols-per-plan/
- https://developers.cloudflare.com/spectrum/reference/limitations/
- https://developers.cloudflare.com/spectrum/reference/settings-by-plan/
- https://developers.cloudflare.com/spectrum/get-started/
- https://developers.cloudflare.com/spectrum/reference/logs/
- https://developers.cloudflare.com/spectrum/reference/troubleshooting/
- https://developers.cloudflare.com/spectrum/about/ftp/ (SFTP/SSH port 22 note)

Containers (alternative / end-to-end socket-to-DO pattern):
- https://developers.cloudflare.com/containers/concepts/architecture/
- https://developers.cloudflare.com/containers/examples/bidirectional-grpc/

Docs search endpoint used for discovery: `https://developers.cloudflare.com/.well-known/search?q=...`
