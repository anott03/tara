# Computerplease source deep-dive: long-lived SSH connection path

Repo: `/home/exedev/workspace/tara/.artifacts/computerplease`
Commit: `05175e174fcac9eff5e8e2e54a477da9579b3cc6` ("Add SQLite swap, kernel-slot lease, and unkernel leak patch")

Architecture at a glance (README.md:17-31):
```
Spectrum TCP :22
  -> Worker (SSH gateway, Go compiled to wasm)
    -> Durable Object (unkernel + kwemu, Alpine)
      -> SQLite (persistent disk)
```

The Worker is stateless: every SSH connection instantiates a fresh Go/WASM
SSH server inside the `serve()` request, and forwards the authenticated
session to a Durable Object keyed by the SSH key fingerprint. The DO owns the
guest kernel, the persistent ext4 disk, swap, the program volume cache, and
the guest process behind a `GuestSession` RPC capability.

---

## 1. Inbound TCP -> Worker `connect()` -> long-lived handler

### 1.1 Entry points

- **Spectrum TCP (production)**: `wrangler.jsonc:80-85` declares
  `"connect": [{ "protocol": "tcp", "port": 2222 }]` (the port is only the
  local listener; in production Spectrum forwards edge port 22 to the Worker,
  README.md:130-134). Workers exposes raw TCP via the `connect()` handler in
  `src/index.ts:27-30`:
  ```ts
  async connect(socket: Socket, env: Env) {
      const { remoteAddress } = await socket.opened;
      await serve(socket, env, sourceIP(remoteAddress));
  }
  ```
  `await serve(...)` keeps the `connect()` invocation alive for the entire
  SSH connection (up to the 1 h lifetime cap). The socket object itself is a
  `Socket` exposing `readable`/`writable` streams and `close()`.
- **WebSocket fallback**: `src/index.ts:36-40`. `GET /ws` with
  `Upgrade: websocket` creates a `WebSocketPair`, accepts the client side
  with status 101, and runs `ctx.waitUntil(serve(websocketWire(pair[1]), ...))`.
  `websocketWire()` (`src/gateway.ts:143-176`) adapts a server WebSocket to
  the same `Wire` interface: binary frames into a `ReadableStream`, output
  `WritableStream` sends binary frames. Client used for local dev:
  `scripts/ssh-proxy.mjs` (OpenSSH `ProxyCommand=node scripts/ssh-proxy.mjs
  ws://127.0.0.1:8799/ws`, see `scripts/verify-tenants.py:28-38`).
- **Source IP** for admission quota: `sourceIP()` (`src/gateway.ts:33-40`)
  normalizes `remoteAddress` (`ip:port`, `[v6]:port`, bare IP) via
  `node:net`'s `isIP`; falls back to `"unknown"`. For `/ws`, uses
  `CF-Connecting-IP`.

### 1.2 `serve()`: lifecycle of one SSH transport

`src/gateway.ts:42-141`. This function *is* the long-lived request.

1. **Transport cap / misconfig** (line 43): if `transports.size >= 4` or
   `env.GATEWAY_HOST_KEY` is unset, close the wire immediately and return.
   Note this is per Worker isolate (global `transports` Map at line 15,
   exported as `globalThis.sshTransports` so Go can look it up).
2. Allocates `id = crypto.randomUUID()` (line 44), gets a reader/writer on
   the wire (lines 45-46), constructs a Go WASM runtime object
   `new Go()` with `go.argv = ["ssh", id]` (lines 47-48).
3. Starts **two timers** (lines 51-52):
   - `deadline = setTimeout(stop, 15_000)` — pre-auth deadline.
   - `lifetime = setTimeout(stop, 3600_000)` — absolute 1 h connection cap.
   - `refreshIdleTimeout()` (lines 53-56) resets `deadline` to 15 minutes;
     called when a session opens (line 101) and on every `stdin` write
     (line 105).
   - `stop()` (lines 57-62) is idempotent: cancels `raw` reader and closes
     the wire. It does **not** directly stop the Go WASM; closing the wire
     causes Go's `call()` RPCs to fail ("worker I/O closed"), which makes the
     Go SSH server unwind and `go.run()` resolve.
4. Builds the `methods` table (lines 63-111) exposed to Go via the
   `transports.set(id, { hostKey, invoke })` registration (lines 112-124).
   Go calls `invoke(op, args, reply)`; JS dispatches to `methods[op]` on a
   microtask and calls `reply(ok, value|message)`. Errors on `op === "start"`
   are mapped through `publicErrors` (lines 7-13) or a generic message;
   other ops get `null` message. If Go has exited (`go.exited`) the reply is
   suppressed.
   - `read` (line 64): `boundedRead` over the wire reader (lines 19-27 keeps a
     tail so a smaller Go buffer never drops bytes; empty chunk -> `null` ->
     Go sees `io.EOF`).
   - `write` (line 65): writes bytes to the wire writer.
   - `authenticated` (lines 66-69): called after SSH public-key auth succeeds;
     resets `deadline` to 30 s ("signed in, but no session requested").
   - `start(...)` (lines 70-101): the critical admission + VM open path:
     - `env.ADMISSION.getByName("demo").admit(fingerprint, source)` (line 71);
       rejection throws `"Admission denied"` unless `stopped`.
     - resets `deadline` to 120 s for first-boot release preparation
       (lines 73-74).
     - `vm = env.VM.get(env.VM.idFromName(fingerprint))` (line 75) — DO
       identity is the SHA256 fingerprint of the client public key.
     - If `vm.fillPrograms()` returns > 0 (new tenant needed to cache the
       133 MB Codex program volume), calls `vm.restart()` to `ctx.abort` the
       DO (fresh isolate) and re-fetches the stub (lines 76-80). Comment:
       filling SQLite leaves the isolate near the 128 MB memory limit.
     - `vm.open({kind, command, pty, term, cols, rows})` (lines 81-83).
     - On error, unless `stopped` or the message is a public error, retries
       **once** on a freshly obtained stub (lines 84-95). Comment: a stopped
       kernel leaks wasm memory in the isolate; the 4th boot in one isolate
       hit the 128 MB limit; retry boots in a fresh isolate.
     - If the client disconnected while `open` was pending (`stopped`),
       closes + disposes the opened session and throws `"Disconnected"`
       (lines 96-99).
     - Stores `session = opened` and arms the 15-minute idle deadline
       (lines 100-101).
   - `stdout` / `stderr` (lines 103-104): `session.read(1)` / `session.read(2)`
     wrapped in `boundedRead`.
   - `stdin` (line 105): refreshes idle deadline, calls `session.write(data)`.
   - `eof` (line 106): `session.eof()`.
   - `resize` (line 107): `session.resize(cols, rows)`.
   - `status` (line 108): `session.status()` (exit code).
5. Instantiates `ssh.wasm` (built by `scripts/prepare.py:32-38` from
   `gateway/main.go`) with Go's import object and `await go.run(instance)`
   (lines 125-126). This await is what holds the request open for the whole
   connection; Go's event loop yields via `call()` JS callbacks.
6. **Cleanup `finally`** (lines 127-140): removes the transport from the map,
   clears both timers, marks `stopped`, closes and disposes the
   `GuestSession` if one exists, then `Promise.allSettled([raw.cancel(),
   output.close()])` and `wire.close()`.

### 1.3 Wire limits (WebSocket path)

`websocketWire()` (`src/gateway.ts:143-176`):
- `binaryType = "arraybuffer"`, `server.accept()`.
- Input limit 1 MiB (`limit = 1024 * 1024`): incoming message must be an
  `ArrayBuffer` and `byteLength <= controller.desiredSize` (backpressure),
  else closes with code `1009` "SSH input limit" (lines 155-158).
- `ReadableStream` highWaterMark 1 MiB (line 165).
- Output: spins every 10 ms while `server.bufferedAmount > 1 MiB` before
  `server.send` (lines 168-171).
- TCP `Socket` path has no explicit byte cap beyond runtime backpressure
  (`boundedRead` respects Go's requested length).

---

## 2. Go/WASM SSH termination and stream/RPC bridge

`gateway/main.go` (build tag `js && wasm`, package main). Compiled by
`scripts/prepare.py:32-38` with `GOOS=js GOARCH=wasm go build -trimpath
-ldflags="-s -w" -o .local/build/ssh.wasm`; `wasm_exec.js` copied from
GOROOT (line 39-40). Loaded in `src/gateway.ts:1-2` via
`import "../.local/build/wasm_exec.js"` and
`import sshModule from "../.local/build/ssh.wasm"`. `wrangler.jsonc:55-63`
treats `**/*.wasm` as `CompiledWasm`.

### 2.1 Bridge protocol (JS <-> Go)

- JS registers `globalThis.sshTransports` Map (`src/gateway.ts:14-15`);
  Go looks up its transport by `os.Args[1]` (`gateway/main.go:174`) and
  reads the base64-decoded host private key from `bridge.Get("hostKey")`
  (line 175).
- `call(op, args...)` (`gateway/main.go:22-35`) is a synchronous-looking
  Go wrapper around an async JS call: it creates a buffered channel, a
  `js.FuncOf` callback, invokes `bridge.invoke(op, args, callback)`, and
  blocks on `<-result`. The JS side resolves the Promise on a microtask and
  calls `reply(ok, value)` (`src/gateway.ts:112-124`). If `ok` is false and
  the value is a string, returns an error with that message; otherwise
  `"worker I/O closed"`. This is how Go yields to the JS event loop while
  Worker I/O is pending.
- `reader`/`writer` types (`gateway/main.go:39-67`): implement `io.Reader`
  and `io.Writer` by calling `read`/`write` over the bridge; zero-length
  reads return immediately; zero-length JS result -> `io.EOF`. Writes copy
  bytes into a fresh `Uint8Array` with `js.CopyBytesToJS`.
- `transport` (lines 69-84): implements `net.Conn` over `reader`/`writer`.
  `Close()` is a no-op — the Worker closes both streams in its `finally`.
  `LocalAddr`/`RemoteAddr` are synthetic `"gateway"`/`"client"`.
  **All `SetDeadline`/`SetReadDeadline`/`SetWriteDeadline` are no-ops**
  (lines 79-82); the Worker owns handshake, inactivity and absolute
  deadlines via the timers in `serve()`.

### 2.2 SSH server config

`gateway/main.go:173-224`:
- Host key parsed with `ssh.ParsePrivateKey` from the Worker secret
  (`GATEWAY_HOST_KEY`, base64 of an ed25519 private key; README.md:106-111).
  Parse failure silently returns (connection closes).
- `ssh.ServerConfig`:
  - `MaxAuthTries: 4` (line 180)
  - `ServerVersion: "SSH-2.0-Unkernel"` (line 180)
  - `PublicKeyAuthAlgorithms: ssh.SupportedAlgorithms().PublicKeyAuths`
  - `PublicKeyCallback` (lines 182-188): rejects SSH certificates
    (`*ssh.Certificate` -> `"use a plain public key"`), otherwise stores
    `ssh.FingerprintSHA256(key)` in `Permissions.Extensions["fingerprint"]`.
    This runs on the auth probe, but the fingerprint is only trusted after
    `ssh.NewServerConn` returns, which means the client proved possession of
    the private key (comment lines 195-197).
- `ssh.NewServerConn(transport{reader("read"), writer("write")}, config)`
  (line 190) performs the SSH handshake and authentication over the bridge.
  Any error returns (closing the connection).
- After handshake: extracts fingerprint, calls `call("authenticated")`
  (line 198; failure returns), starts `ssh.DiscardRequests(requests)` for
  global requests (line 201).

### 2.3 Channel handling: one session per connection

`gateway/main.go:202-224`:
- Loop over incoming channels. If a channel was already used (`used`) or its
  type is not `"session"`, reject with `ssh.Prohibited` "one shell or exec
  session per connection" (lines 210-214).
- Otherwise `incoming.Accept()`, mark `used = true`, and spawn
  `session(ch, reqs, fingerprint)`; when that returns, `close(finished)` and
  `main` returns (closing the SSH connection).

`session()` (`gateway/main.go:88-171`):
- Reads channel requests in a select loop until the session finishes.
- **`pty-req`** (lines 104-124): only before `started` and if no PTY yet.
  Unmarshals `{Term, Cols, Rows, Width, Height, Modes}`; rejects if
  `len(Term) > 64`. Zero Cols/Rows default to 80x24 (OpenSSH from a pipe).
  `window.valid()` (line 86) requires Cols/Rows > 0 and <= 1000. On success
  stores `term`, `pty = true`, replies accepted.
- **`window-change`** (lines 125-133): only if `pty`; validates window; if
  `started`, calls bridge `resize(cols, rows)`. Always replies accepted when
  valid.
- **`shell` / `exec`** (lines 134-152):
  - `shell`: payload must be empty. `exec`: unmarshals `{Command}`; requires
    `len(Command) <= 32768` and no NUL byte.
  - Only once (`!started`) and if valid: calls
    `call("start", fingerprint, req.Type, cmd.Command, pty, term, cols, rows)`
    (line 141). On error: replies `true` to the channel request, writes the
    error message to `ch.Stderr()` with `\r\n`, sends `exit-status` **75**
    (EX_TEMPFAIL; lines 143-147), and returns. This is how "Admission
    denied", "Demo kernel busy", "Machine session limit reached", etc. reach
    the SSH client as exit 75 (`scripts/verify-tenants.py:58-60` expects
    returncode 75 and the public message).
  - On success: sets `started`, replies accepted, then starts a goroutine
    (lines 150-164):
    - `go io.Copy(writer("stdin"), ch); call("eof")` — copies channel input
      to the guest stdin, then signals EOF. (PTY has no separate stdin pipe;
      Ctrl-D is the terminal's job — see `GuestSession.eof` comment.)
    - `go io.Copy(ch.Stderr(), reader("stderr")); close(stderr)`.
    - main goroutine `io.Copy(ch, reader("stdout"))` — copies guest stdout
      to the SSH channel until EOF.
    - waits for stderr copy to finish, then `call("status")` for the exit
      code (defaults to **255** if status call fails), sends `exit-status`,
      and `ch.CloseWrite()`. The outer `defer ch.Close()` runs on return.
- Unknown requests get `req.Reply(accepted=false, nil)` (line 170).

### 2.4 Host commands (RPC into the DO, separate from SSH)

`src/host/bridge.ts` + `src/host/agent.ts`: guest commands like `agent` are
not inside the VM's 64 MB; unkernel links `/run/kw/bin/NAME` to `kwbox`,
which forwards argv/cwd/uid/stdin/stdout over vsock port 1020 to a JS
handler. Because Worker I/O (`fetch`, RPC, AI) cannot start from the kernel's
vsock path, `HostBridge.#invoke()` (bridge.ts:66-89) registers a job token in
a module Map, then starts a **self-RPC** `VM.runHostJob(token)` via
`ctx.waitUntil` (lines 79-86). `GuestSession.read()`'s pump (`tenant.ts:322-343`)
calls `host.pump()`/`needed()` to launch those self-RPCs while a terminal is
open. `VM.runHostJob` (`tenant.ts:470`) runs the job (`bridge.ts:40-45`).
`agent.ts` limits: 30 prompts/hour, 150/day per tenant (lines 23-24, 100-107),
`MAX_TURNS = 16` (line 25), tool output 12 KB clipped (lines 26, 36-40),
default tool timeout 60 s / max 300 s (lines 28-29, 195-197), spawn connect
timeout 10 s with one retry and `kernel.wake()` nudge (lines 182-193),
single concurrent run per tenant (`#busy`, lines 87-89), input read cap
64 KB (line 344), write/edit content cap 1 MB (lines 276-277, 291).

---

## 3. `GuestSession` RPC and what keeps the DO alive

### 3.1 DO routing and admission

- `VM` DO id is `idFromName(fingerprint)` where fingerprint is
  `SHA256:<base64>` of the client SSH key (`src/gateway.ts:75`, `tenant.ts`
  class `VM` at line 379). A different key => different DO => different
  machine/disk.
- Before opening, `start` calls the singleton `Admission` DO
  `getByName("demo")` (`src/gateway.ts:71`). `src/admission.ts`:
  - `TOTAL_CAP = 500` machines (line 3), `PER_IP_PER_HOUR = 4` new keys per
    source IP per rolling hour (line 4).
  - `admit(fingerprint, source)` (lines 12-20): creates `machines(key TEXT
    PRIMARY KEY, source TEXT, created INTEGER)` if needed. Existing key =>
    `true` (reconnects consume no quota). Otherwise rejects if total >= 500
    (line 16) or count for same source with `created > now - 3600_000` >= 4
    (line 18); else inserts and returns `true`.
  - `remove(fingerprint)` (lines 22-27) used by admin wipe; `status()`
    (lines 29-34) for `GET /admin/tenants`.
  - No TTL/cleanup on `machines` rows; entries persist forever unless
    admin-deleted. (Rows count toward the 500 cap; hourly window is a query
    filter, not a deletion.)

### 3.2 `GuestSession` capability (RpcTarget)

`src/tenant.ts:302-373`. Created by `VM.open()` and returned as an RPC stub
to the Worker (`session` in `gateway.ts`). `extends RpcTarget`, so only
methods are callable across the Worker->DO boundary; fields are private.

Constructor (lines 309-320) takes `child: Pty | Subprocess` plus optional
`motd`, `release` callback, DO state, and WeakMap-looked-up `ProgramVolume`,
`GuestNetwork`, `HostBridge`.
- If `"stdin" in child` (non-PTY Subprocess): gets `child.stdin` writer,
  `child.stdout` reader, `child.stderr` reader.
- Else (PTY): gets `child.output` reader; if `motd` (i.e. `kind === "shell"`),
  sets `#banner` to the welcome text (lines 25-28, 313-317).

Methods:
- `read(fd)` (lines 322-343): fd 1 returns banner once if set. Picks stdout
  or stderr reader; `null` if no stderr (PTY). Caches the in-flight
  `reader.read()` per fd in `#pending[fd]` so concurrent stdout/stderr calls
  share it. While waiting, races the pending read against `needed()` of
  `programs`, `net`, `host`; whenever a pump needs attention, runs
  `pump()` on each and loops. This is the engine that keeps guest I/O and
  host commands progressing while a session is open.
- `write(bytes)` (lines 345-348): updates `lastInput = Date.now()` (idle
  clock), writes to stdin writer or `pty.write`.
- `eof()` (lines 350-352): closes stdin writer if present; PTY does nothing.
- `resize(cols, rows)` (lines 354-355): if child supports `resize`.
- `status()` (lines 357-359): awaits `child.ended`; exit code, or
  `128 + signal`, or 255.
- `close()` (lines 361-367): idempotent via `#closed`. Calls
  `this.child.close()` (initiates vsock hangup synchronously), then
  `await this.release()` (removes session from VM set and triggers
  `#stopIfEmpty`), then awaits the hangup.
- `[Symbol.dispose]()` (lines 369-372): `this.ctx.waitUntil(this.close())` —
  the runtime disposes the capability even on abrupt client loss, so the DO
  cleans up without needing a final RPC.

### 3.3 What keeps the DO alive

Multiple independent mechanisms, important for "long-lived":

1. **The `serve()` request itself** (Worker side) is an open `connect()`/
   WebSocket request with `go.run()` pending; it continuously makes RPC calls
   (`read`/`write`/`stdout`/`stderr`/`stdin`/`status`) to the `GuestSession`
   stub. Each RPC is a live request into the VM DO. While the guest is
   producing output or the client is typing, there is a request in flight.
2. **`GuestSession.read()` long-poll**: Go's `io.Copy(ch, reader("stdout"))`
   calls bridge `read("stdout")` -> JS `session.read(1)` which awaits
   `reader.read()` indefinitely. That keeps an in-flight RPC open for the
   session lifetime, and its pump loop keeps `ProgramVolume`/`GuestNetwork`/
   `HostBridge` I/O in a live request.
3. **`ctx.waitUntil` on `child.ended`** (`tenant.ts:429-431`): when a session
   opens, `this.ctx.waitUntil(child.ended.then(() => session.close(), () =>
   session.close()))` ensures the actor finishes cleanup even if the
   gateway's final RPC is lost after exit-status.
4. **The kernel-slot lease timer** (`tenant.ts:86`): `setInterval(..., 500)`
   in the owning DO context renews the slot; `startMachine` also registers
   `ctx.waitUntil(vm.exited.finally(() => releaseKernel(mine)))` (line 103).
   The timer is in the owner's own context and is cancelled if the object is
   reset.
5. **Alarm sweep** (`tenant.ts:405-406`, `471-479`): `open()` ensures an
   alarm exists (`setAlarm(Date.now() + 60_000)`); `alarm()` closes idle/
   expired sessions and re-arms every 60 s while sessions or opens exist;
   otherwise calls `#stopIfEmpty()`.
6. **Host job self-RPCs** (`host/bridge.ts:79-86`): each host command runs
   in its own `VM.runHostJob(token)` request via `ctx.waitUntil`, kept alive
   by the `GuestSession.read()` pump.

### 3.4 VM open / close / stop state machine

`src/tenant.ts:379-479`:
- Fields: `#guest?: Promise<KernelInstance>`, `#sessions: Set<GuestSession>`,
  `#opening` counter, `#stopping?: Promise<void>`.
- `open(options)` (lines 400-435):
  - Concurrency cap: `if (this.#sessions.size + this.#opening >= 2) throw
    new Error("Machine session limit reached")` (line 401) — **2 sessions
    per VM** (README limits table; `publicErrors` in gateway.ts:11).
  - `#opening++`; awaits any `#stopping` (line 404) so a new open waits for
    previous writer stop + SQLite sync.
  - Ensures alarm (lines 405).
  - Boots or reuses `#guest` via `startMachine(this.ctx, this.env)` (line
    406); on error clears `#guest`; if a follow-up `SELECT 1` fails with
    "exceeded its memory limit", calls `ctx.abort(...)` to drop the isolate
    (lines 407-418) — next gateway retry gets a fresh object.
  - Spawns `/bin/bash`: shell -> `["-l"]`; exec -> `["-c", command]` (line
    419). User `user`; env `SHELL=/bin/bash`, `CODEX_HOME=/home/user/.codex`,
    `CODEX_CA_CERTIFICATE=/etc/ssl/computerplease-ca.pem`,
    `SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt` (line 420). PTY if
    requested with `term || "xterm"`, cols, rows (lines 421-423).
  - Constructs `GuestSession(child, kind === "shell", release, ctx,
    volumes.get(vm), networks.get(vm), bridges.get(vm))` (lines 424-426).
    `release` deletes from `#sessions` and returns `#stopIfEmpty()`.
  - Adds to `#sessions`; registers `ctx.waitUntil(child.ended -> close)`
    (lines 427-431); returns session.
  - `finally`: `#opening--`, `await #stopIfEmpty()` (lines 432-435).
- `#stopIfEmpty()` (lines 437-452): no-op if opening, sessions, or no
  guest. Otherwise clears `#guest` and sets `#stopping` to an async block:
  logs swap stats, `await vm.stop()`, `SwapDisk.drop(this.ctx.storage.sql)`
  (drops swap table), `await this.ctx.storage.sync()` (make disk writes
  durable). Stored as `#stopping`, also passed to `ctx.waitUntil`, and
  awaited by the caller. `#stopping` cleared in `finally`.
- `wipe()` (lines 454-469): closes all sessions, awaits `#stopping`, clears
  `#guest`, `deleteAlarm()`, then `deleteAll()` with up to 8 attempts and
  `250 * attempt` ms backoff. Called by `DELETE /admin/tenants`
  (`src/admin.ts:29-36`), which then removes the fingerprint from Admission.
- `runHostJob(token)` (line 470): delegates to `host/bridge.ts:40-45`.

### 3.5 Kernel slot lease (per-isolate, one kernel per thread)

unkernel supports one live kernel per isolate thread; Cloudflare may colocate
several VM objects in one isolate (`tenant.ts:31-42`). Implemented at
`tenant.ts:44-108`:
- `slot?: KernelSlot { token, renewed, timer }`; `waiters: Map<symbol,
  number>` (ticket -> last poll).
- Constants line 47: `renewMs = 500`, `leaseMs = 3000`, `confirmMs = 1000`,
  `waiterStaleMs = 2000`.
- Owner renews `renewed = Date.now()` every 500 ms from a `setInterval` in
  its own request context (line 86). A runtime reset (CPU/memory) kills the
  timer and promises never settle, so plain flags would stick forever (25+
  min observed).
- `liveHead()` (lines 49-56): returns oldest waiter still polled within
  2 s; prunes stale waiters whose objects were reset mid-wait.
- `reclaimIfStale()` (lines 58-69): if slot renewed > 3 s ago, wait 1 s
  (`confirmMs`) for a live-but-busy owner's overdue timer; if still stale,
  logs `[kernel] reclaiming stale kernel slot`, clears slot + old timer.
  Deliberately does **not** call old kernel's `stop()` (measured to hang
  the reclaiming boot).
- `acquireKernel()` (lines 71-92): rejects `"Demo kernel queue full"` if
  `waiters.size >= 4` (line 73) — **queue cap 4**. Registers ticket, polls
  every 100 ms with an 8 s deadline (`Date.now() + 8_000`, line 76); on
  timeout throws `"Demo kernel busy"` (line 82). Breaks when `!slot &&
  liveHead() === ticket` (FIFO-ish fairness), creates slot, starts renew
  interval, returns. `finally` deletes ticket.
- `releaseKernel(mine)` (lines 94-97): clears timer; clears slot if same.
- `startMachine()` (lines 99-108): acquire, boot, register
  `vm.exited.finally(releaseKernel)`, release on boot error.
- Error mapping: `"Demo kernel queue full"` / `"Demo kernel busy"` are in
  `publicErrors` (`gateway.ts:9-10`) and surface as user-facing messages;
  both map to SSH exit 75 via Go (`gateway/main.go:143-147`).
- README.md:68-71 documents: lease renew 500 ms; silent >3 s -> waiter waits
  1 s then takes slot; slot busy >8 s -> cold start exits 75.

---

## 4. Timeouts, idle limits, concurrency caps, cleanup/alarms, failure paths

### 4.1 Timeouts and deadlines (Worker gateway, per connection)

All in `src/gateway.ts`:
| Phase | Value | Line |
| --- | --- | --- |
| Initial (TCP/WS open -> auth) | 15 s | 51 |
| Authenticated -> session request | 30 s | 68 |
| `start` -> admission + first boot / program fill | 120 s | 74 |
| Idle after session open (no stdin) | 15 min | 55 (reset line 101, 105) |
| Absolute connection lifetime | 1 h | 52 |
| `boundedRead` tail | keeps unconsumed bytes for next read | 19-27 |
| WS input frame / highWaterMark / output buffer | 1 MiB | 145, 165, 168 |
| WS close codes | 1000 normal, 1009 input limit | 148, 157 |

Note: the `deadline` timer only resets on session open and on `stdin`
writes; stdout activity does **not** reset idle (client must send input).
The 1 h `lifetime` timer is never refreshed. `stop()` cancels the wire,
not the timers directly; `finally` clears both.

### 4.2 DO session sweep (`src/tenant.ts`)

- `idleMs = 15 * 60_000` (line 375), `lifetimeMs = 60 * 60_000` (line 376),
  `sweepMs = 60_000` (line 377).
- `GuestSession.started = Date.now()`, `lastInput = started` (lines 305-306);
  `write()` updates `lastInput` (line 346).
- `open()` arms alarm if none: `setAlarm(Date.now() + 60_000)` (lines
  405-406).
- `alarm()` (lines 471-479): for each session, if `now - lastInput >=
  idleMs` or `now - started >= lifetimeMs`, `await session.close()`. Then if
  sessions or `#opening` remain, re-arm `now + 60_000`; else
  `#stopIfEmpty()`. So worst-case idle close latency is ~60 s after the
  15 min/1 h threshold, plus the gateway's own 15 min timer (whichever
  fires first; gateway timer closes the transport, which disposes the
  session and triggers `#stopIfEmpty`).
- Note: `alarm()` is also the only periodic DO activity; `agent.ts` comment
  (lines 11-13) explains Pi Durable's Lifecycle is avoided because it would
  take over the alarm VM uses.

### 4.3 Boot/provision timeouts and retries (`src/tenant.ts`)

- Boot acquires kernel slot (8 s max wait, queue 4, lease as above).
- `boot()` (lines 163-236):
  - Fetches `alpine.bin` from `env.ASSETS`; non-ok -> `"Missing Alpine base
    image"`.
  - Opens `DataDisk` (creates/loads `disk_meta`/`disk_pages`), marks.
  - `ProgramVolume.prepare()` fetches missing Codex chunks, 6 parallel
    (`program-disk.ts:11`, `prepare()` 52-63), 3 attempts per chunk with
    SHA-256 verification (`program-disk.ts:99-116`), `storage.sync()` after.
  - Creates `SwapDisk` if `swapMiB` (mode sqlite/zswap; default 128 MiB,
    chunk 16 pages = 64 KiB, `cap` 200,000 rows, `hardCap` 1.5x = 300,000
    rows; `memoryConfig()` lines 131-143; `wrangler.jsonc:20-25`).
    - `onCap` (lines 191-198): logs `swap-cap-exceeded ... action=swapoff`
      and `ctx.waitUntil(vm.exec("/bin/sh", ["-c", "swapoff /dev/wdd"], {
      user: "root", timeout: 60_000 }))`.
    - `onHardCap` (lines 200-208): logs `... action=stop` and
      `ctx.waitUntil(vm.stop().catch(() => {}))`; `SwapDisk.write` returns
      early after hard cap (`swap-disk.ts:103`). Comment: stopping properly
      frees the kernel slot immediately instead of waiting for the lease.
  - `createKernel({ kernel: kernelWasm, jit: false, memoryMiB: 64,
    memoryFallbackMiB: [], distro: BaseDisk(alpine), disks: [disk,
    programs.disk, (swap)], net: GuestNetwork(MITM_CA_KEY), commands:
    host.commands(hostCommands) })` (lines 209-215).
  - Provision retry loop (lines 177-235): attempts up to 3 only if the
    5,000 ms `AbortController` fired (line 219, 231); on non-abort error or
    attempt >= 3, stops VM and throws. Before retry: `await vm.stop()` then
    reopen loop (comment: workerd occasionally leaves cold guest without
    responsive kwtty). `provision()` runs one root shell script with
    `signal` and `timeout: 5500` (line 296); non-zero exit ->
    `"Persistent guest setup failed"`.
  - Provision script (lines 240-296): verifies `upper=data` in `/run/kw-base`,
    remounts `/data` sync, creates `/opt/codex`, mounts `/dev/wdc` ro ext4,
    checks codex + bwrap executables, installs `/usr/bin/codex` wrapper
    `exec /opt/codex/codex --no-daemon "$@"`, ensures `~/.codex/config.toml`
    has `cli_auth_credentials_store = "file"` and
    `daemon_auto_start = false`, writes MITM CA to
    `/etc/ssl/computerplease-ca.pem` and appends to
    `/etc/ssl/certs/ca-certificates.crt` if not present, runs `swapSetup`
    (zram/zswap/wdd swapon; non-fatal `|| echo "swap setup failed"`).
  - WeakMap registrations after provision: `swaps`, `volumes`, `networks`,
    `host.attach(vm)`, `bridges` (lines 220-230).
- `wrangler.jsonc:15` sets `limits.cpu_ms = 300000` (5 min CPU per
  invocation; README limits table). Comment: default 30 s killed pip-sized
  jobs; a guest session is one long `VM.open` invocation.
- `memoryConfig` defaults: `GUEST_MEMORY_MIB=64`, `SWAP_MIB=128`,
  `SWAP_CHUNK_PAGES=16`, `SWAP_ROW_CAP=200000`,
  `ZSWAP_POOL_PERCENT=25`, `ZRAM_MIB=48` (zram mode only). README table
  says 64 MiB guest, 128 MiB SQLite swap, 128 MiB logical disk (~101 MiB
  free at first boot).

### 4.4 Concurrency / capacity caps (all locations)

| Cap | Value | Where |
| --- | --- | --- |
| Simultaneous Worker SSH transports (per isolate) | 4 | `src/gateway.ts:43` |
| Kernel slot queue waiters (per isolate) | 4 | `src/tenant.ts:73` |
| Kernel slot wait timeout | 8 s (100 ms poll) | `src/tenant.ts:76,82-83` |
| Kernel lease renew / stale / confirm | 500 ms / 3 s / 1 s | `src/tenant.ts:47` |
| Stale waiter prune | 2 s | `src/tenant.ts:47,49-56` |
| Sessions per VM | 2 | `src/tenant.ts:401` |
| New machines total | 500 | `src/admission.ts:3,16` |
| New keys per source IP per rolling hour | 4 | `src/admission.ts:4,18` |
| SSH auth tries | 4 | `gateway/main.go:180` |
| SSH session channels per connection | 1 | `gateway/main.go:210-214` |
| exec command length | 32768 bytes, no NUL | `gateway/main.go:138` |
| pty term length / cols / rows | 64 / <=1000 / <=1000 (0 -> 80x24) | `gateway/main.go:107,86` |
| Guest egress sockets | 16 concurrent, ports 80/443 only | `src/network.ts:147-153` |
| Cloudflare-IP raw probe before fetch bridge | 400 ms | `src/network.ts:67,113` |
| fetch bridge request timeout | 20 s | `src/http-bridge.ts:179` |
| HTTP bridge body limit | 16 MiB | `src/http-bridge.ts:15` |
| agent prompts | 30/hour, 150/day per machine | `src/host/agent.ts:23-24,100-107` |
| agent tool turns | 16 | `src/host/agent.ts:25` |
| agent tool output clipped | 12 KB | `src/host/agent.ts:26` |
| agent tool command timeout | 60 s default, 300 s max | `src/host/agent.ts:28-29,195-197` |
| agent spawn connect timeout | 10 s, 1 retry | `src/host/agent.ts:188` |
| agent write/edit content | 1 MB | `src/host/agent.ts:276,291` |
| agent stdin read cap | 64 KB | `src/host/agent.ts:344` |
| swap billed rows | cap 200k -> swapoff; hard 300k -> stop | `src/tenant.ts:186-208`; `src/swap-disk.ts:60-64` |
| kernel boot/provision timeout | 5000 ms abort / exec 5500 ms, 3 attempts | `src/tenant.ts:219,296,231` |
| wipe deleteAll retries | 8, backoff 250 ms * attempt | `src/tenant.ts:460-467` |

### 4.5 Cleanup / alarm logic summary

- Gateway `stop()` (15 s / 30 s / 120 s / 15 min idle / 1 h lifetime) closes
  the wire. `serve()` `finally` disposes the `GuestSession` stub, which
  causes the DO's `[Symbol.dispose]` to `waitUntil(close())`, or if the
  transport unwinds through Go's channel close, `session.close()` runs via
  the gateway's `finally` if `session` is set.
- `GuestSession.close()` calls `child.close()` synchronously, then
  `release()` -> removes from `#sessions` -> `#stopIfEmpty()`.
- `#stopIfEmpty()` stops the kernel (`vm.stop()`), drops the swap table
  (`SwapDisk.drop`), and `storage.sync()`s the disk; guarded by `#stopping`
  so concurrent opens wait; registered with `ctx.waitUntil`.
- `alarm()` re-arms every 60 s while sessions or opens exist; once empty,
  `#stopIfEmpty()` stops the VM. The alarm remains scheduled only while
  active; after stop there is no alarm (next `open()` re-arms it).
- `wipe()` (admin) closes sessions, awaits stop, deletes alarm, `deleteAll()`.

### 4.6 Failure paths

- **Missing host key secret / >4 transports**: wire closed immediately
  (`gateway.ts:43`).
- **Host private key parse error**: Go `main` returns, connection closes
  (`main.go:175-178`).
- **SSH handshake/auth failure**: `NewServerConn` error -> return -> close
  (`main.go:190-193`). Certificate auth rejected (`main.go:183-185`).
- **Admission denied**: `start` throws `"Admission denied"`; Go replies
  `exit-status 75` + stderr message (mapped to friendly text in
  `publicErrors`, gateway.ts:8); no VM open.
- **Session limit**: `VM.open` throws `"Machine session limit reached"`
  (tenant.ts:401), public message gateway.ts:11, exit 75.
- **Kernel busy / queue full**: thrown by `acquireKernel`
  (tenant.ts:73,82), public messages gateway.ts:9-10, exit 75.
- **Boot/provision failure**: `vm.stop()` on final attempt then rethrow;
  gateway retries `open()` once on a fresh stub for non-public errors
  (gateway.ts:84-95); if still fails, Go writes
  `"Unable to start the machine. Reconnect to retry."` and exit 75.
- **Isolate memory reset**: `VM.open` catch does `SELECT 1`; if the storage
  handle errors with "exceeded its memory limit", `ctx.abort()` drops the
  object so the gateway's retry gets a fresh isolate (tenant.ts:407-418).
  The gateway comment (gateway.ts:85-90) records the 4th boot in one
  isolate hitting the 128 MB limit.
- **Program fill after restart**: `fillPrograms()` >0 -> `vm.restart()` ->
  `ctx.abort()` -> fresh stub; if restart fails it's swallowed
  (`.catch(() => {})`, gateway.ts:78), then `open` proceeds.
- **Client disconnect during `open`**: `stopped` check closes + disposes
  opened session and throws `"Disconnected"` (gateway.ts:96-99); Go may
  report an error to stderr.
- **Guest exit / client closes after exit-status**: `child.ended` handler
  closes session via `ctx.waitUntil` (tenant.ts:429-431), so cleanup is not
  dependent on the final gateway RPC.
- **Guest abruptly gone / gateway RPC lost**: `Symbol.dispose` calls
  `waitUntil(close())` (tenant.ts:369-372); `GuestSession.close()` comment
  says stopping the final VM also releases a peer that disappeared
  mid-hangup.
- **Stale kernel slot (owner isolate reset)**: lease reclaim after 3 s + 1 s
  confirm; does not call old `stop()` (tenant.ts:58-69).
- **Swap cap exceeded**: `onCap` runs `swapoff /dev/wdd` in guest (60 s
  timeout); `onHardCap` stops the VM and `SwapDisk` stops storing writes
  (`swap-disk.ts:103`).
- **Egress to reserved/private IPs**: `GuestNetwork.backendHost` returns
  null for RFC1918/link-local/etc. (`network.ts:36-52,177-180`); non-80/443
  or >16 active sockets -> refused connection with `"Demo egress limit"`
  (`network.ts:147-153`); Cloudflare IPs try raw connect for 400 ms then
  fall back to Worker TLS 1.3 MITM + `fetch()` bridge
  (`network.ts:69-134`; `http-bridge.ts`, `tls13-server.ts`, `leaf-cert.ts`).
- **Atomics.waitAsync out-of-request bug**: `src/host/wait-async.ts` drops
  results arriving outside a request so the regular timer finishes the wait
  (README.md:196-200).
- **unkernel leak patch**: `patches/unkernel+...patch` applied via
  `scripts/apply-patches.mjs` (postinstall + deploy) releases parked JSPI
  stacks when a kernel ends, so stopped guest wasm memory is collectible
  (README.md:202-204).

---

## 5. Disk persistence and what is NOT persisted

### 5.1 What IS persisted (per-VM DO SQLite, keyed by SSH fingerprint)

1. **Tenant data disk** — `DataDisk` (`src/data-disk.ts`), a sparse ext4
   block device exposed to unkernel (likely `/dev/wdb`; provision checks
   `/data` upper and mounts `/dev/wdc` as `/opt/codex`). Storage:
   - `disk_meta(id INTEGER PRIMARY KEY CHECK(id=1), version, size)` and
     `disk_pages(page INTEGER PRIMARY KEY, data BLOB CHECK(length=4096))`
     in the DO's SQLite (lines 59-75).
   - On first open (no `disk_meta` row), seeds from the gzipped
     `empty.seed` asset (`readTenantSeed`, lines 25-38, `tenantBytes = 128
     MiB`, lines 23) or kernel's `unkernel.datadisk` custom section
     (`readKernelSeed`, lines 40-47). Seed and format marker inserted in a
     single `storage.transactionSync` then `storage.sync()` (lines 70-77).
   - Reads (`#readPage`, lines 81-87) return zero-filled page if absent.
     Writes (`write`, lines 106-112) validate bounds (`RangeError` if
     offset<0 or exceeds 128 MiB), wrap the page writes in
     `storage.transactionSync`, and each page is `INSERT OR REPLACE` or
     `DELETE` if `isZeroBlock(data)` (lines 93-104). `writeZeroes`/`discard`
     range-delete pages aligned to 4096 (lines 114-124).
   - `flush()` (lines 135-139) is a logical `FlushTracker` only: comments
     (128-134) state each write is already an ordered SQLite transaction and
     the DO output gate holds replies until durable, so no `storage.sync()`
     per flush. `persistent = true` (line 53), flags `F_FLUSH | F_DISCARD |
     F_WRITE_ZEROES` (line 51).
   - `DataDisk.open` validates `meta.version === 1` and, when a tenant seed
     is supplied, `meta.size === tenantBytes` (lines 61-64).
2. **Program volume cache** — `ProgramVolume` (`src/program-disk.ts`):
   table `program_blocks(digest TEXT PRIMARY KEY, gzip BLOB)` (line 39).
   Holds the read-only Codex volume (133 MB of 1 MiB chunks, 304 gzipped
   chunks, `program.json` built by `scripts/prepare.py:74-99`). Cached per
   tenant in SQLite before first boot; stale digests not in the current
   `program.json` are deleted on construction (lines 41-45). Fetched from
   Static Assets `.local/assets/<sha256>.bin` with SHA-256 verification, 6
   in parallel, 3 attempts each (`program-disk.ts:11,52-63,99-116`).
   Exposed read-only to guest as `/dev/wdc` (mounted at `/opt/codex`).
   In-memory LRU of 4 gunzipped chunks (`#memory`, lines 66-83).
3. **Agent state** — `pi_*` tables from Pi Durable's session store
   (`agents/harness/pi`, `src/host/agent.ts:11-14,154-156`), plus
   `agent_prompts(at INTEGER)` rate-limit log (`agent.ts:65,100-107`).
4. **Admission registry** — `Admission` DO (separate singleton
   `getByName("demo")`): `machines(key, source, created)` (`src/admission.ts:10`).
   Survives restarts; only admin `remove` deletes a row.

### 5.2 What is NOT persisted (or intentionally dropped)

- **Guest RAM** — 64 MiB wasm memory in the isolate; gone when kernel
  stops/isolate resets. No snapshot; every reconnect reboots a fresh kernel
  from disk. `/proc/sys/kernel/random/boot_id` changes across reconnects
  (`scripts/verify-tenants.py:120-140`).
- **Swap** — `SwapDisk` (`src/swap-disk.ts`): `persistent = false` (line 29),
  flags only `F_DISCARD | F_WRITE_ZEROES` (line 26). Table `swap_chunks` is
  **dropped and recreated on every boot** (`SwapDisk.drop` in constructor,
  lines 43-46) and dropped again when the VM stops (`tenant.ts:448`).
  Comment: "Swap is scratch: nothing in it means anything after the kernel
  stops." `storage.sync()` is never called for swap; zero chunks are never
  stored (lines 70-73).
- **Running processes / open SSH sessions / PTYs** — killed when the kernel
  stops (`#stopIfEmpty`) or idle/lifetime timers fire. Only files on the
  data disk (plus codex config written by provision) survive.
- **In-memory kernel slot / waiters / leases** (`tenant.ts:44-47`) — module
  globals in the isolate; reset with the isolate.
- **Worker-side per-connection state** — `transports` Map and Go WASM
  instance are per-request/per-isolate; `serve()` deletes its transport in
  `finally` (`gateway.ts:128`).
- **`#memory` gunzip cache** in `ProgramVolume` (4 chunks) — in-memory only.
- **`volumes`/`networks`/`bridges`/`swaps` WeakMaps** (`tenant.ts:110-113`)
  — tied to `KernelInstance` lifetime; gone when kernel stops.
- **`host` job token Map** (`host/bridge.ts:37`) — module-level, pending
  only during a live host command; not persisted.
- **Provisioned files are (re)written every boot** — `/usr/bin/codex`
  wrapper, `/etc/ssl/computerplease-ca.pem` (and CA append to bundle),
  `~/.codex/config.toml` defaults, swap setup, `/opt/codex` mount. They live
  on the persistent data disk (or are recreated idempotently), so changes
  to the MITM CA in Worker secrets only take effect on the next boot of a
  VM; the CA cert in `src/mitm-ca-cert.ts` is compile-time (`CA_CERT_PEM`).
- **`alarm` schedule** — deleted on `wipe()` (`tenant.ts:458`); otherwise
  re-armed on each `open()`/`alarm()`; not a persistence guarantee.
- **Static assets / program.json / seed** — build artifacts under `.local/`
  (gitignored; `scripts/prepare.py` regenerates `ssh.wasm`, `empty.seed`,
  `program.json`, `.local/assets/*.bin`, and copies
  `image/alpine-ssh.erofs` -> `.local/assets/alpine.bin`). Not in repo.
- **Kernel wasm** — `kernel/unkernel-swap.wasm` is not committed; built per
  `kernel/README-swap.md`, with `SWAP_MODE=none` rollback documented in
  `wrangler.jsonc:18-19` (stock `unkernel.wasm` from npm, no swap).

### 5.3 Data-disk persistence mechanics / durability caveats

- Every guest write is a synchronous SQLite transaction inside the DO
  (`data-disk.ts:109-111`), so within a live invocation it is immediately
  part of the DO's SQLite state. `#stopIfEmpty` calls `storage.sync()`
  after `vm.stop()` (tenant.ts:449) before clearing `#stopping`.
- The `flush()` implementation deliberately does **not** await
  `storage.sync()` per guest flush; the comment (lines 128-134) argues the
  DO output gate orders replies after transaction durability, so a crash
  can only lose a suffix of writes nobody was told about — a valid ext4
  crash state. This is an assumption about workerd's output gate.
- `writeZeroes`/`discard` are a single range `DELETE`, and zero-filled pages
  are omitted from storage entirely (sparse representation); a fresh read of
  a missing page returns 4096 zero bytes.
- Disk size is fixed at 128 MiB logical (`tenantBytes`); writes beyond that
  throw `RangeError("Write exceeds disk capacity")` (data-disk.ts:108).
  Provision mounts `/data` sync (line 246), so guest fs metadata is ordered.
- Admin wipe: `DELETE /admin/tenants` with `{fingerprint}` validates
  `SHA256:...` format (`admin.ts:3,26-28`), calls `VM.wipe()` then
  `Admission.remove()` (`admin.ts:29-36`). `wipe()` `deleteAll()`s the DO's
  SQLite (including disk pages, program cache, agent tables, swap) with
  retries; no other background GC removes machines.

---

## Quick reference: key files / lines

- `src/index.ts:27-40` — `connect()` and `/ws` fallback entry points.
- `src/gateway.ts:42-141` — `serve()` long-lived handler, timers, methods,
  WASM run, cleanup. `:143-176` WebSocket wire. `:7-13` public error map.
- `gateway/main.go:22-35` bridge call; `:88-171` SSH session; `:173-224`
  SSH server setup/channels; `:79-82` no-op deadlines.
- `src/tenant.ts:44-108` kernel slot lease; `:131-143` memoryConfig;
  `:163-236` boot; `:238-297` provision; `:302-373` GuestSession;
  `:375-479` VM open/stop/wipe/alarm.
- `src/admission.ts:3-34` admission registry and caps.
- `src/data-disk.ts:49-140` persistent sparse ext4 in SQLite.
- `src/program-disk.ts` read-only Codex volume cache.
- `src/swap-disk.ts` ephemeral SQLite swap + row caps.
- `src/network.ts:36-52,69-180` egress filtering/caps/MITM fallback.
- `src/host/bridge.ts`, `src/host/agent.ts`, `src/host/wait-async.ts` host
  command self-RPC path and agent limits.
- `wrangler.jsonc:15,20-25,80-85` CPU limit, swap vars, TCP connect port.
- `scripts/prepare.py:32-99` gateway wasm build + seed/program assets.
- `scripts/ssh-proxy.mjs` WebSocket ProxyCommand.
- `scripts/verify-tenants.py:41-72` two-session limit smoke test (exit 75).
- `README.md:17-31,45-71,113-138` architecture, limits table, deploy notes.
