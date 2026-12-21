# Concrete implementation plan: Computerplease-like SSH service on Tara's stack

**Scope.** A new package under `experiments/vm` that exposes one public SSH hostname. Any client presenting a supported plain public key is authenticated by a Go/WASM SSH server inside a Worker, and its SHA-256 key fingerprint names a Durable Object (DO) holding one unkernel Linux guest and one persistent sparse SQLite ext4 disk. Interactive PTY and non-PTY exec sessions run through `vm.spawn()`. Disk survives disconnect and forced resets; processes do not survive kernel stop. Optional reconnectable terminals are an explicit second layer (tmux first; native unkernel detachable PTYs only after validation).

**Baseline inspected.** `unkernel-rex` pins `unkernel 0.3.0-261211-8c60aa6`, Alchemy/Cloudflare `2.0.0-beta.88`, Effect `4.2.1`, TypeScript `6.0.3`. It already proves: EROFS guest asset streaming via an RPC `GuestAssetSource`, `createKernel({worker:false,cpus:1,jit:false,memoryMiB,memoryFallbackMiB:[]})`, the `workerd-clock.ts` `Atomics.waitAsync` fix, a `Cloudflare.Spectrum.Application` resource, `connect(socket, env)` ingress, a shared boot promise, and a raw byte pipe to a guest daemon. What it does **not** have: SSH termination in the Worker, fingerprint-based tenant selection, per-tenant DO naming, writable disks, PTY/exec RPC, admission quotas, or isolate-safe kernel ownership. The MIT reference checkout is `/home/exedev/workspace/tara/.artifacts/computerplease` (commit `05175e17…`); port its `gateway/main.go`, `src/gateway.ts`, and `src/data-disk.ts` rather than its network/TLS/agent/swap/program-volume subsystems.

## 1. Architecture and trust boundaries

```text
ssh -i KEY user@ssh.example.com
  │ TCP/22 (SSH encryption/authentication end-to-end to Worker)
Cloudflare Spectrum (TCP Worker origin, raw; no edge TLS)
  │ inbound Socket → Worker connect(socket, env, ctx), awaited for connection lifetime
src/worker.ts + src/gateway.ts
  │ Wire (ReadableStream/WritableStream) ↔ Go net.Conn adapter (wasm_exec)
Go/WASM SSH server (golang.org/x/crypto/ssh)
  │ after NewServerConn succeeds: verified SHA256 fingerprint + session request
  ├─ ADMISSION.getByName("global").admit(fingerprint, sourceIP)   (abuse quota)
  └─ MACHINE.get(idFromName("v1:"+fingerprint)).open(options)      (private RPC)
Machine DO (one per fingerprint)
  │ boot promise, session count, isolate kernel slot lease, SQLite DataDisk
unkernel Linux (Alpine EROFS read-only + sparse ext4 writable disk)
  │ vm.spawn(bash, {pty:true}) or {pty:false}
GuestSession RPC capability (read fd, write, eof, resize, status, close)
```

Rules that must not erode:

- **The fingerprint is an identifier, never a bearer credential.** Only call admission or route to a machine after `ssh.NewServerConn` returns, which proves possession of the private key. `PublicKeyCallback` runs on unsigned probes and must only reject certificates and record the fingerprint in `ssh.Permissions`.
- The SSH username is ignored for routing; all usernames map to guest account `user`. No password, keyboard-interactive, root login, or cert auth in MVP.
- Public HTTP `fetch()` exposes only health/landing (and optionally a binary WebSocket transport). There is no public RPC endpoint that accepts a caller-supplied fingerprint, machine ID, command, or guest port.
- The Worker gateway terminates SSH and is a plaintext trust boundary. Do not log payloads, commands, or keys. Host key is a stable deployment secret (`GATEWAY_HOST_KEY`), not a per-guest key; changing it changes every tenant's known_hosts entry.

## 2. Proposed package layout

```text
experiments/vm/
  package.json                  # @tara/vm; alchemy/effect/unkernel pins from unkernel-rex, no rex/ws if not needed
  tsconfig.json
  alchemy.run.ts                # Worker + MACHINE/ADMISSION DO namespaces + Spectrum + assets/env
  src/
    worker.ts                   # default export { connect, fetch }; env types; Spectrum socket → serve()
    gateway.ts                  # TS side of Go/WASM bridge; Wire, timeouts, admission, machine.open, cleanup
    wire.ts                     # tcpWire(socket) and websocketWire(ws) implementations + byte caps
    admission.ts                # Admission DO: per-IP creation quota, registered keys, global cap
    machine.ts                  # Machine DO: lifecycle, kernel slot lease, session registry, open/attach
    guest.ts                    # boot/provision (Alpine + DataDisk), workerd clock import, image loading
    data-disk.ts                # ported MIT sparse SQLite BlockDevice
    session.ts                  # GuestSession RpcTarget wrapping Pty/Subprocess; pull/pump and fd buffering
    kernel-slot.ts              # module-level per-isolate one-kernel lease + bounded queue (stale takeover)
    workerd-clock.ts            # copied from unkernel-rex
    wasm.d.ts                   # declare module "*.wasm"
    types.ts                    # shared ShellOptions, SessionInfo, public error mapping
  gateway/
    main.go                     # ported MIT Go/WASM SSH server (one instance per connection)
    go.mod / go.sum             # pin Go and x/crypto/ssh versions; copy upstream LICENSE + NOTICE
  scripts/
    build-gateway.ts            # GOOS=js GOARCH=wasm go build; copy matching wasm_exec.js; checksums
    prepare-guest.ts            # reuse unkernel-rex EROFS image pipeline (Alpine + optional tmux image)
    verify-tenants.py           # adapted from reference scripts/verify-tenants.py
    ssh-proxy.mjs               # optional ProxyCommand WebSocket transport
  test/                         # integration scripts + unit tests for DataDisk/lease/wire
```

Keep the Go gateway and its `wasm_exec.js` generated artifacts under `.artifacts/gateway/` (gitignored), built reproducibly by `scripts/build-gateway.ts`; pin Go toolchain in CI and check the `x/crypto/ssh` version. Bundle `ssh.wasm` as a Worker module asset/import, not fetched at runtime. Do not add Rex, custom swap kernel, Codex/program volume, TLS MITM egress, or Workers AI to this package.

## 3. Key TypeScript interfaces

```ts
// types.ts
export type ShellKind = "shell" | "exec";
export interface ShellOptions {
  kind: ShellKind;
  command: string;        // ignored for shell; <= 32768 bytes, no NUL (validated in Go)
  pty: boolean;
  term: string;           // validated/allowlisted in Go or TS
  cols: number;           // 1..1000; Go defaults 80x24
  rows: number;
}
export interface SessionInfo {
  id: string;             // opaque session id (UUID) for logs/reconnect
  generation: number;     // machine boot generation; distinguishes surviving vs fresh boot
  sessionId?: string;     // guest detachable PTY id, if enabled
}
export interface GuestSession {
  readonly id: string;
  read(fd: 1 | 2): Promise<Uint8Array | null>; // null = EOF; PTY uses fd 1 only
  write(bytes: Uint8Array): Promise<void>;
  eof(): Promise<void>;
  resize(cols: number, rows: number): void;
  status(): Promise<number>;                   // exit code, or 128+signal
  close(): Promise<void>;
  [Symbol.dispose](): void;
}
```

`GuestSession` is an `RpcTarget` returned by `Machine.open()`. It wraps exactly one child (one `Pty` for pty sessions, one `Subprocess` for pipes). It must implement:

- Retained pending read per fd with a single reader loop, so `read()` can await output without losing chunks; optional short tail buffer is not needed if the loop owns buffering. For pipes, read stdout and stderr concurrently into separate bounded queues (e.g. 64 KiB each, pause reading when full) and end each stream independently after exit.
- `write()` awaits `Pty.write` / `stdin.getWriter().write`; `eof()` closes subprocess stdin only (PTY has no separate EOF; Ctrl-D is input bytes).
- `status()` waits for `ended` and maps `{type:"exit",code}` → code, `{type:"signal",signal}` → `128+signal`, host close/lost → 255, startup failure → 75 at gateway. Never claim a code before `ended` settles and stdout/stderr have drained.
- `close()` idempotent: hang up child (`close()`), cancel streams, release machine session count. Disposal calls cleanup even if the gateway RPC disappears.

```ts
// machine.ts
export class Machine extends DurableObject<Env> {
  // Called only by the authenticated gateway. Reserves a session slot before any await.
  async open(options: ShellOptions, meta: { operationId: string }): Promise<GuestSession>;
  // Optional stage 5: attach to an existing guest terminal (tmux-backed or native detachable).
  async attach(sessionId: string, cols: number, rows: number): Promise<GuestSession>;
  async info(): Promise<{ generation: number; state: "cold"|"booting"|"running"|"stopping"; sessions: number; diskBytes: number }>;
  async purge(): Promise<void>; // admin/authenticated control only; serialized against opens
  // internal: alarm() sweeps idle/absolute sessions; storage contains disk_meta/disk_pages
}
```

Machine state machine: `cold → booting → running → stopping → cold`. Only the in-memory kernel handle is authoritative; never trust a persisted `running` flag. Reserve `#sessions`/`#opening` counts before awaits; share one boot promise; new opens await any in-progress stop; on final release stop kernel, `vm.sync()` where safe, then `ctx.storage.sync()`. Fence boot/stop callbacks by generation so a stale completion cannot clear a newer VM. On boot failure clear the promise, release slot and any sessions, and log a sanitized reason. Retry at most once **before any child spawn** on transient boot errors (as reference does), never retry `open()` after a command may have run without an operation-id idempotency guard.

```ts
// data-disk.ts
export class DataDisk implements BlockDevice {
  readonly size: number;              // fixed logical size, e.g. 128 MiB
  readonly flags = F_FLUSH | F_DISCARD | F_WRITE_ZEROES;
  readonly blockSize = 4096;
  readonly persistent = true;
  static async open(storage: DurableObjectStorage, kernel: WebAssembly.Module, opts: { quotaBytes: number }): Promise<DataDisk>;
  read(off: number, views: Uint8Array[]): void;
  write(off: number, views: Uint8Array[]): void; // transactionSync per call
  writeZeroes(off: number, len: number): void;
  discard(off: number, len: number): void;
  flush(): Promise<void>;
  get flushSeq(): number;
  whenFlushed(after: number): Promise<void>;
}
```

SQLite schema exactly as reference: `disk_meta(id CHECK(id=1), version, size)` and `disk_pages(page INTEGER PRIMARY KEY, data BLOB CHECK(length(data)=4096))`. Seed initial pages and meta in one `transactionSync`, then `await storage.sync()`. Return zero pages for holes. Writes spanning partial pages do read-modify-write; zero blocks delete rows; discard/write-zeroes delete ranges; validate bounds and alignment (reject writes past quota, return ENOSPC behavior through ext4). Keep `flushSeq`/`whenFlushed` so `vm.sync()` works; decide flush durability deliberately (see risks).

```ts
// gateway.ts
interface Wire {
  readable: ReadableStream<Uint8Array>;
  writable: WritableStream<Uint8Array>;
  close(): Promise<void>;
}
export async function serve(wire: Wire, env: Env, sourceIP: string): Promise<void>;
interface GatewayTransport {
  hostKey: string; // decoded PEM/OpenSSH private key
  invoke(op: GatewayOp, args: unknown[], reply: (ok: boolean, value?: unknown) => void): void;
}
type GatewayOp = "read" | "write" | "authenticated" | "start" | "stdout" | "stderr" | "stdin" | "eof" | "resize" | "status";
```

`serve()` creates a per-connection UUID, registers the transport in module-global `sshTransports`, instantiates the WASM module with a fresh `Go()` instance, and awaits `go.run()`. Enforce: max 4 transports per isolate (or measured limit), 15 s handshake, 30 s authenticated-without-session, 120 s first boot, 15 min idle refreshed only by stdin (or policy-defined activity), 1 h absolute lifetime, chunk/queue byte caps. On client close cancel raw reader, close wire, and after `start` resolves if already stopped immediately close/dispose the returned session (no orphan). Map only sanitized public errors.

## 4. Porting the Go/WASM gateway (MIT)

Copy `gateway/main.go` and `go.mod` from the reference with license attribution. Keep the architecture; make these concrete changes:

1. **Build**: `GOOS=js GOARCH=wasm go build -trimpath -ldflags="-s -w" -o .artifacts/gateway/ssh.wasm ./gateway`; copy `$(go env GOROOT)/lib/wasm/wasm_exec.js` from the same toolchain; record Go version and `golang.org/x/crypto` version/checksums. Import `wasm_exec.js` once for its `globalThis.Go` side effect before instantiating.
2. **Transport**: Go `net.Conn` adapter calls JS `invoke("read", [limit])` and `invoke("write", [Uint8Array])`; JS `boundedRead()` retains excess bytes when Go requests a smaller buffer; writes await the stream writer. `SetDeadline`/`Close` stay no-ops with timeouts owned by TS (document this; Go `io.Copy` may ignore some errors, so TS must cancel on stop).
3. **Auth**: `PublicKeyCallback` rejects `*ssh.Certificate`, records `ssh.FingerprintSHA256(key)`; trust it only after `NewServerConn` succeeds. Set `MaxAuthTries: 4`, stable `ServerVersion` (e.g. `SSH-2.0-TaraVM` or keep reference string if desired), and algorithms from `ssh.SupportedAlgorithms().PublicKeyAuths`. Call `authenticated` after `NewServerConn`; call `start(fingerprint, …)` only on `shell`/`exec`.
4. **Session surface**: one `session` channel per TCP connection; reject other channels with `ssh.Prohibited`; discard global requests. Parse `pty-req` (TERM ≤ 64 bytes, clamp 0→80×24, reject >1000), `window-change` (resize if started), `shell`, `exec` (≤32768 bytes, no NUL). One of shell/exec per channel. Do not implement SFTP/SCP/forwarding/agent/env requests; return explicit failure. Accept terminal modes without applying them (or document limitation).
5. **I/O and exit**: run stdin copy, stdout copy, stderr copy concurrently; on stdin EOF call `eof()`; after stdout ends wait for stderr drain, fetch `status()`, send `exit-status`, `CloseWrite`. Startup error: reply success then write sanitized error to stderr and `exit-status` 75 (reference behavior; or fail request if client handles it). Ensure output is drained before exit/close. PTY merges stderr into stdout; pipes keep fd 1/2 separate.
6. **JS start**: call admission with the verified fingerprint and source IP; obtain `MACHINE.get(idFromName("v1:" + fingerprint))`; call `open(options, {operationId: id})`; retry once only for non-public transient startup failures before a child exists; if transport stopped during boot, close/dispose the session. Remove reference-specific `fillPrograms()`/`restart()` and `ADMISSION demo` naming. Keep a small public-error map.
7. **Optional WS fallback**: reuse `wire.ts` `websocketWire` and `scripts/ssh-proxy.mjs` (binary frames only, 1 MiB caps, backpressure via `bufferedAmount`). This is SSH byte transport, not a browser terminal protocol.

Go toolchain risk is real: confirm `wasm_exec.js` matches the Go compiler, works under workerd with the `nodejs_compat` flag, and that Go's runtime timers/`select` yield through JS promises correctly. A small TCP echo and banner test should be milestone 0 before any guest work.

## 5. Porting the SQLite sparse block disk (MIT)

Port `src/data-disk.ts` nearly verbatim with the newer `unkernel/web` types (`BlockDevice` now documents `MaybePromise`, `persistent`, `flushSeq`, `whenFlushed`, `snapshotState`/`snapshotSeal`). Adaptations:

- Replace reference `readTenantSeed`/`readKernelSeed` with a Tara-owned seed strategy. Simplest MVP: seed a fixed-size (e.g. 128 MiB) ext4 image from a small sparse seed/template produced at build time, or use the pinned kernel's `unkernel.datadisk` custom section via `readKwsparse` if the image provides one. Whatever is chosen, pin image identity/version in `disk_meta`, validate seed magic/size/page ordering, and commit pages + marker in one `transactionSync`. Never silently reseed an existing disk after image upgrade; reject unknown `version`.
- Use `forEachSlice` to handle unaligned scatter/gather views. `read` fills holes with zero. `write` wraps all pages of one call in `storage.transactionSync`. `writeZeroes`/`discard` require page alignment (Linux advertises logical block size 4096); delete rows in range. Enforce quota/bounds before writes.
- Flush semantics: reference makes each write an ordered SQLite transaction and treats DO output gates as sufficient, making `flush()` a no-op tracker. For a public service, prefer awaiting `storage.sync()` on `flush()` (or batch/coalesce flushes) until crash ordering is proven; test `fsync` then forced reset. Keep `persistent=true` and `FlushTracker` so `vm.sync()` and `requestSync()` wait.
- Integration: boot Alpine EROFS as read-only `distro`; attach `DataDisk` as first writable disk (reference uses `disks:[disk]` and `kwdata` overlay). After boot, verify `/run/kw-base` reports `upper=data` and mount/remount `/data` (or root overlay) with appropriate sync policy; provision `user` account, `/home/user`, shell, basic coreutils. Use `vm.exec()` with timeouts and `AbortSignal` for provisioning. Test `upper=data` on pinned unkernel `0.3.0`; if overlay contract changed, use its documented `DataDiskSpec`/root overlay API rather than assuming.
- Stop path: drain child output, close/hangup sessions, call `vm.sync()` if guest is alive (bounded timeout), `vm.stop()`, then `await ctx.storage.sync()`. A forced reset can still lose guest page-cache writes not yet issued to the block device; document that only `fsync`/sync-committed data is promised.

## 6. Alchemy resources and configuration

`alchemy.run.ts` follows `unkernel-rex` conventions (Effect stack, `Cloudflare.providers()`, `Alchemy.localState()`, `Config.Redacted`/`Config.String`), adding:

- **Worker** (`main: src/worker.ts`): compatibility date `2026-11-17` (or newer tested), flags `nodejs_compat`, `no_handle_cross_request_promise_resolution`; `limits.cpuMs: 300_000`; `assets: { directory: guestDirectory, runWorkerFirst: true, htmlHandling: "none" }` for EROFS images; build alias for `ws` only if WS fallback uses the `ws` receiver/sender (or implement framing without it); env bindings below.
- **Durable Objects**: `MACHINE: Cloudflare.DurableObject("Machine")`, `ADMISSION: Cloudflare.DurableObject("Admission")` (new SQLite-backed DO classes; ensure `new_sqlite_classes` migration where required by Alchemy/provider config). One namespace each; `Machine` keyed by `idFromName("v1:"+fingerprint)`, `Admission` keyed by `getByName("global")`.
- **Env**: `GATEWAY_HOST_KEY` (Redacted secret: base64-encoded Ed25519 private key; validate decodes and parses at deploy or first use), `ADMISSION_MAX_PER_IP_PER_HOUR` (default 4), `ADMISSION_MAX_MACHINES` (default 500), `GUEST_MEMORY_MIB` (64 default, allow 96), `DISK_QUOTA_MIB` (128), `SESSION_IDLE_MS`, `SESSION_MAX_MS`, `MAX_SESSIONS_PER_MACHINE` (2), `MAX_TRANSPORTS_PER_ISOLATE` (4), `REQUIRE_SPECTRUM`/`ENABLE_WS` as needed. Do not put per-tenant SSH keys in env; client keys are presented per connection.
- **Spectrum**: reuse the existing pattern:
  ```ts
  Cloudflare.Spectrum.Application("VmSsh", {
    zoneId: spectrumZoneId,
    dns: { type: "CNAME", name: spectrumHostname },
    protocol: `tcp/${spectrumPort}`, // 22 in production
    trafficType: "worker",
    originWorkerId: worker.workerId,
  })
  ```
  Require `REX_/VM_SPECTRUM_ZONE_ID`, `VM_SPECTRUM_HOSTNAME`, `GATEWAY_HOST_KEY`; validate port 1..65535. Spectrum TCP-to-Worker is public beta and zone-entitlement dependent; local dev uses the Worker `connect` trigger on port 2222 (Wrangler/Alchemy local config) and is **not** proof of hosted ingress. Keep hostname/port configurable; do not claim TLS on edge (SSH provides its own).
- **Assets**: validate `alpine.erofs` (and optional `tmux.erofs`) exist, are 512-byte multiples, <25 MiB, non-empty; stream via `GuestAssetSource` RPC from the Worker version as `unkernel-rex` does, so a Machine DO always loads the image matching the ingress Worker. Seed/template metadata can be embedded in the Worker or served as a versioned asset with hash checks.
- **Health/landing fetch**: `/health` returns version/ok; no sensitive diagnostics without auth. Optional `/ws` binary upgrade calls the same `serve()` with `websocketWire`.

Local development: `alchemy dev` with a local TCP trigger; production: paid Workers plan, Spectrum eligibility confirmed before committing. An external Go TCP gateway is the fallback only if Spectrum is unavailable, but adds infrastructure and an authenticated backend link.

## 7. Admission and quotas

`Admission` DO stores known fingerprints and per-IP creation counters in its own SQLite. `admit(fingerprint, sourceIP)` returns `{allowed, reason, isNew}`: registered fingerprints always reconnect (subject to global/service limits); new fingerprints are capped at N per IP per rolling hour and M total machines. Store creation timestamps and last-seen metadata only; never store private keys or command text. Admission is abuse control, not the authentication boundary. Persist a per-machine record/marker (e.g. in Machine DO or Admission) so a machine with existing disk is not counted as new after eviction. Make counters transactional and test concurrency. Plan for sharding admission if the service grows; a singleton is acceptable only for private beta.

## 8. Milestones and acceptance tests

**M0 — Toolchain and ingress spike (no guest).** Build Go/WASM gateway, `wire.ts`, `worker.ts`, local TCP on 2222, fake session/echo. Acceptance: `ssh -i KEY -o IdentitiesOnly=yes -p 2222 user@127.0.0.1` connects with stable host fingerprint; only signed key accepted; unsigned key probe creates no admission/machine; wrong/malformed key denied; same key with different usernames routes to same ID; second channel/forwarding rejected; client disconnect closes streams and frees transport slot; local `go test`/unit test for boundedRead and timeouts. Hosted Spectrum smoke: deploy Worker, create Spectrum app, run banner + key auth over public port (requires zone entitlement).

**M1 — Real shell in Machine DO.** Boot Alpine + DataDisk stub or read-only image; `open()` spawns bash PTY or pipes via `vm.spawn`; implement `GuestSession`. Acceptance: `ssh -tt` interactive shell; `stty size` reflects resize; Ctrl-C/Ctrl-D work; `exit 42` yields 42; binary `cat`/`sha256sum` round-trip exact bytes; separate stderr in non-PTY; slow reader doesn't grow memory unbounded; disconnect mid-boot leaves no orphan session/process and slot released; concurrent same-key sessions work up to limit; boot retry succeeds once then fails cleanly; isolate slot lease tested with forced/abandoned boot and stale takeover (including healthy-but-CPU-starved owner must not be stolen). Measure boot latency/memory at 64 vs 96 MiB.

**M2 — Persistent sparse disk.** Port `DataDisk`, seed/ext4 provisioning, mount `/data` sync, quota enforcement. Acceptance: key A creates files/dirs/symlinks, runs `sync`; key B (different key) sees none of A's data; A disconnects, full local workerd restart, reconnects: boot ID changes but files and host key fingerprint persist; unaligned writes spanning page boundaries; discard/write-zeroes; ENOSPC at quota; crash/reset immediately after `fsync` retains committed data; reset during seed init leaves either no disk or a valid initialized disk (atomic transaction); two simultaneous sessions share one disk safely; repeated open/close cycles don't leak rows or slots.

**M3 — Hosted proof and hardening.** Deploy with Spectrum public port, admission quotas, alarms/idle/absolute timeouts, error mapping, metrics. Acceptance: public native SSH from a clean client; 20+ sequential boots measured for memory/CPU/latency; >15 min active session and idle expiry; forced DO reset/redeploy behavior documented; cross-key concurrency/isolation; 4 transports per isolate and 2 sessions per machine enforced; slow reader/output flood (`yes` then Ctrl-C) bounded; no payload logging. Verify actual Spectrum idle/timeout behavior and keepalive settings (`ServerAliveInterval 15`, `ServerAliveCountMax 3`). If Spectrum blocked, validate `/ws` ProxyCommand against hosted HTTPS before choosing fallback ingress.

**M4 — Product extensions (optional, separate from core).** Constrained outbound networking (allowlisted hostnames/ports, block private/reserved ranges, bounded sockets/bytes), guest tmux image for reconnectable terminals, then evaluate native unkernel detachable PTYs (`spawn(..., {detachable:true})`, `attach(sessionId, {replay:true})`, 64 KiB replay) and snapshots. Acceptance for tmux: session survives transport drop while kernel remains alive; reattach requires re-auth and resolves the same session ID/PID/cwd/screen; explicit termination kills it; retention expiry stops guest; forced kernel/DO reset reports lost (never silently creates a new shell on attach-only); one writer/resize lease; read-only observers enforced by broker not just tmux. Native detach/snapshot must be tested for timers, networking, subprocesses and disk consistency before promising process resume.

## 9. Major risks and mitigations

- **One kernel per isolate.** unkernel expects one live kernel per isolate thread. Multiple Machine DOs can share an isolate. A module-global boolean (as in `guest.ts`) is unsafe: resets skip `finally` and strand it. Port/reference the renewable isolate slot lease (heartbeat ~500 ms, stale after ~3 s + confirmation, bounded wait queue ~8 s) and test stale takeover under CPU starvation to avoid double kernels; release on all failure paths. Even so, isolate memory is the hard ceiling: reference observed failures around the fourth boot / 128 MB isolate; newer SDK may improve this but must be measured with 20+ sequential boots and cross-tenant concurrency. Retry a failed boot once only before any user command starts.
- **Memory and CPU.** Guest RAM (64/96 MiB) plus WASM/JS/Go gateway/DO overhead; no JIT, 1 CPU, no swap initially. 300 s Worker CPU limit is per invocation/isolate; CPU-bound guest work can hit it, while long idle connections consume duration billing. Measure `stats()`, memory, CPU, SQLite row writes, and boot time; enforce quotas/limits and document what kills a session. Do not add swap/program volumes until needed; each increases SQLite rows/memory.
- **DO lifecycle and eviction.** Pending I/O/RPC/`waitUntil`/timers prevent hibernation/eviction for at most ~15 minutes per operation, not indefinitely; runtime updates/resets can drop the object and close connections. No shutdown hook is guaranteed. Treat live kernel state as ephemeral; persist only disk; stop on final session close (after drain + sync) and tolerate cold boot on reconnect. Do not rely on alarms as keepalive; alarms are for sweeping expiry/cleanup. WebSocket hibernation cannot preserve a kernel or SSH channel.
- **Retries and ambiguity.** Automatic retries are safe only before a child is spawned or for idempotent disk initialization. A lost RPC reply after `start` may hide a running command; use an `operationId`/generation fence and never replay user input or exec after reconnect. Make `open`, `close`, `admit`, and cleanup idempotent; fence old boot/stop callbacks by generation. Handle disconnect during boot by disposing the returned session.
- **Host-key handling.** Gateway host key must be stable across deployments/tenants and kept in a Worker secret; never derive it per guest or regenerate on boot. Validate parseability at deploy, publish its SHA256 fingerprint, and document key rotation. Guest sshd keys are irrelevant because the gateway terminates SSH; if guest OpenSSH/Rex is added later as a second hop, its key management becomes separate.
- **Go/WASM runtime and bundling.** Pin Go and `wasm_exec.js` together; verify bundler handling of `.wasm` imports and that `go.run` yields correctly under workerd. Go `SetDeadline`/`Close` are stubs; TS must own cancellation and timeouts, and Go copy loops may ignore I/O errors. Keep `workerd-clock.ts` imported before kernel boot; retest with the pinned unkernel version.
- **Flow control and stream correctness.** Bound every queue (stream chunks, RPC reads/writes, per-fd buffers, WS frames) and await writes. Preserve EOF vs close, stdout/stderr independence, binary bytes, UTF-8 split across chunks, resize ordering, and exit status after output drain. Test slow readers and output floods; ensure control actions (Ctrl-C, close) are not blocked behind unbounded output.
- **Storage semantics.** Sparse SQLite pages are durable only once `storage.sync()` completes; DO output gates plus transactions may suffice for acknowledged writes but a forced reset can lose unflushed guest page-cache data. Implement explicit flush/`vm.sync()` barriers and test crash-after-fsync; pin disk format/version and seed identity; enforce quota; count SQLite row writes because 4 KiB pages can be expensive. Never reseed an existing disk silently.
- **Security and abuse.** Public key possession is ownership; anyone with a key creates a machine, so admission quotas, session/transport caps, timeouts, CPU/disk limits, and monitoring are required. Block internal bindings/credentials from the guest; network off until an explicit egress policy is built. Reject forwarding/SFTP/agent requests explicitly. Avoid logging commands, payloads, keys, or terminal contents; sanitize public errors. Keep browser/WS attach authorization separate from fingerprint knowledge if added.
- **Spectrum beta and hosted uncertainty.** Spectrum TCP-to-Worker is public beta with zone eligibility, one app/port constraints on some plans, and unverified idle timeout behavior. Local `connect` success does not prove hosted ingress; prove hosted banner/auth early and keep the `/ws` ProxyCommand fallback. If Spectrum is unavailable, an external Go TCP gateway is the fallback, with its own auth/backend transport work.
- **Product scope creep.** Do not promise full OpenSSH compatibility (SFTP, forwarding, ControlMaster, arbitrary env, terminal modes) or process persistence across disconnect. Disk persistence and terminal reconnection are separate features: tmux/native detach requires keeping the kernel alive or restoring a snapshot, which conflicts with stop-on-last-close and increases cost/reset exposure. Scope reconnect as M4 unless explicitly required.
