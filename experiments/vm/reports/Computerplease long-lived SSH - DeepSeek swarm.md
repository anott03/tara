# Computerplease architecture and long-lived interactive SSH

**Research method:** Five DeepSeek (`workers-ai/@cf/deepseek-ai/deepseek-v4.1-flash-1214`) worker agents ran in parallel on 2026-12-20. They independently inspected the local source checkout at `/home/exedev/workspace/tara/.artifacts/computerplease` (commit `05175e174fcac9eff5e8e2e54a477da9579b3cc6`), fetched Cloudflare documentation, and reviewed Tara's `experiments/unkernel-rex` baseline. Detailed notes and citations are in `research_notes/deepseek-swarm/{source,platform,sessions,implementation,security}.md`.

## 1. What Computerplease actually is

A zero-signup, per-SSH-key Linux machine hosted inside one Cloudflare Durable Object. The critical trick is **not** an SSH daemon in the guest and **not** TCP passthrough: the Worker terminates SSH in Go compiled to WebAssembly, authenticates the client key, and maps its fingerprint to a tenant Durable Object that runs an `unkernel` Linux guest.

```text
OpenSSH client  ssh ssh.computerplease.dev
      │ raw SSH over TCP/22
Cloudflare Spectrum (Worker origin, public beta)
      │ inbound Socket → Worker connect() handler
Worker src/index.ts → serve(socket, env, sourceIP)
      │ JS byte streams ↔ Go net.Conn adapter
Go/WASM SSH server (gateway/main.go)
      │ verifies key signature, extracts SHA-256 fingerprint
Admission DO → VM DO named idFromName(fingerprint)
      │ GuestSession RPC capability
unkernel Linux guest → Bash PTY or pipes
      │ 4 KiB block reads/writes
Tenant DO SQLite sparse 128 MiB ext4 disk
```

- **Ingress:** Spectrum TCP-to-Worker invokes `connect(socket, env, ctx)` once per connection. The Worker awaits `serve(...)` for the whole connection; settling that promise closes the socket (`src/index.ts:27-30`, `src/gateway.ts:42-141`). A `/ws` binary WebSocket fallback wraps the same `Wire` interface (`src/gateway.ts:143-176`).
- **SSH termination:** `gateway/main.go` uses `golang.org/x/crypto/ssh` built with `GOOS=js GOARCH=wasm`. JS passes byte streams through a bridge (`read`/`write` callbacks); Go's synchronous `net.Conn` waits on promise-backed channels. Deadlines are stubs — the TypeScript layer owns all timers.
- **Identity:** Tenant = `ssh.FingerprintSHA256(clientKey)`, not the username. Any supported plain public key is accepted; certificates are rejected; username is ignored. The fingerprint is authoritative only after `ssh.NewServerConn` completes, and admission/session creation happens later on `shell`/`exec`, so unsigned probes allocate nothing (`gateway/main.go:173-223`).
- **Session surface:** One `session` channel per TCP connection. Supports `pty-req` (TERM, cols/rows default 80×24, max 1000), `window-change`, and `shell` or `exec` (`/bin/bash -l` or `/bin/bash -c`, command ≤ 32 KiB, no NUL). No SFTP, forwarding, agent forwarding, environment requests, or second multiplexed channel (`one shell or exec session per connection`). Legacy `scp -O` untested.
- **Guest session RPC:** `VM.open()` returns a `GuestSession` `RpcTarget` capability scoped to one child process with `read(fd)`, `write(bytes)`, `eof()`, `resize(cols,rows)`, `status()`, `close()`. `read()` long-polls while racing host I/O pumps, so guest progress continues even with no terminal output.
- **Lifecycle:** VM DO has a shared `#guest` boot promise, `#sessions` set, `#opening` counter, and `#stopping` promise. New opens wait for a previous stop. When the last session closes, `#stopIfEmpty()` stops the kernel, drops swap, and awaits SQLite `storage.sync()`. **Processes, PTYs and RAM do not survive the last disconnect.**
- **Disk:** Per-tenant SQLite `disk_meta` + sparse `disk_pages` at 4 KiB granularity, logical 128 MiB ext4 overlay, zero/discard deletes pages, multi-page writes in `transactionSync`. Survives reconnect/restart; forced reset can lose page-cache writes not yet flushed.
- **Limits in the reference demo:** 4 transports per gateway isolate; 2 sessions per tenant; one live kernel per isolate thread with a renewable 500 ms lease (stale after 3 s + 1 s confirmation) and bounded 4-waiter/8 s queue; 64 MiB guest RAM, 128 MiB disk, 128 MiB swap; 5 min configured CPU; 15 s handshake, 30 s auth→session, 120 s start, **15 min idle** (refreshed by stdin only), **1 hour absolute transport lifetime**; 60 s cleanup alarm.

## 2. The long-lived SSH question

There are **three independent lifetimes** to separate:

1. **Transport** — TCP/SSH connection from client to Worker/Spectrum.
2. **Guest kernel/processes** — the WASM Linux VM inside the Durable Object.
3. **Persistent disk** — SQLite blocks that outlive both.

Computerplease only persists (3). It explicitly tears down (2) when (1) ends, and it caps (1) at one hour.

### What the platform actually allows

- A Worker `connect()` handler has **no hard wall-time limit while the TCP connection remains open**, as long as its promise stays pending. Runtime updates give existing connections a drain grace period (up to ~20 min), but crashes/maintenance can cut earlier.
- A Durable Object **can** serve an interactive session for hours when a live caller (Worker RPC/`connect()`) stays connected. However, the platform reserves the right to evict/relocate/reset DOs on code updates, placement changes, resource limits, or crashes; there are **no shutdown hooks**.
- **Pending I/O, RPC, `waitUntil`, timers and outbound sockets protect a DO from eviction for at most 15 minutes per operation from start**, unless a connected caller keeps it alive. An open raw TCP socket in a DO protects it only 15 minutes per connection, after which normal eviction resumes (idle non-hibernateable DOs are evicted after 70–140 s).
- **Raw TCP sessions cannot hibernate.** Only server-side WebSockets accepted with `ctx.acceptWebSocket()` can hibernate, and hibernation discards JS state — it cannot preserve a running WASM kernel or SSH channel state.
- **CPU is active CPU only.** Waiting on I/O/sockets does not count; Paid plan allows 5 min CPU per invocation (30 s default). Memory is 128 MB per isolate. Each incoming HTTP request or WebSocket message resets the DO's 30 s CPU budget; raw TCP chunks are not explicitly documented as doing so.
- **Spectrum Worker origins are public beta.** Pro/Business non-Enterprise gets one TCP (and one UDP) Worker-origin app per zone, one port, no TLS termination/advanced options. No numeric TCP idle timeout is published; Spectrum logs 445/497 ETIMEDOUT events for long-idle connections, so assume some edge idle timeout exists and use SSH keepalives.
- **Billing:** an always-on active DO is billed duration at 128 MB (~0.128 GB-s per second, ~331,776 GB-s/month — within the 400,000 GB-s/month Paid included allotment for one DO), plus request charges.

**Practical conclusion:** long-lived *transport* is viable on Workers (hours), but **not guaranteed**. Design the system to treat transport loss and DO reset as normal, recoverable events.

### If you only need "a long-lived interactive session"

- Keep the SSH TCP connection open by awaiting `serve()` / the SSH server loop. Use `ServerAliveInterval 15` and `ServerAliveCountMax 3` (detect dead peers in ~45 s) and ensure keepalive/input refreshes any idle timer you own. Do not make idle expiry depend on output alone.
- Do **not** tie guest process lifetime to the last SSH transport if you want reconnect continuity. That is a separate product decision and requires changing the VM retention policy.

### If you need reconnect to the *same* terminal after a network drop

1. **Change VM retention first:** replace stop-on-last-close with an explicit bounded retention lease. The VM must stay alive after the last attachment closes, and you must accept active DO cost and forced-reset risk.
2. **Use tmux inside the guest as the session owner (simplest viable design):**
   - Create sessions explicitly with a server-generated ID; never use `tmux new -A` on reconnect or a missing session silently becomes a new shell.
   - On attach, check `tmux has-session -t =ID`; if absent return `LOST`/`EXITED`.
   - `tmux attach -t =ID` (optionally `-d` for takeover); enforce one writer/resize owner by default. Read-only observers can be brokered.
   - Keep noninteractive SSH `exec` as direct process execution, not tmux.
   - tmux also redraws the terminal for you, avoiding a custom VT snapshot problem.
3. **Add a durable session registry and generation fencing:** persist workspace/owner, generated session ID, guest boot generation, backend tmux name, status, last activity and exit status in DO SQLite. Reconcile with the live guest on reconnect; distinguish a surviving shell from a fresh boot using the generation. On guest reset, mark old sessions `lost` rather than recreating them.
4. **Browser path (if any):** separately authenticated WSS + xterm.js connected to the same guest tmux session. Use origin checks and workspace/session authorization; knowing a public-key fingerprint is not browser authorization. Acknowledge xterm writes via its async processing callback; bound per-attachment queues and disconnect/resnapshot slow readers rather than stalling the guest.
5. **Only build a custom persistent PTY broker if tmux is insufficient.** That requires: master PTY retained outside attachment lifetime, continuous drain into a bounded ring, monotonically increasing byte offsets, atomic snapshot/live boundary, VT state snapshot or `RESET` fallback, per-attachment ACK offsets, one writer epoch, and never replaying unacknowledged input. A trailing raw byte buffer cannot restore a fresh terminal because UTF-8/escape sequences/alternate screens can begin before the retained offset.
6. **Be honest about the hard boundary:** DO reset/eviction or guest stop still kills tmux and processes. If uninterrupted processes are an SLA, use external persistent compute or a proven kernel checkpoint/restore mechanism, and report `LOST` instead of pretending continuity.

### Reconnect/flow-control invariants worth testing

- Bound every queue (RPC chunks, WebSocket `bufferedAmount`, guest ring); await writes end-to-end.
- Propagate EOF separately from close; cancel pending reads/writes in both directions on transport failure; make cleanup idempotent.
- Drain output before final exit/stop; handle child-exit racing output drain.
- Treat retries as safe only before a child is created; use an operation ID/generation fence for ambiguous `open()` replies. Never replay exec or user input after reconnect.
- Test slow readers, independent stderr, output floods (`yes` then Ctrl-C), resize during backpressure, partial writes, Unicode across chunks, disconnect during boot, repeated boot failure, stale kernel-slot takeover, forced DO reset, and >15 min active sessions.

## 3. How to implement something similar in Tara

Tara already has useful building blocks in `experiments/unkernel-rex`: a pinned newer `unkernel`, Alchemy resources including a Spectrum `Cloudflare.Spectrum.Application`, an authenticated raw TCP→guest-OpenSSH proxy, persistent SSH host key, and a workerd clock workaround. The recommended approach is to port Computerplease's MIT-licensed gateway and sparse disk rather than start from scratch.

Suggested package under `experiments/vm`:

```text
alchemy.run.ts
src/worker.ts          # fetch/landing + connect() ingress + WSS fallback
src/gateway.ts         # per-connection orchestration, timeouts, bridge registry
src/wire.ts            # TCP Socket / WebSocket → common byte-stream interface
src/machine.ts         # Machine DO: boot promise, sessions, retention, cleanup
src/session.ts         # GuestSession RPC capability + PTY/pipe handling
src/guest.ts           # unkernel guest boot, image/provisioning
src/data-disk.ts       # SQLite sparse ext4 block device
src/kernel-slot.ts     # one-kernel-per-isolate lease/queue
gateway/main.go        # Go/WASM SSH server (port from reference)
gateway/go.mod
scripts/               # image build, wasm build, prepare/verify
```

Staged milestones:

| Stage | Build | Acceptance criteria |
| --- | --- | --- |
| **M0 Ingress spike** | Worker `connect()` + Go/WASM gateway + local TCP listener 2222, fake echo/session | Standard `ssh -i KEY -o IdentitiesOnly=yes -p 2222 user@127.0.0.1`; stable host fingerprint; signed-key-only auth; unsigned probes allocate nothing; same key across usernames maps to same tenant; second channel/forwarding rejected |
| **M1 Real shell** | Machine DO, shared boot, `GuestSession`, PTY/pipes, isolate kernel lease, cleanup/alarm | Interactive `ssh -tt`, resize via `stty size`, Ctrl-C/D, binary `cat`, separate stderr, exit 42, concurrent same-key sessions, disconnect-during-boot leaves no orphans, slow-reader bounds, stale-slot takeover |
| **M2 Persistent disk** | Port sparse SQLite ext4 device, quota, provisioning/mount | Key A/B isolation; files survive full workerd restart with changed boot ID; unaligned I/O, discard, ENOSPC, atomic seed init, crash-after-fsync, no row/slot leaks |
| **M3 Hosted proof** | Alchemy Worker + DOs + Spectrum TCP app; admission quotas, sanitized errors, metrics | Public native SSH; 20+ sequential boots with memory measurements; >15 min active session and idle expiry; forced reset behavior; cross-key concurrency; verify Spectrum or keep `/ws` ProxyCommand fallback |
| **M4 Reconnect/product** | Constrained egress, tmux reconnectable sessions, optional browser terminal | Session survives transport drop while kernel lives; reattach re-authorizes to same session; lost VM never silently creates replacement; one writer/resize lease; explicit terminate/retention expiry; bounded throughput and cost |

Key risks to design for from day one: unkernel's one-kernel-per-isolate constraint and 128 MB isolate memory; DO eviction/reset and lack of shutdown hooks; ambiguous retry of `open()`; stable `GATEWAY_HOST_KEY` secret and rotation; Go/WASM bundling and timeout ownership in TS; flow-control bounds across WASM/RPC/guest; disk flush durability; and Spectrum beta availability/entitlements.

For production beyond a demo, add real key lifecycle/rotation/recovery, layered anti-abuse/global budgets, per-tenant fair scheduling, destination-pinned egress with full IPv4/IPv6 private-range blocking, validated RPC capabilities, and KMS-backed/rotatable keys. The reference admission model (4 new keys/IP/hour, 500 machines total) is abuse control, not the authentication boundary.
