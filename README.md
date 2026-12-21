# Tara: Cloudflare workspace experiments

Three TypeScript prototypes in one pnpm workspace. Each uses Alchemy for Cloudflare resource definitions and Effect for configuration, validation, or execution. The runs below use local workerd; hosted deployment requires a configured Cloudflare profile.

```sh
pnpm install --frozen-lockfile
pnpm -r --workspace-concurrency=1 run check
```

## 1. Rex inside unkernel in a Durable Object

The probe boots Alpine ARM64, mounts a pinned Rex binary, starts Rex as UID 1000, runs a shell command in a Rex session, checks for `TARA_REX_PTY_OK` in the capture, and stops the guest. The Durable Object stores the most recent completed result. This tests an in-request PTY lifecycle; it does not establish Rex for Mac or SSH attachment, or a guest that stays live across requests.

```sh
# Requires tar and mkfs.erofs with LZ4HC support (or set MKFS_EROFS to its path).
# macOS: brew install erofs-utils
# Debian/Ubuntu: sudo apt install erofs-utils
pnpm --filter @tara/unkernel-rex prepare:guest
# If a newer or macOS-native mkfs produces an incompatible image, use the
# tested Ubuntu 24.04 erofs-utils 1.7.1 instead (requires running Docker):
# pnpm --filter @tara/unkernel-rex prepare:guest --docker
pnpm --filter @tara/unkernel-rex probe:node 96
REX_PROBE_TOKEN=local-tara-probe pnpm --filter @tara/unkernel-rex dev
```

In another terminal:

```sh
curl -H 'Authorization: Bearer local-tara-probe' http://127.0.0.1:1337/probe/assets
curl -X POST -H 'Authorization: Bearer local-tara-probe' 'http://127.0.0.1:1337/probe?memory=96'
curl -H 'Authorization: Bearer local-tara-probe' http://127.0.0.1:1337/probe
```

For a hosted deployment, run `pnpm exec alchemy profile edit --profile default --add Cloudflare` from `experiments/unkernel-rex`, set `REX_PROBE_TOKEN`, and run `pnpm deploy --stage production --yes`. If the guest image load returns `404`, redeploy with `--force` and query `GET /probe/assets` at the deployed URL. Both image statuses should be `200`. The stack checks the image files before deployment. The incoming Worker now streams its own version's assets to the DO over RPC, avoiding an independently selected DO version's asset manifest.

The **full probe passed at 96 MiB inside the local Alchemy/workerd Durable Object** in about 8.7 seconds. `POST` returned `200` with the PTY marker, and `GET` returned the saved result after a full local restart. At **64 MiB**, Rex started and created the session, but the capture command crashed with `SIGBUS` (`500`). The Node baseline also passed at 96 MiB. The guest uses Rex `1.0.2-preview.3` on a 24,686,592-byte LZ4HC EROFS image; the earlier LZMA image failed to mount at both tested memory sizes.

The hosted Cloudflare probe also passed at **96 MiB in 13.7 seconds** (user-reported deployment on December 20, 2026), after routing asset reads through the Worker, rebuilding the Rex disk with erofs-utils 1.7.1, and waiting for the guest monotonic clock to advance. It captured `TARA_REX_PTY_OK`.

### Native Rex client over HTTPS

The Worker can also front a live Rex guest. It forwards HTTP requests and bridges WebSocket messages to Rex's loopback listener using `vm.connect(7297)`. The guest is shared across requests to the same Durable Object. Rex 1.0.2-preview.3 has no native HTTP authentication, so remote access is disabled by default and the Worker checks Cloudflare's `CF-Connecting-IP` against the comma-separated `REX_ALLOWED_IPS` configuration. Only allow a trusted client network: all allowed clients have full access to the guest.

For local testing, run `REX_PROBE_TOKEN=local-tara-probe REX_ALLOWED_IPS=127.0.0.1 pnpm --filter @tara/unkernel-rex dev` and use `http://127.0.0.1:1337` as the Rex server URL.

For production, from `experiments/unkernel-rex`, with your existing probe token and prepared guest images:

```sh
export REX_ALLOWED_IPS="$(curl -4fsS https://api.ipify.org)"
# Add your trusted IPv6 address too if your client uses IPv6.
pnpm deploy --stage production --force --yes
```

Set `REX_URL` to the HTTPS Worker URL printed by Alchemy. Prewarm the guest to avoid the client's default connection timeout:

```sh
curl -fsS --max-time 60 -X POST -H "Authorization: Bearer $REX_PROBE_TOKEN" "$REX_URL/remote/start"
rex -S "$REX_URL" --timeout 60s ls
rex -S "$REX_URL" new remote-test -- sh -c 'echo TARA_REMOTE_OK; exec sh'
rex -S "$REX_URL" capture -s remote-test
rex -S "$REX_URL" send -s remote-test --submit 'uname -a'
```

In Rex for Mac, use **Add Remote Host…** and enter the same HTTPS URL. No local proxy or Spectrum application is needed for this transport. To shut down the guest and end its sessions, call `POST /remote/stop` with the probe bearer token. The bounded `/probe` returns busy while the interactive guest is running.

If the client is rejected with `403`, diagnose the IP allowlist with `GET /remote/check` using the probe bearer token. Rex does not expose a custom Authorization header option, and its CLI rejects passwords in a host URL. For the HTTPS experiment, a separate optional URL token can authenticate the native client without a stable IP:

```sh
export REX_REMOTE_TOKEN="$(openssl rand -hex 32)"
export REX_ALLOWED_IPS=""
pnpm deploy --stage production --force --yes
rex -S "$REX_URL/r/$REX_REMOTE_TOKEN" --timeout 60s ls
```

Use the same full URL in the Mac app. The Worker validates the token before booting the guest and removes the prefix before forwarding requests. Treat this URL as a password: it may appear in client settings, command history, and Cloudflare request logs. Keep it separate from the probe token and rotate or unset it when the experiment ends. SSH public-key authentication is the intended next transport.

The native Rex CLI passed session listing, creation, capture, input, and reconnect across independent requests against local workerd. After stopping the interactive guest, the bounded probe also passed. Hosted HTTPS and the Mac GUI remain to be verified. The guest's live processes are in memory; a DO eviction, redeployment, or explicit stop can terminate its sessions. Guest files are backed by SQLite and survive a normal stop/start.

### Native Rex client over SSH and Spectrum

The preferred remote transport is native SSH. Spectrum passes TCP port 22 to the Worker's `connect()` handler, which transfers the socket to the Durable Object over RPC. The DO connects to OpenSSH on the guest loopback at port 2222. OpenSSH authenticates the configured Ed25519 key and logs in as `user` (UID 1000); Rex uses its normal SSH transport and Unix socket. The DO stores its generated Ed25519 host key so the SSH fingerprint survives guest restarts.

From `experiments/unkernel-rex` on your Mac, with Docker running and the original guest images already prepared:

```sh
pnpm install --frozen-lockfile
pnpm prepare:ssh --docker
export REX_SSH_PUBLIC_KEY="$(cat ~/.ssh/id_ed25519.pub)"
export REX_SPECTRUM_ZONE_ID="YOUR_CLOUDFLARE_ZONE_ID"
export REX_SPECTRUM_HOSTNAME="rex.example.com"
export REX_ALLOWED_IPS=""
export REX_REMOTE_TOKEN=""
pnpm deploy --stage production --force --yes
```

Use an unused hostname in the zone. The Cloudflare API credentials need Workers deployment and Zone Settings Write permissions for the Spectrum application. Alchemy provisions the application with the deployed Worker's tag, using raw TCP (omit the `tls` field; some zones reject it even when set to `off`). The deployment prints the SSH URL as well as the Worker HTTPS management URL. Omitting both Spectrum settings deploys just the Worker and lets you configure Spectrum in the dashboard instead.

Prewarm using the existing probe bearer token and the **Worker HTTPS URL**, then verify the SSH server's fingerprint against the `sshFingerprint` returned by the prewarm request:

```sh
curl -fsS --max-time 60 -X POST -H "Authorization: Bearer $REX_PROBE_TOKEN" "$REX_URL/remote/start"
ssh "user@$REX_SPECTRUM_HOSTNAME" 'id; rex server status'
rex -S "ssh://user@$REX_SPECTRUM_HOSTNAME" --timeout 60s ls
rex -S "ssh://user@$REX_SPECTRUM_HOSTNAME" new cloudflare
rex -S "ssh://user@$REX_SPECTRUM_HOSTNAME" send -s cloudflare --submit 'uname -a'
rex -S "ssh://user@$REX_SPECTRUM_HOSTNAME" capture -s cloudflare
```

Use `ssh://user@rex.example.com` in Rex for Mac's **Add Remote Host…**. The private key stays with the client's SSH agent or SSH config. Password and root SSH logins are disabled. Local workerd testing of the raw TCP listener verified the actual Rex CLI, terminal input and capture, rejection of an unauthorized key, and persistence of the SSH host key across guest stop/start. Public Spectrum ingress remains to be verified on the hosted zone.

For a Rex SSH handshake timeout, first run `ssh -vv user@rex.example.com 'rex server status'`, then try the Rex CLI with `--timeout 60s`. The authenticated `GET /remote/diagnostics` on the Worker management URL reports guest uptime, memory, SSH and kernel logs, and Rex server status without restarting the guest. The Worker also applies Computerplease's workerd `Atomics.waitAsync` workaround to prevent short guest timer waits from freezing outside a request context.

The guest continues running after an SSH or Rex client disconnects. A Durable Object alarm maintains the guest and, if the object resets, starts a new kernel when the persisted desired state is running. The writable ext4 disk and SSH host key survive guest restarts; kernel memory and running processes do not. The guest has 96 MiB RAM and 128 MiB zswap-backed swap, with immutable guest images cached in small SQLite chunks to reduce isolate memory usage. Outbound guest networking permits public IPv4 HTTP/HTTPS and DNS; some Cloudflare destinations use a fetch bridge and a private guest trust CA. The bridge does not support outbound WebSocket upgrades, non-HTTP protocols on port 443, or IPv6.

Hosted Workers freeze `performance.now()` while JavaScript runs; it advances only across I/O. unkernel drives guest timer interrupts, preemption and its yield to the host event loop from that clock, so a CPU-bound guest process would hold the Durable Object thread until Cloudflare resets it ("Durable Object is overloaded" / "exceeded its CPU time limit"). `src/workerd-clock.ts` advances a calibrated monotonic clock on each read while the host clock is frozen. Local workerd does not freeze time; pass `--simulate-frozen-clock` to `scripts/verify-ssh.ts --local` (or `scripts/local-workerd.ts`) to reproduce hosted scheduling. Without the fix, that mode reproduces the hosted hang; with it, all checks pass.

The Durable Object isolate is limited to 128 MB, and the guest's RAM is one fixed allocation inside it. At 96 MiB, installing software reset the isolate ("exceeded its memory limit"), so the guest now defaults to 64 MiB (`REX_GUEST_MEMORY_MIB`, 48–112) and relies on the SQLite-backed swapfile. The guest also keeps `vm.min_free_kbytes` at 4096: without that reserve, EROFS fails to decompress lz4 pages under memory pressure and programs on `/mnt/rex` die with SIGBUS. `/remote/diagnostics` reports each guest generation's end (`history`) and platform errors such as isolate resets (`platformErrors`), which persist across resets.

Hosted Workers cannot open raw TCP to Cloudflare IPs, so Cloudflare-hosted destinations (including registry.npmjs.org) always use the fetch bridge. The bridge honors the guest TCP stack's backpressure: it stops reading a response body while the guest's send queue is full, instead of buffering the download in isolate memory. Bridged connections run concurrently, so a paused download does not stall other guest connections. `host.egress` in diagnostics counts raw and bridged connections, bridged bytes and pauses. Pass `simulateHostedEgress` to `scripts/local-workerd.ts`'s `startLocalWorkerd()` to force the bridge locally.

`REX_ALARM_INTERVAL_MS` defaults to `15000` and controls the maintenance alarm. `REX_SSH_IDLE_TIMEOUT_MS` defaults to `900000`; `REX_SSH_MAX_LIFETIME_MS` defaults to `0` (no fixed connection lifetime). These are application policies; hosted platform resets and limits can still interrupt running processes.

#### Observability and linting

The Worker enables Cloudflare Workers Logs and Traces by default. Effect spans for boot, SSH and shutdown appear in the native trace pipeline. Set `REX_OBSERVABILITY_SAMPLING_RATE` to a value from 0 to 1 to change sampling, or optionally configure `REX_OTEL_ENDPOINT` (collector base HTTPS URL) and `REX_OTEL_AUTH_TOKEN` to export logs and traces via Cloudflare's OTLP destinations. Explicit `REX_OTEL_TRACES_ENDPOINT` and `REX_OTEL_LOGS_ENDPOINT` override the derived URLs. Run `pnpm check` and `pnpm lint` from `experiments/unkernel-rex` to verify TypeScript and the Cloudflare Oxlint preset.

#### Repeatable local and hosted verification

`scripts/verify-ssh.ts` exercises native Rex over SSH with an isolated `HOME`/XDG state and SSH wrapper, so it does not touch a developer's local Rex server. It checks prewarm, SSH authentication and host-key fingerprint, guest metrics, Rex listing, a heartbeat session across client disconnect, multiple concurrent attach/capture/event clients, session kill and process cleanup, optional stop/start durable disk persistence, and resource metrics. It writes a JSON report (default `.artifacts/verify-ssh/<runId>/report.json`) and exits non-zero only for failed checks; `skip` and `expected-loss` are reported explicitly.

```sh
cd experiments/unkernel-rex
node scripts/verify-ssh.ts --local
```

To verify that a detached process continues executing for 30 minutes instead of just surviving a quick reconnect, run `node scripts/verify-ssh.ts --local --disconnect-ms 1800000`. The harness checks that the heartbeat counter advances substantially throughout the interval.

The integrated local run on December 21, 2026 passed all nine checks with `--disconnect-ms 960000`: the detached process produced 955 heartbeat ticks over 960 seconds, then Rex reconnected to the same session. Guest files and SSH identity survived a subsequent stop/start, and workerd logged no errors. A separate integrated SSH test successfully fetched HTTP content and HTTPS content from Cloudflare and GitHub inside the guest. Local workerd RSS increased by approximately 164 MiB at guest boot; process RSS is not equivalent to Cloudflare's isolate memory accounting, so the hosted memory budget still needs measurement.

`--local` builds the current Worker bundle into `.artifacts/verify-local/bundle` and starts local `workerd` with a TCP SSH listener on `127.0.0.1:12722` and an HTTP management listener on `127.0.0.1:12723`. It uses SQLite-backed `localDisk` Durable Object storage and cleans `.artifacts/verify-local/do-storage` at the start of each run. Useful flags: `--ssh-port N`, `--http-port N`, `--storage-dir DIR` (reuse DO storage), `--skip-disk`, `--heartbeat-ms N`, `--disconnect-ms N`, and `--idle-probe-ms N` (idle eviction probe). `node scripts/local-workerd.ts` starts the same local stack standalone and prints its URLs, local token, and work directory.

For an existing hosted or remote target (the harness never deploys):

```sh
export REX_SSH_URL="ssh://user@rex.example.com"   # or ssh://user@rex.example.com:443
export REX_URL="https://your-worker.workers.dev"  # optional management URL
export REX_PROBE_TOKEN="..."                       # required with REX_URL
node scripts/verify-ssh.ts --identity ~/.ssh/id_ed25519
```

The harness uses the installed Rex CLI's `send` plus `send-key enter` rather than `--submit`, which is not present in all CLI builds. Use `--rex-bin PATH` (or `REX_BIN`) to select a client matching the guest; the workspace's downloaded preview client is at `.artifacts/rex-amd64/rex` when the host `rex` is older. Pass `--allow-stop` only when you want the management URL to permit `POST /remote/stop` for the durable disk stop/start check. Without `REX_URL`, the first SSH connection boots the guest and management-dependent checks are skipped. `--known-hosts PATH` enables strict host-key checking; otherwise an isolated `known_hosts` is used and compared with the prewarm fingerprint when available. Local `workerd` does not enforce hosted CPU, memory, or Durable Object limits, so use `--idle-probe-ms` and hosted observability/analytics for those measurements.

If TCP connection establishment itself times out, test `ssh -4` and `ssh -6` separately. If the client network blocks outbound TCP/22, set `REX_SPECTRUM_PORT=443` and redeploy, then connect to `ssh://user@rex.example.com:443`. This changes the Spectrum edge port only; the guest still speaks native SSH on port 2222.

### Coding agent in its own Durable Object

Coding agents such as opencode or pi do not fit in the 64 MiB guest. Instead, `src/agent.ts` runs the [Pi Durable](https://developers.cloudflare.com/agents/harnesses/pi/) agent loop (`PiHarness` from the Agents SDK) in a separate `RexAgent` Durable Object, with its own memory budget. Its tools act on the guest through `RexMachine.guestExec()`: `read_file`, `write_file`, `edit_file`, `list_files`, `grep`, `run`, and Rex sessions for long-running work (`start_process`, `process_output`, `stop_process`, `list_processes`). Background processes appear as Rex sessions, so you can attach to them in Rex for Mac. The guest owns its ext4 disk; the agent never writes the SQLite pages directly. A tool call boots the guest if it is not running.

The agent's run survives resets of either object. Pi stores its progress in the `RexAgent` SQLite database and an alarm restarts an interrupted run. An interrupted `run`, `edit_file` or process tool is reported to the model rather than repeated; read-only tools and `write_file` (a whole-file replacement) rerun. Processes in the guest still end when the guest restarts.

The model defaults to `@cf/deepseek-ai/deepseek-v4.1-flash-1214` on Workers AI (`REX_AGENT_MODEL`); set `REX_AI_GATEWAY_ID` to route requests through an AI Gateway. The API is under `/agent/` with the probe bearer token, and `scripts/agent.ts` is a small client:

```sh
export REX_URL="https://your-worker.workers.dev" REX_PROBE_TOKEN="…"
node scripts/agent.ts "Create ~/demo with a hello-world script and run it"
node scripts/agent.ts --messages   # transcript
node scripts/agent.ts --status     # busy / queued
node scripts/agent.ts --abort
```

Locally, `startLocalWorkerd({ agentFaux: true })` gives the agent a scripted model (`POST /agent/faux` with tool-call and text steps). With it, all ten tools passed against a 64 MiB guest under the hosted-style clock and egress, and a run killed with SIGKILL mid-tool resumed after restart, reported the interrupted command to the model, and finished. Workers AI itself has not been exercised locally.

## 2. Durable Object plus a Container per workspace

The DO owns a revisioned checkout checkpoint. A local Docker-backed Linux container serves the HTML preview and sends revision events over WebSocket. An edit with a stale revision receives `409`. Opening a preview reapplies the saved checkpoint, including after a container is destroyed. The checkpoint covers a title and message; it is not a general filesystem snapshot or a saved process.

```sh
WORKSPACE_TOKEN=local_tara_container_token_00000000 pnpm --filter workspace-container-prototype dev:alchemy
# In another terminal:
pnpm --filter workspace-container-prototype test
```

The smoke test **passed with Alchemy and Docker**: bearer authentication, workspace-scoped preview cookie, HTTP rendering, live WebSocket revision event, stale edit rejection, and revision 1 restored with a different container boot ID. Routes: `GET /w/:workspace/checkpoint`, `POST /w/:workspace/edit`, `POST /w/:workspace/session`, `GET /w/:workspace/preview/`, `GET /w/:workspace/preview/live` (WebSocket), and `POST /w/:workspace/stop`. An edit takes `{ "expectedRevision": 0, "title": "Example", "message": "Hello" }`. Obtain a cookie with a bearer-authenticated `POST` to `session`, or send the bearer token directly from an HTTP/WebSocket client.

## 3. Durable Object-only editing

A workspace DO stores source files and the current revision in SQLite. A separate task DO stages an immutable patch. A transaction checks the revision, updates the files, and records a commit receipt. The receipt makes retries idempotent. This provides storage and edit coordination for clients that submit patches; it does not run their code or invoke a model.

```sh
pnpm --filter do-edits test
DEMO_TOKEN=local-tara-do-edits pnpm --filter do-edits dev:alchemy
```

All six Wrangler integration tests passed. The local Alchemy run also verified concurrent retry, stale-write rejection, and workspace, task, and receipt persistence across a full restart. See the [DO editing README](experiments/do-edits/README.md) for the API and limits.

## What this replaces

- Use DO-only when the job is to stage and apply text patches with conflict detection.
- Use a DO plus a Container when the workspace needs Linux execution or live previews. Persist the parts of the workspace you need to reconstruct after a stop.
- Rex in unkernel works for the bounded probe on hosted Workers and interactive native CLI access, detached processes, and durable guest filesystems in local workerd; hosted interactive access and snapshots remain to be verified.
