# Computerplease security analysis — authentication, tenancy, admission, egress, admin

Source root: `/home/exedev/workspace/tara/.artifacts/computerplease`
Primary files reviewed: `README.md`, `src/gateway.ts`, `gateway/main.go`, `src/admission.ts`, `src/tenant.ts`, `src/index.ts`, `src/network.ts`, `src/admin.ts`, `src/http-bridge.ts`, `src/tls13-server.ts`, `src/leaf-cert.ts`, `src/host/*`, `src/program-disk.ts`, `src/data-disk.ts`, `src/swap-disk.ts`, `src/site/page.html`, `scripts/*`, `wrangler.jsonc`, `.dev.vars.example`.

## 1. Product / UX facts (computerplease.dev and README)

- Tagline / pitch: “Computer, please.” — “A small Linux computer. It opens with your SSH key.” (`src/site/page.html:35-36`).
- One-line signup: `ssh ssh.computerplease.dev`; copy button; helper text: “That’s the whole signup. Any username works. Port 22.” (`src/site/page.html:37-42`). No account, email, password, key registration, billing, or dashboard UI.
- No key? Site offers `ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519 -N ""` (`src/site/page.html:42`).
- Preview shows two illustrative machines keyed by Key A / Key B: Disk A / `notes.txt` / `id_ed25519` and Disk B / `sketch.c` / `id_ecdsa` (`src/site/page.html:46-59,83-99`).
- “Your key is the key.” Worker verifies SSH key; fingerprint picks private machine; same key → same files; different key → separate disk; “Share the private key and you share the machine.” (`src/site/page.html:73`).
- Architecture shown: `SSH :22 → Spectrum → Worker connect() → Durable Object [unkernel + kwemu] → SQLite` (`src/site/page.html:65-71`); README same (`README.md:11-20`).
- Inside box: Alpine Linux, Bash, outbound internet, SQLite-backed persistent disk; unkernel Linux-to-WASM with kwemu aarch64 emulation (`src/site/page.html:74`; `README.md:5,20`).
- `agent`: Pi Durable coding agent on Workers AI inside the same DO but outside the VM; guest command runs Bash/edits as the user in their directory; no API key; 30 prompts/hour and 150/day per machine; model and credentials never enter VM (`src/site/page.html:75-76`; `README.md:22-33`). Codex also installed on read-only program volume; bring OpenAI API key; signed-in ChatGPT session from Worker hits 403 (`src/site/page.html:76`; `README.md:33`).
- Footer: “It’s a toy. It might vanish.” (`src/site/page.html:80`; `README.md:9`).
- Host fingerprint is published in README for the live demo: `SHA256:7KXGk5GEQX6PiB6rnEeHwavlYdyJki1WfezYlON99Mk` (`README.md:7`); deploy docs say publish the generated host key fingerprint (`README.md:96`). The website itself does not show the host fingerprint.
- README limits table (`README.md:41-55`): 64 MiB guest memory, 128 MiB SQLite swap, 128 MiB tenant disk (~101 MiB free initially), 5 min CPU per invocation (`wrangler.jsonc:13`), 2 sessions/VM, 4 verified new keys/source IP/hour and 500 machines total, 15 s auth / 30 s session request / 2 min first boot / 15 min idle / 1 h lifetime, agent 30/hour + 150/day per machine + 16 tool turns + 12 KB tool output + 60 s default/300 s max command timeout, egress public IPv4 TCP 80/443 capped concurrent guest sockets.
- Local test `scripts/verify-tenants.py` explicitly swaps SSH username (`box` vs `scratch`) and transport (raw TCP vs WebSocket) to prove key-only routing and persistence (`scripts/verify-tenants.py:128-141`).

## 2. Trust boundaries / architecture summary

- Spectrum TCP :22 terminates raw TCP and invokes Worker `connect()` (`src/index.ts:27-30`; `README.md:20`).
- Worker `serve()` spawns a Go/WASM SSH server per connection, passes a JS wire bridge, and exposes an RPC-like `invoke(op, args)` bridge to Go (`src/gateway.ts:42-140`).
- After SSH auth, Go calls `start(fingerprint, ...)`; JS calls the global Admission DO (`getByName("demo")`) then routes to `VM.get(idFromName(fingerprint))` (`src/gateway.ts:70-95`; `src/admission.ts`).
- Each VM DO owns its own SQLite DB: guest disk pages, read-only Codex program cache, swap table, agent/Pi tables (`src/tenant.ts:163-236,379-479`; `src/data-disk.ts`, `src/program-disk.ts`, `src/swap-disk.ts`).
- Guest network is a per-VM `GuestNetwork` (`src/tenant.ts:213`; `src/network.ts:172-188`) with a host-side TCP backend and a custom TLS/HTTP fetch bridge for Cloudflare IPs (`src/network.ts:60-170`; `src/http-bridge.ts`; `src/tls13-server.ts`).
- Host commands: guest `agent` process invokes host JS via unkernel kwbox vsock bridge (`src/host/bridge.ts:1-16`); host job executes in a self-RPC to the same VM DO (`src/host/bridge.ts:30-75`; `src/tenant.ts:469-470`).
- Admin surface is HTTP `/admin/*` on the Worker (`src/index.ts:31-41`; `src/admin.ts`).

## 3. Key fingerprint as tenant identity

- Identity is literally the SHA-256 SSH public-key fingerprint computed by Go after auth: `ssh.FingerprintSHA256(key)` (`gateway/main.go:182-187,197`).
- That string is used directly as the Durable Object name: `env.VM.idFromName(fingerprint)` (`src/gateway.ts:75,79,93`), and as the primary key in the Admission registry (`src/admission.ts:10,15,19,26`).
- Consequences:
  - Any plain SSH key is accepted; there is no allowlist/account/key registration. “Verification” means the client proves possession of the matching private key by completing SSH public-key auth, not that the key is pre-approved.
  - Public-key certificates are explicitly rejected (`gateway/main.go:183-185`), so only plain keys work; `PublicKeyAuthAlgorithms: ssh.SupportedAlgorithms().PublicKeyAuths` accepts the library’s supported key algorithms (`gateway/main.go:181`), with no key-type/size policy beyond that.
  - A fingerprint is not a secret; it is a public identifier. Security relies on possession of the private key. However, anyone who learns a fingerprint can target admin deletion if they also have `ADMIN_TOKEN`, and the global admission `GET /admin/tenants` lists every fingerprint plus source IP and creation time (`src/admin.ts:22-25`; `src/admission.ts:29-34`).
  - No account recovery, key rotation, multiple keys per machine, or ownership transfer. Losing the private key loses the disk; sharing the private key shares the whole machine (also stated in site UX).
  - Username is not part of identity or authorization; see next section.
  - Fingerprint canonicalization: Go produces the standard `SHA256:<base64>` string (normally no padding), while admin validation regex allows optional `=` (`src/admin.ts:3`). A padded/alternate string could address a different/empty DO name than the real tenant and fail to remove the Admission row; normalize before use.
  - DO name is deterministic from fingerprint; Cloudflare internal DO RPC is not publicly exposed, so knowing a fingerprint does not grant access without the private key.

## 4. SSH authentication details: unsigned probe vs authenticated fingerprint

- Go server config: `MaxAuthTries: 4`, `ServerVersion: "SSH-2.0-Unkernel"`, one host key (`gateway/main.go:179-190`).
- `PublicKeyCallback` accepts any plain public key and stores its SHA256 fingerprint in `ssh.Permissions.Extensions["fingerprint"]` (`gateway/main.go:182-187`).
- **Unsigned probe nuance:** In `golang.org/x/crypto/ssh`, `PublicKeyCallback` is also invoked during the unsigned public-key query/probe phase; the callback itself has no side effects here (just parses/returns permissions). The code correctly does **not** use the fingerprint or call `authenticated()`/`start()` until `ssh.NewServerConn` returns, which only happens after the signed public-key authentication succeeds (`gateway/main.go:190-200`). The comment at `gateway/main.go:195-196` states this intent.
- Therefore:
  - Unsigned probes cannot reach Admission or a VM DO, and cannot open a `GuestSession`. Good.
  - However, probes still consume an SSH handshake and one of the global `transports` slots until the 15 s auth deadline (`src/gateway.ts:43,51`); no per-IP connection rate limit or auth-failure tracking. An attacker can DoS with unauthenticated handshakes/slowloris and burn isolate connection slots.
  - `authenticated()` is called after `NewServerConn` (`gateway/main.go:198`), resetting the deadline to 30 s to request a session (`src/gateway.ts:66-69`). `start()` calls Admission only after a session request (`src/gateway.ts:70-72`; `gateway/main.go:134-147`). Thus quota is consumed only for authenticated session requests, not for probes or auth-only connections.
  - If a connection is admitted and then disconnects during boot, the Admission row remains (new key consumes quota and total cap) even though no machine was successfully started (`src/gateway.ts:71-99`). Existing keys reconnect free.
- **SSH username ignored:** Go never reads `ConnMetadata.User()`; the callback ignores it (`gateway/main.go:182`). `start()` does not pass a username (`gateway/main.go:141`; `src/gateway.ts:70-81`). `VM.open()` always spawns `/bin/bash` as guest user `user` (`src/tenant.ts:418-422`). Any username (`box`, `scratch`, `root`, etc.) maps to the same tenant and same unprivileged guest user; `verify-tenants.py` explicitly tests this (`scripts/verify-tenants.py:128-141`).
  - UX benefit: “Any username works” (`src/site/page.html:41`).
  - Security/audit drawback: username cannot distinguish users, roles, or tenants; attempts as `root` are silently downgraded to `user` rather than rejected; audit logs cannot attribute sessions by SSH user; no per-user keys/permissions inside a machine.
- **Host key management:**
  - Single global ed25519 host private key supplied as base64 in Worker secret `GATEWAY_HOST_KEY` (`README.md:71-72,90-100`; `.dev.vars.example:7-9`).
  - `serve()` decodes it with `atob(env.GATEWAY_HOST_KEY)` per connection and puts it in the per-connection `sshTransports` entry (`src/gateway.ts:110-111`); Go parses it with `ssh.ParsePrivateKey` and adds it as the only host key (`gateway/main.go:174-189`).
  - Same host key for every tenant; no per-tenant host key, no host certificate, no multiple/rotatable host keys, no key versioning. Client trust is TOFU/`known_hosts`; README publishes the live fingerprint (`README.md:7`). Rotation would require redeploying the secret and updating clients/docs; old clients would see host-key mismatch.
  - Private key is exposed in every Worker isolate handling SSH (and in `sshTransports` JS map, albeit non-enumerable-ish global defined at `src/gateway.ts:15-16`); any Worker code execution/guest escape that reaches host JS could steal it. `Object.defineProperty(globalThis, "sshTransports", { value: transports })` makes the property non-writable/non-configurable by default, but it is still globally reachable.
  - If `GATEWAY_HOST_KEY` is missing, connections close immediately (`src/gateway.ts:43`). If malformed, `atob`/Go parse failure can fail open/closed inconsistently; timers/wire cleanup may not run if `atob` throws before the `try/finally` (`src/gateway.ts:110-127`).
  - Go transport ignores all deadlines (`SetDeadline` etc. no-ops, `gateway/main.go:79-82`); JS owns auth/idle/lifetime timers (`src/gateway.ts:51-56`), and `VM.alarm()` also sweeps idle/lifetime sessions (`src/tenant.ts:375-377,471-478`). `stdin` refreshes idle timeout (`src/gateway.ts:105`), but output does not; active output-only commands can still be killed after 15 min idle.

## 5. Admission / quota model

`src/admission.ts`:
- One global Durable Object singleton, addressed as `env.ADMISSION.getByName("demo")` (`src/gateway.ts:71`; `src/admin.ts:23,34`).
- SQLite table `machines(key TEXT PRIMARY KEY, source TEXT NOT NULL, created INTEGER NOT NULL)` (`src/admission.ts:10`).
- `admit(fingerprint, source)`:
  1. Existing key → `true` (reconnect consumes no creation quota) (`src/admission.ts:15`).
  2. Global count ≥ `TOTAL_CAP = 500` → `false` (`src/admission.ts:3,16`).
  3. New keys from same `source` in last 3,600,000 ms ≥ `PER_IP_PER_HOUR = 4` → `false` (`src/admission.ts:4,17-18`).
  4. Insert and return `true` (`src/admission.ts:19`).
- Because this is synchronous SQL inside a single DO (no `await` between check and insert), the check+insert is effectively atomic per DO request; Cloudflare serializes DO calls. There is no separate transaction wrapper, but single-threaded DO + sync SQL makes it race-free in normal execution.
- `remove(fingerprint)` deletes row and returns `{existed, count}` (`src/admission.ts:22-28`); `status()` returns full list with key/source/created (`src/admission.ts:29-34`).
- `source` comes from `sourceIP()`:
  - Raw TCP `connect()`: `sourceIP(remoteAddress)` from `socket.opened` (`src/index.ts:27-30`; `src/gateway.ts:29-34`).
  - WebSocket `/ws`: `sourceIP(request.headers.get("CF-Connecting-IP"))` (`src/index.ts:39`).
  - `sourceIP` accepts bare IP, `[v6]:port`, or `v4:port`; anything else becomes literal `"unknown"` (`src/gateway.ts:29-34`). All unknown/malformed sources share one 4/hour bucket; IPv4/IPv6/mapped representations are distinct keys and can bypass per-IP quota by rotating address families/addresses. Trust of `CF-Connecting-IP` depends on deployment (behind Cloudflare edge it is set/overwritten; don’t trust if directly reachable/behind other proxy). Spectrum `remoteAddress` semantics should be verified in production (if it exposes edge IP rather than client IP, quotas collapse or become wrong).
- Abuse/cost issues:
  - Quota is only on *new key creations*. One key can hold sessions/reconnect forever, subject to 2 sessions/VM, 15 min idle, 1 h connection lifetime, and per-boot resource caps.
  - Per-IP-only allows botnets/cloud IPs/IPv6 rotation to create up to 500 machines (4/IP/hour per IP). No global creation rate limit, CAPTCHA/PoW/email/invite, ASN/device reputation, or payment.
  - No per-tenant CPU/storage/egress/AI dollar quota beyond runtime limits. Each new tenant triggers a 133 MB Codex program-cache fill (304 gzipped chunks) into its own DO SQLite (`src/program-disk.ts:8-16,59-73`; `src/gateway.ts:76-80`), a 128 MiB disk, and up to 128 MiB swap with `SWAP_ROW_CAP=200000` rows/boot (`src/tenant.ts:131-143,185-207`; `wrangler.jsonc:17-24`). 500 tenants implies very large aggregate SQLite storage and write billing; reboots can repeat swap row writes. README notes ~$0.20 per 200k rows (`src/tenant.ts:140`).
  - AI quotas are per machine (`agent_prompts` table in tenant DO; 30/hour, 150/day, 16 turns/prompt; `src/host/agent.ts:22-29,100-108`), so 500 machines can amplify to ~15k prompts/hour and up to ~255k model calls/hour; no global AI budget/circuit breaker.
  - Admission rows never expire; wiped/deleted VM storage or inactive tenants still count toward 500 until admin DELETE removes both VM and registry (`src/admin.ts:27-37`). Conversely, `admit` can create an Admission row even if `VM.open()` subsequently fails (`src/gateway.ts:71-95`), leaking cap slots.
  - Per-tenant sessions: `VM.open()` enforces max 2 (`#sessions.size + #opening >= 2`, `src/tenant.ts:400-402`), with errors mapped to public message (`src/gateway.ts:7-12`). No per-IP connection cap or auth-attempt rate limit; global `transports.size >= 4` per Worker isolate (`src/gateway.ts:43`) is an accidental DoS cap and can block unrelated tenants in the same isolate.
  - `VM.fillPrograms()`/`restart()` can be invoked repeatedly by reconnect attempts; `restart()` calls `ctx.abort` to reset object after cache fill (`src/tenant.ts:392-399`), and gateway retries `open()` once on generic errors (`src/gateway.ts:83-95`), increasing boot/CPU churn.

## 6. Capability-based GuestSession RPC and host bridge

- `VM.open(options)` returns a `GuestSession extends RpcTarget` (`src/tenant.ts:302-373,400-436`). This is a Cloudflare RPC capability: the gateway holds the stub and passes bytes between SSH channel and this single guest process. The capability is not a bearer token visible to the guest; only the Worker/gateway obtains it via the VM DO binding.
- `GuestSession` methods: `read(fd)` (1=stdout/banner, else stderr; `src/tenant.ts:322-344`), `write(bytes)` (`345-349`), `eof()` (`350-353`), `resize(cols, rows)` (`354-356`), `status()` (`357-360`), `close()` (`361-368`), and `[Symbol.dispose]()` (`369-372`). Session input/output is not logged (`src/tenant.ts:300-301`).
- Security properties:
  - Capability is scoped to one spawned child process in one tenant DO; `#input/#out/#err` are private fields; no method lets caller choose a tenant or spawn another process.
  - `close()` is idempotent and `[Symbol.dispose]` uses `ctx.waitUntil(close())` so abrupt client loss still cleans up (`src/tenant.ts:361-372`).
  - `VM.open()` is only callable by Worker code with the VM binding; there is no public HTTP route forwarding to DO RPC. Admin DELETE calls `VM.wipe()` directly (`src/admin.ts:33`).
  - Gaps/hardening: `read(fd)` does not validate `fd` (any non-1 reads stderr); `resize` does not revalidate cols/rows at RPC boundary (Go validates window 1..1000, `gateway/main.go:86,104-133`, but a leaked capability could call arbitrary numbers); `write` has no per-call size cap; no explicit capability token/tenant binding check beyond Cloudflare DO identity; `start` trusts `fingerprint` string from Go wasm (trusted code, but no format validation in JS before `idFromName`/Admission). `VM` exposes public RPC methods `fillPrograms`, `restart`, `wipe`, `runHostJob`, `open`; production should treat the DO binding as privileged and keep it off any external RPC surface.
- Host command bridge (`src/host/bridge.ts`):
  - Guest `agent` is a host command; unkernel kwbox forwards argv/cwd/uid/stdin/stdout over vsock port 1020 to JS (`src/host/bridge.ts:1-16`; `src/host/agent.ts:1-10`).
  - Handler runs as a self-RPC `VM.runHostJob(token)` so it has a live Worker request for fetch/AI/RPC (`src/host/bridge.ts:30-75`; `src/tenant.ts:469-470`).
  - `jobs` is a module-level `Map<token, job>` shared across all VM objects in the isolate (`src/host/bridge.ts:30`). Tokens are random UUIDs (`src/host/bridge.ts:60`), not bound to a tenant DO id and not checked against caller identity; if a token leaks, any code able to call `runHostJob` could execute it. Guest cannot call DO RPC directly, but a compromised Worker/another tenant bug could. Scope tokens by `ctx.id`/tenant and make single-use/expiring.
  - All `HostCommandContext` fields from guest are untrusted: `args`, `cwd`, `uid`, stdin, signal (`src/host/agent.ts:76-93`). `agent` passes `turn.uid` and `turn.cwd` to `vm.spawn` (`src/host/agent.ts:180-192`), and `#writeFile`/tools run commands as that uid (`src/host/agent.ts:168-177`). If a guest root/process can spoof vsock uid/cwd (e.g., direct vsock access to port 1020), it can make host tools spawn guest processes with uid 0/cwd `/`—still confined to that tenant’s guest, but defeats “always run as user” expectation and could tamper with guest root files/CA trust. Host must validate/clamp uid/cwd or rely on unkernel attestation.
  - Guest `agent` can spend Workers AI quota and write Pi transcripts into tenant DO SQLite (`src/host/agent.ts:100-108,154-163`); prompt injection in files can make the model execute guest commands (same `user` privilege) and send tool output to Workers AI. Model credentials never enter guest, but tenant data does leave VM to the AI service; no prompt/transcript encryption or retention policy visible. Agent `#busy`/rate-limit are per VM object (`GuestAgent` per HostBridge), and rate-limit rows live in tenant SQLite (`src/host/agent.ts:88-108`); rotating keys resets limits; no global AI budget.

## 7. Tenant isolation

Positive isolation:
- Each fingerprint maps to a distinct `VM` Durable Object and separate SQLite storage: disk pages (`src/data-disk.ts:55-95`), program cache (`src/program-disk.ts:33-41`), swap (`src/swap-disk.ts`), agent/Pi tables (`src/host/agent.ts:58-64`). No cross-tenant SQL tables/keys.
- Each VM has its own kernel instance, guest memory, disk devices, `GuestNetwork`, `HostPump`, and HostBridge (`src/tenant.ts:111-115,163-236`; `src/network.ts:172-188`). Sessions spawn processes only in their own VM.
- `verify-tenants.py` checks two keys get distinct disks and swap username/transport while retaining persistence (`scripts/verify-tenants.py:128-150`).
- Admin DELETE wipes that tenant’s DO storage (`deleteAll`, retries) and removes Admission row (`src/admin.ts:27-37`; `src/tenant.ts:454-468`).

Cross-tenant / shared-isolate weaknesses:
- **Kernel slot is global per isolate:** unkernel supports one live kernel per isolate thread; `slot` and `waiters` are module-level (`src/tenant.ts:31-109`). Multiple VM DOs can be placed in one isolate (comment lines 31-34). One tenant holding a live session (up to 1 h, extendable via 2 sessions/reconnects) occupies the single slot; other tenants in the isolate get “Demo kernel busy”/queue full (`src/tenant.ts:71-92`; `src/gateway.ts:7-11`). Queue max 4 waiters; CPU/memory reset of one tenant can affect all in isolate. Lease reclaim after 3 s + 1 s confirm (`src/tenant.ts:47,57-69`) can boot a new kernel “over” an unresponsive old one; if old kernel is still resident, memory/CPU/scheduling isolation is weak. No per-tenant fair scheduling or guaranteed isolation.
- **Global connection cap:** `transports.size >= 4` per isolate (`src/gateway.ts:43`); 4 slowloris connections can deny SSH service in that isolate. No per-tenant/per-IP connection accounting.
- **Global MITM CA / leaf cert cache:** `caKeyPem` and `cache` are module-level in `leaf-cert.ts` (`src/leaf-cert.ts:131-169`). `issueHostCertificate(hostname)` caches by hostname only, not tenant; multiple tenants in an isolate share the same generated leaf key for a hostname. CA private key is one Worker secret shared by all tenants; guest trusts that CA globally (`src/tenant.ts:287-294`). Cert cache has no TTL/eviction; a tenant connecting to many unique SNI names can force unbounded cert minting/cache growth (memory DoS affecting co-located tenants). A rejected mint promise is cached until CA change.
- **Global host job map:** `jobs` module map shared across DOs (`src/host/bridge.ts:30`), UUID tokens unbound to tenant.
- **Global CA trust in guest:** provision appends MITM CA to `/etc/ssl/certs/ca-certificates.crt` and sets `CODEX_CA_CERTIFICATE`/`SSL_CERT_FILE` (`src/tenant.ts:287-294,419`). Every tenant guest trusts it for all TLS, not just Cloudflare IPs.
- **Storage duplication / noisy neighbor:** each tenant caches ~133 MB program volume in own DO (`src/program-disk.ts:8-16`; `src/tenant.ts:173-176`); 500 tenants amplify storage/billing and isolate memory pressure (comment `src/tenant.ts:384-390` notes 133 MB fill approaches 128 MB isolate limit and triggers reset).
- **Wipe race:** `VM.wipe()` closes current sessions, awaits `#stopping`, then `deleteAll` (`src/tenant.ts:454-468`), but does not guard against concurrent `open()`/`#opening`; admin DELETE calls `wipe()` before removing Admission row (`src/admin.ts:33-34`), so a concurrent authenticated session request for the same fingerprint could race wipe/removal. No tombstone/revocation state.
- **Guest root vs host:** SSH always spawns as `user` (`src/tenant.ts:418-422`), but guest root exists and host command bridge receives `c.uid` from guest; see above. A guest kernel/unkernel escape compromises shared Worker isolate, host key, MITM CA key, ADMIN_TOKEN env, and all co-located tenants. The only isolation boundary is unkernel/WASM + Worker runtime; this is a toy/demo boundary, not hardened multi-tenant isolation.

## 8. Egress / TLS bridge

Design (`README.md:35-39`; `src/network.ts`; `src/http-bridge.ts`; `src/tls13-server.ts`; `src/leaf-cert.ts`):
- `demoBackend.connect`: refuses unless port is 80 or 443 and active connections < 16 per GuestNetwork (`src/network.ts:138-170`).
- `backendHost(ip)` resolves numeric destination and rejects IPv4 `reserved` BlockList (`src/network.ts:42-52,184-187`).
- For destinations whose address matches Cloudflare IPv4 ranges (`src/cf-ranges.ts:4-25`), `connectCloudflare` probes raw `backend.connect` for 400 ms; if it fails/times out, it terminates TLS 1.3 in Worker via custom `startTls13Server` + `cfHttpConnection` and issues a leaf cert from the MITM CA (`src/network.ts:60-136`; `src/http-bridge.ts:358-366`; `src/tls13-server.ts:208-395`; `src/leaf-cert.ts:163-214`).
- `cfHttpConnection` parses HTTP/1.1, builds a `fetch()` request, returns chunked HTTP response (`src/http-bridge.ts:160-234,267-350`).
- Guest provisioning installs CA cert into `/etc/ssl/computerplease-ca.pem` and system bundle, and sets `CODEX_CA_CERTIFICATE`/`SSL_CERT_FILE` (`src/tenant.ts:287-294,419`).
- Everything else uses raw socket and guest-side TLS (`README.md:37`).

Security findings:
1. **By-design MITM of Cloudflare-destination HTTPS:** Worker sees plaintext HTTP and holds `MITM_CA_KEY`; all tenants trust that CA globally (system bundle). Operator/Worker compromise can impersonate any HTTPS site to guests; if demo CA key is reused/leaked, anyone with it can MITM guest traffic to any domain the guest trusts. README warns generate own CA and don’t reuse demo (`README.md:39`), but production must protect CA key (KMS/HSM), rotate, and ideally scope trust narrowly (only bridge traffic/Codex) rather than adding to global system CA. `src/mitm-ca-cert.ts` contains only public demo CA cert; private key is secret.
2. **Custom TLS 1.3 implementation:** hand-rolled `tls13-server.ts` supports only TLS 1.3, AES_128_GCM_SHA256, X25519, ECDSA P-256; parses ClientHello manually (`src/tls13-server.ts:137-196`) and handshakes/records (`246-366`). No audited TLS stack; risks include parser bounds/robustness, no downgrade path, no client auth (fine for server), no ALPN h2, no SNI/hostname validation. `parseClientHello` does minimal bounds checking on subarrays/readU16; malformed ClientHello can throw/close (DoS). `buffer` in `write()` grows via concat without a pre-handshake cap (`src/tls13-server.ts:369-376`); `pendingApp` can buffer pre-Finished app data unbounded (`226,361-364`); `cfHttpConnection` `queue` and `connectCloudflare` `pending` are also unbounded (`src/http-bridge.ts:141,353-356`; `src/network.ts:72,116-120`). Cap handshake/input buffers and queue depths.
3. **Cert minting/cache:** `mint(hostname)` uses SNI directly as CN/SAN with no length/syntax limit (`src/leaf-cert.ts:171-214`; SNI from ClientHello at `src/tls13-server.ts:164-170,251-253`). Huge/odd SNI creates huge certs/cache keys, CPU/memory DoS; cache is global/unbounded/TTL-less. `issueHostCertificate` caches rejected promises (`src/leaf-cert.ts:163-168`). Cap SNI, validate DNS name, evict/limit cache, scope cache per tenant or isolate.
4. **Fetch bridge is an open HTTP proxy / destination bypass:** Once connected to any Cloudflare IP, `cfHttpConnection.answer()` chooses destination from request `Host` header or absolute-form URL, not from the connected IP/SNI (`src/http-bridge.ts:160-169`). It constructs `url` from guest-controlled path if `http://`/`https://` (`163-166`) and calls Worker `fetch(url)` (`174-180`). Thus the “Cloudflare IP only” fallback can fetch arbitrary hosts via Worker fetch (and potentially reach things Worker fetch allows that guest sockets cannot; private/metadata is supposed to be blocked by Workers fetch, but don’t rely on it). It also forwards most request headers except hop-by-hop (`HOP` set `src/http-bridge.ts:8-12,167-169`), so guest can spoof `Authorization`, `Cookie`, `X-Forwarded-For`, `CF-*` to origin; strips `host` then sets from guest host. It allows plain HTTP even on TLS connection if guest sends absolute `http://` URL. Pin bridge destination to the connected address/SNI (or allowlist), validate scheme/port/Host, strip forwarding/identity headers as appropriate, and enforce egress policy inside the bridge too.
5. **SSRF/private address gaps:** `reserved` IPv4 list omits `127.0.0.0/8` (loopback), `0.0.0.0/8`, `224.0.0.0/4` multicast, `255.255.255.255`, and all IPv6 special/private ranges (`::1`, `fc00::/7`, `fe80::/10`, IPv4-mapped IPv6) (`src/network.ts:44-52`). `backendHost` only checks `reserved.check(host, "ipv4")` (`src/network.ts:184-187`); `isCloudflareIp` only matches dotted IPv4 (`src/cf-ranges.ts:26-28`). Wrangler/local dev explicitly allows sockets to developer private network (`src/network.ts:42-43`), making loopback omission notable locally; in production, IPv6/alternate representations should be blocked. DNS results should be checked for all families and pinned to the checked address; guard against DNS rebinding/time-of-check.
6. **Logging privacy:** `describeReq` strips query/fragment but logs full path (`src/http-bridge.ts:16-21`); URLs frequently carry tokens/API keys in path. Logs host/path/status with observability head sampling 1 (`wrangler.jsonc:14`; `src/http-bridge.ts:183,186,293,318,326`). Redact/avoid path logging or hash, define retention/access. No SSH auth/command audit logs, so abuse investigation is hard; conversely session I/O intentionally not logged (`src/tenant.ts:300-301`).
7. **Raw-probe bypass:** For Cloudflare IPs, if raw socket opens within 400 ms, guest does its own TLS directly (no MITM, better privacy) and pending guest bytes are buffered until selection (`src/network.ts:91-120`). This behavior is environment-dependent; don’t assume all Cloudflare traffic is bridged. Raw probe `pending` buffer is unbounded.
8. **HTTP parser robustness:** custom parser caps header 64 KB, request body 16 MB, chunk line 4 KB, trailers 64 KB (`src/http-bridge.ts:14,48,56,64,307,342`); rejects WebSocket upgrade (`317-321`). Response body has no size/rate cap; `pause/resume` no-op and `buffered` always 0 (`371-386`), so backpressure/memory behavior depends on stream/fetch. Header parsing accepts multiple Host headers (last wins, line 124), absolute URL overrides Host, duplicate Content-Length uses first (`337`), and forwarded headers not sanitized. Use a mature HTTP parser or tighten validation, cap response bytes/time, add concurrency/byte quotas.
9. **CA key handling:** `MITM_CA_KEY` imported into every isolate and stored module-global in `leaf-cert.ts` (`131-160`); all tenants' `GuestNetwork` constructors call `setMitmCaKey` (`src/network.ts:174-177`; `src/tenant.ts:213`). Any host-side code execution steals it; production should use external signing service/KMS, per-tenant or per-region keys, rotation, and least privilege.

## 9. Admin routes

- `src/index.ts:31-41`: `adminResponse(request, env)` runs first for every fetch; if path doesn’t start `/admin`, returns undefined.
- `src/admin.ts`:
  - `authorized()` requires `ADMIN_TOKEN` set; expects exact `Authorization: Bearer <secret>`; compares byte lengths and uses `crypto.subtle.timingSafeEqual` (`src/admin.ts:5-14`). If `ADMIN_TOKEN` is unset/empty, fails closed 401 (`src/admin.ts:6,19-21`). Good baseline.
  - `GET /admin/tenants` returns Admission `status()`: count, cap, perIpPerHour, and every machine’s fingerprint, source IP, created timestamp (`src/admin.ts:22-25`; `src/admission.ts:29-34`). `Cache-Control: no-store`.
  - `DELETE /admin/tenants` accepts JSON `{fingerprint}` matching `/^SHA256:[A-Za-z0-9+/]+=*$/`; calls `VM.wipe()` then `Admission.remove()`; returns fingerprint/wiped/existed/count (`src/admin.ts:27-37`). No confirmation/soft delete; wipes all tenant storage immediately.
  - `/admin*` prefix: any path starting `/admin` requires auth; unknown admin path returns 404 after auth (`src/admin.ts:18,39`).
- Weaknesses:
  - Single static bearer token; no rotation, no scrypt/OIDC/mTLS/Cloudflare Access, no rate limiting/brute-force lockout, no audit log, no IP allowlist, no separate admin hostname. Token is a Worker secret (`README.md:106`) but exposed in every Worker isolate env; host compromise = admin compromise.
  - GET leaks tenant fingerprints and source IPs (PII/operational intel); no pagination but cap 500; logs/access to admin endpoint not audited.
  - DELETE race with active sessions/Admission as noted; no atomic transaction across VM wipe + Admission removal; if wipe succeeds and remove fails, tenant remains registered but disk wiped (or vice versa on retry); no tombstone to block in-flight `start` between wipe and remove.
  - Fingerprint regex allows non-canonical padding/invalid base64; `idFromName` on arbitrary matching string can instantiate/wipe nonexistent DOs (minor cost) and won’t match real fingerprint if formatting differs.
  - No self-service tenant deletion/key revocation for users; only admin token can wipe.
- Other HTTP surface: `/health` unauthenticated returns `ok\n` (`src/index.ts:35`); static site (`src/site.ts`); `/ws` requires `Upgrade: websocket` (`src/index.ts:37-40`) but otherwise unauthenticated until SSH handshake; `workers_dev: true` in `wrangler.jsonc:3` exposes Worker on workers.dev in addition to custom domain—production should likely disable or restrict; no security headers (CSP/HSTS/frame options) in `siteResponse` (`src/site.ts:20-27`). `/ws` source IP trusts `CF-Connecting-IP` (`src/index.ts:39`).

## 10. Abuse / failure risks (prioritized)

1. **Free-resource abuse:** any generated SSH key is accepted; per-IP quota is weak (IPv6/botnet/cloud IPs, `unknown` bucket, header trust), no payment/identity/global budget. 500 machines × 133 MB program cache + 128 MB disk + swap rows + Workers AI prompts = large storage/CPU/AI cost. No global AI quota; per-machine quotas reset with new keys. This is the top production risk.
2. **Cross-tenant availability DoS via shared isolate:** single kernel slot per isolate, global 4-transport cap, queue full, CPU/memory resets, unbounded cert cache/buffers, long 1 h sessions. One tenant can block co-located tenants and exhaust isolate memory.
3. **Egress proxy/SSRF:** fetch bridge trusts guest Host/absolute URL; forwards arbitrary headers; private IPv4 blocklist misses loopback/multicast/IPv6; custom TLS parser/buffers unbounded; MITM CA trusted globally. Potential internal-network access (local/dev especially), open proxy behavior, memory DoS.
4. **Host command/capability boundary:** guest-to-host `agent` bridge trusts guest-supplied uid/cwd/args; global `jobs` token map unbound to tenant; `VM` public RPC methods; if token/capability leaks or guest root spoofs vsock, privilege/tenant assumptions weaken. Worker/isolate compromise exposes host key, MITM CA key, admin token, all tenants.
5. **No recovery/key lifecycle:** fingerprint = identity means key loss = permanent data loss, key theft = full machine theft, no key rotation/multi-key/account recovery; username ignored causes audit/UX confusion.
6. **Admin/audit gaps:** static optional bearer token, destructive wipe without audit/rate limit/confirmation, PII leak in GET, wipe/Admission race, no SSH/auth/egress audit trail, logs may contain URL paths/secrets.
7. **Host key single point:** one static ed25519 host key shared across all tenants; compromise or rotation is global; no rotation/versioning; published fingerprint in README can go stale.
8. **Quota bookkeeping:** Admission row inserted before successful boot; rows never expire; no cleanup of orphaned tenants; canonicalization mismatch admin delete; per-source `unknown` bucket; IPv4/IPv6 split.
9. **Custom protocol/TLS/HTTP bugs:** hand-rolled TLS 1.3 and HTTP bridge are not audited; malformed input/buffer growth/response unbounded; potential DoS or smuggling; no mature dependency.
10. **Privacy:** HTTPS to Cloudflare IPs MITM’d and logged by Worker; guest CA trust global; agent sends file/tool content to Workers AI; transcripts stored in DO SQLite; no documented retention/encryption/tenant deletion UX.

## 11. What a production service must add

### Identity / SSH
- Real account/tenant model: accounts with multiple enrolled SSH keys, key enrollment proof, key rotation, revocation, recovery, ownership transfer; keep fingerprint as key ID, not the only account identity. Do not treat “any key = account” for a paid/multi-user service without anti-abuse and recovery.
- Explicit SSH username policy: either validate/route by username or reject unsupported names; document that all usernames are ignored and sessions run as `user`; add audit identity (account + key fingerprint + source IP + session ID). Never silently downgrade `root` if users might expect root semantics; make it explicit.
- Keep rejecting certificates unless implementing a CA; add key algorithm/size policy; limit auth attempts and auth time per IP/connection; add per-IP/ASN connection rate limits and slowloris defenses.
- Host key management: at least rotatable host keys with multiple algorithms/versions, secrets in KMS/Secret Manager, documented rotation/publishing, monitor known_hosts; consider SSH host certificates; do not ship a global private key to all isolates if avoidable; consider per-tenant/per-region host identity (tradeoff with TOFU UX). Validate secret presence at deploy time; fail closed cleanly.
- Ensure all quota/admission effects happen only after full signed auth and only once per requested session; avoid leaking cap on failed boots or add expiry/refund for failed first boot.

### Admission / quotas / abuse
- Layered anti-abuse: CAPTCHA/PoW/email/invite/allowlist/payment; per-IP + per-ASN + per-account + global rate limits; canonicalize IPs (IPv4-mapped IPv6, zones), reject/limit `unknown`; verify Spectrum remoteAddress and CF-Connecting-IP trust; don’t trust headers if directly reachable.
- Resource quotas and billing: per-tenant CPU time, wall time, concurrent sessions/connections, disk/swap/program-cache storage, SQLite row writes, egress bytes, AI tokens/cost; global budgets/circuit breakers; expire/GC inactive tenants and orphaned Admission rows; separate registry from tenant lifecycle; handle delete atomically/tombstone.
- Scheduling/isolation: do not let one tenant monopolize a global kernel slot/isolate; ensure one kernel per isolate/tenant or implement fair queueing/preemption; cap global and per-tenant `transports`; bound queue/waiters; account for memory resets; consider dedicated isolates/containers for untrusted tenants.
- Agent limits: global AI quota, prompt/input/turn/output/storage limits, per-account abuse detection, retention/consent for transcripts; validate host command context (uid/cwd/args) and scope `runHostJob` tokens to tenant/session with expiry.

### Capability / RPC / host bridge
- Keep DO bindings private (no external RPC route); validate every RPC argument at JS boundary (fingerprint format, fd, sizes, cols/rows, command length); bind GuestSession to tenant fingerprint/session and expire; ensure disposal/close races are safe.
- Replace module-global `jobs` map with tenant-scoped, single-use, expiring tokens; verify caller DO identity if possible; avoid exposing `VM.runHostJob`/`wipe`/`fillPrograms` broadly.
- Treat guest `HostCommandContext` as untrusted: validate/clamp uid/cwd/args/stdin; ensure unkernel enforces credentials; don’t let guest spoof root to host tools; scope host tools per tenant; no host filesystem/secret access from tools.

### Tenant isolation / crypto
- Scope leaf-cert cache per tenant/isolate or remove shared cache; cap entries/TTL; cap SNI length and validate hostnames; handle mint failures without caching rejected promises.
- Isolate/rotate MITM CA per trust domain; protect private key in KMS/HSM/external signer; narrow guest CA trust to bridge-only traffic (separate trust store / pin) rather than appending to global system CA; don’t reuse demo CA; document MITM and consent.
- Ensure kernel slot reclaim never overlaps a live kernel; zero/release memory between tenants; test cross-tenant memory/storage/network isolation; consider stronger sandbox boundary than shared Worker isolate for multi-tenant untrusted code.

### Egress / TLS / HTTP
- Enforce egress policy in both socket and fetch bridge: destination allowlist/denylist, pin `fetch` to connected host/SNI or validate Host/absolute URL/scheme/port, strip spoofable headers (`Authorization`/`Cookie`/`X-Forwarded-*`/`CF-*` as appropriate), block private/loopback/link-local/metadata for IPv4 **and** IPv6 and mapped forms; check all DNS answers and pin; cap pending/queue/response buffers and body/response bytes; rate limit egress per tenant.
- Prefer a mature HTTP/TLS implementation or audited proxy; if keeping custom TLS 1.3, fuzz/audit parser, cap handshake buffers, validate ClientHello bounds, limit SNI, test nonce/sequence correctness, consider only supporting expected clients.
- Logging: redact URL paths/query and sensitive headers; define retention/access; add audit logs for auth/admin/egress metadata without logging session content; monitor abuse.

### Admin / ops
- Replace static optional bearer token with strong auth (Cloudflare Access/mTLS/OIDC/least-privilege tokens), rotate secrets, rate-limit/lockout, separate admin route/hostname, IP allowlist, audit every admin action, confirmation/soft-delete/backup, atomic wipe+admission removal with tombstone to block in-flight sessions.
- Minimize `GET /admin/tenants` PII (avoid exposing source IPs/fingerprints broadly or paginate/authorize); canonicalize fingerprints; don’t instantiate arbitrary DOs for unknown fingerprints; add user self-service key/tenant deletion and data export.
- Disable `workers_dev` or restrict; add security headers (HSTS/CSP/frame-options) to site; keep `/health` minimal; monitor cost/abuse with alerts and kill switch.
- Document security model and limitations clearly (key = machine, username ignored, shared host key, MITM CA for Cloudflare IPs, agent data leaves VM, toy/demo status).

## 12. Quick reference — notable code locations

| Concern | Location |
| --- | --- |
| SSH accept-any-key callback, cert reject, fingerprint | `gateway/main.go:179-198` |
| Auth deadlines / session start / admission call | `src/gateway.ts:42-109` |
| Global transports cap 4, host key decode | `src/gateway.ts:43,110-111` |
| WebSocket `/ws`, source IP | `src/index.ts:31-41`; `src/gateway.ts:143-176` |
| Admission table/caps/per-IP | `src/admission.ts:3-34` |
| VM DO idFromName(fingerprint) | `src/gateway.ts:75,79,93` |
| Guest user/exec/session limit | `src/tenant.ts:400-422` |
| Kernel slot global lease/queue | `src/tenant.ts:31-109` |
| GuestSession capability methods | `src/tenant.ts:302-373` |
| Admin bearer auth/GET/DELETE | `src/admin.ts:3-39` |
| Egress port/concurrency cap | `src/network.ts:138-170` |
| Reserved IPv4 blocklist (missing loopback/IPv6) | `src/network.ts:42-52,184-187` |
| Cloudflare raw probe/fetch fallback | `src/network.ts:60-136` |
| Fetch bridge URL/Host/header forwarding/logging | `src/http-bridge.ts:8-21,160-186` |
| Custom TLS 1.3 server / SNI | `src/tls13-server.ts:137-196,208-395` |
| Leaf cert mint/cache/CA key | `src/leaf-cert.ts:131-214` |
| CA installed into guest trust bundle | `src/tenant.ts:287-294,419` |
| Host job global map / bridge | `src/host/bridge.ts:30-75` |
| Agent quotas/tools/uid/cwd | `src/host/agent.ts:22-29,88-108,168-192` |
| Product/UX copy | `src/site/page.html:35-80`; `README.md:1-55` |
| Host fingerprint publish | `README.md:7,96` |
| Limits table | `README.md:41-55` |
