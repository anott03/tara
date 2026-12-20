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
- Treat Rex in unkernel as a bounded guest experiment until hosted Workers resource limits and client attachment are verified.
