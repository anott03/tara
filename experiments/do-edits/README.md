# DO-only conflict-aware editing prototype

A small Cloudflare Worker that stages and commits file patches against a
per-workspace revision, using **only Durable Objects** for state:

- `SourceWorkspace` (SQLite-backed DO): owns the workspace head revision, files,
  and an idempotency receipt per committed task. Each workspace is one DO, so
  commits are serialized by the DO runtime and `transactionSync`.
- `EditTask` (SQLite-backed DO using the storage KV API): keyed by
  `<workspace>/<taskId>`, stores one
  immutable staged `{ workspace, taskId, patch }` and forwards commits to the
  workspace DO.

No D1, KV namespace, R2, or external database is involved. No cloud profile or
deploy is needed to run or test it locally.

## Run and test

Prerequisites used here: Node 24.22.3 and pnpm 10.34.9.

```sh
pnpm check        # tsc --noEmit
pnpm test         # spawns local wrangler on an ephemeral port, runs test/local.test.ts
pnpm dev          # wrangler dev --local --ip 127.0.0.1 (set DEMO_TOKEN)
pnpm dev:alchemy  # alchemy dev local provider on http://localhost:8787 (set DEMO_TOKEN)
```

For example, with the local dev server running:

```sh
pnpm dev --var DEMO_TOKEN:secret
# or: DEMO_TOKEN=secret pnpm dev:alchemy

curl -H 'Authorization: Bearer secret' http://127.0.0.1:8787/workspaces/demo
curl -X POST -H 'Authorization: Bearer secret' -H 'Content-Type: application/json' \
  --data '{"baseRevision":0,"edits":[{"op":"create","path":"notes.txt","text":"hi\n"}]}' \
  http://127.0.0.1:8787/workspaces/demo/tasks/t1
curl -X POST -H 'Authorization: Bearer secret' \
  http://127.0.0.1:8787/workspaces/demo/tasks/t1/commit
```

`pnpm test` starts `wrangler dev --local` with a temporary `--persist-to`
directory, injects `DEMO_TOKEN` with `--var`, and shuts the process group down
afterwards. It exercises the real DO SQLite/KV bindings over HTTP:

1. bearer auth and seeded snapshot;
2. immutable staging, atomic commit, replay/idempotency;
3. stale-stage and stale-commit `409` responses with `currentRevision`;
4. concurrent commits on the same base (exactly one wins);
5. schema, UTF-8/body-size, path/collision, and workspace-size validation;
6. persistence of workspace state, staged tasks, and commit receipts across a
   full local worker restart against the same `--persist-to` directory.

`pnpm dev:alchemy` was also smoke-tested end to end (snapshot, stage, commit)
with no cloud profile: Alchemy plans locally, starts workerd, and serves on
`http://localhost:8787`.

## API

All routes require `Authorization: Bearer <DEMO_TOKEN>` and return
`Cache-Control: no-store`. A missing/incorrect token is `401` with
`WWW-Authenticate: Bearer realm="do-edits"`.

- `GET /workspaces/:workspace` → `{ revision, files: [{ path, text }] }`
- `POST /workspaces/:workspace/tasks/:taskId`
  - Body: `{ baseRevision, edits: [{ op: "create"|"replace"|"delete", path, text? }] }`
  - Validates against a snapshot and stages the immutable task.
  - Success: `200 { baseRevision }`
  - Same task ID + identical patch: `200` (idempotent retry)
  - Same task ID + different patch: `409 { error }`
  - Stale base revision: `409 { error: "stale revision", currentRevision }`
  - Semantic patch error: `422 { error }`
- `POST /workspaces/:workspace/tasks/:taskId/commit`
  - Success: `200 { revision, replayed: false }`
  - Replay of an already-committed task: `200 { revision, replayed: true }`
    (returns the original receipt revision even if the workspace has advanced)
  - Stale base revision: `409 { error: "stale revision", currentRevision }`
  - No staged task: `404 { error }`

Patch/workspace limits: request body ≤ 128 KiB, 1–16 edits per patch, unique
paths, path pattern `segment(/segment)*` (max 160 chars, no traversal/absolute
paths), text ≤ 16 KiB per edit, at most 32 files, and total stored text ≤ 64 KiB
(JavaScript string length, i.e. UTF-16 code units). `create` requires a missing
path, `replace`/`delete` require an existing path, and file/directory path
collisions are rejected.

## Conflict and idempotency behavior

- **Optimistic staging:** `EditTask.stage` reads the workspace snapshot, checks
  `baseRevision`, and validates the patch before persisting it. It also rechecks
  its staged KV entry after the snapshot call in case a concurrent request
  staged the same task ID. A failed stage does not reserve the task ID.
- **Authoritative commit:** `SourceWorkspace.commit` runs inside
  `ctx.storage.transactionSync`. It first checks the `commits(task_id)` receipt,
  then compares `patch.baseRevision` with the current head, applies the patch,
  increments the revision, and writes the receipt in one transaction.
- **Replay safety:** a task ID maps to exactly one immutable patch. Replaying its
  commit never applies the patch twice and returns the original revision with
  `replayed: true`. A stale task that was staged but never committed remains
  uncommitted; retrying its commit still returns `409` until a new task ID is
  staged from the new revision (there is no automatic rebase/merge).
- **Concurrency:** two tasks staged at the same revision can both stage
  successfully; when committed concurrently, the DO serializes them, one gets
  `200` and the other gets `409` with the winner's revision.
- **Auth:** `DEMO_TOKEN` is compared as SHA-256 digests with
  `crypto.subtle.timingSafeEqual`; an unset token rejects every request.

## Findings and environment notes

- **Alchemy/Effect versions:** `alchemy@2.0.0-beta.88` and
  `@alchemy.run/cloudflare@2.0.0-beta.88` declare peer `effect: ~4.2.0`;
  `@effect/platform-node@4.2.1` requires `effect: ^4.2.1`. The `~4.2.0`
  specifiers in `package.json` resolved to **Effect 4.2.1** in the pnpm lockfile,
  which satisfies both. `pnpm check` passes with Effect 4.2.1 and TypeScript
  5.9.3.
- **Alchemy async-worker bindings:** for this plain `fetch`/class-DO worker,
  Durable Object namespaces and `Config.Redacted("DEMO_TOKEN")` are declared in
  the Worker's `env` prop in `alchemy.run.ts`. `Cloudflare.DurableObject<T>`
  defaults `className` to the binding name, matching the exported
  `SourceWorkspace`/`EditTask` classes, and `storage: "sqlite"` matches
  `wrangler.toml`'s `new_sqlite_classes` migration.
- **Local behavior verified:** `ctx.storage.transactionSync`, `ctx.storage.sql`,
  and `ctx.storage.kv` work under local workerd; `wrangler dev --local` and
  `alchemy dev` both run without cloud credentials. `alchemy dev` writes local
  state under `.alchemy/` (gitignored), while the test suite uses a temporary
  persistence directory.
- **Prototype limitations:** a single shared bearer token; no workspace
  listing/deletion or paginated snapshot; no automatic conflict rebase; staged
  tasks and commit receipts are never expired, so both tables grow without
  bound; text is stored as JSON strings and limits count UTF-16 code units, not
  UTF-8 bytes; no binary files.
