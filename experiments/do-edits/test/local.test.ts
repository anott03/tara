import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

const projectDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const wranglerBin = path.join(projectDir, "node_modules", "wrangler", "bin", "wrangler.js");
const token = "local-test-token";

let server: ChildProcess | undefined;
let baseUrl: string;
let persistDir: string;
let serverLog = "";

async function freePort() {
  const probe = createServer();
  await new Promise<void>((resolve, reject) => {
    probe.once("error", reject);
    probe.listen(0, "127.0.0.1", resolve);
  });
  const address = probe.address();
  await new Promise<void>((resolve) => probe.close(() => resolve()));
  assert.ok(address && typeof address !== "string");
  return address.port;
}

async function waitForServer(url: string, child: ChildProcess) {
  const deadline = Date.now() + 30_000;
  let exited = false;
  child.once("exit", () => {
    exited = true;
  });
  while (Date.now() < deadline) {
    if (exited) throw new Error(`wrangler exited early:\n${serverLog}`);
    try {
      const response = await fetch(`${url}/workspaces/ready`, {
        headers: { Authorization: `Bearer ${token}` },
        signal: AbortSignal.timeout(1000),
      });
      if (response.ok) return;
    } catch {
      // Server is still starting.
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(`wrangler did not become ready:\n${serverLog}`);
}

async function startServer() {
  const port = await freePort();
  const url = `http://127.0.0.1:${port}`;
  serverLog = "";
  const child = spawn(
    process.execPath,
    [
      wranglerBin,
      "dev",
      "--local",
      "--ip",
      "127.0.0.1",
      "--port",
      String(port),
      "--var",
      `DEMO_TOKEN:${token}`,
      "--persist-to",
      persistDir,
      "--log-level",
      "error",
      "--show-interactive-dev-session=false",
    ],
    {
      cwd: projectDir,
      detached: true,
      env: {
        ...process.env,
        CI: "1",
        WRANGLER_HIDE_BANNER: "true",
        WRANGLER_SEND_METRICS: "false",
      },
      stdio: ["ignore", "pipe", "pipe"],
    },
  );
  child.stdout.on("data", (chunk) => (serverLog += chunk));
  child.stderr.on("data", (chunk) => (serverLog += chunk));
  try {
    await waitForServer(url, child);
  } catch (error) {
    await stopServer(child);
    throw error;
  }
  return { child, url };
}

async function stopServer(child?: ChildProcess) {
  if (!child?.pid || child.exitCode !== null || child.signalCode !== null) return;
  try {
    process.kill(-child.pid, "SIGTERM");
  } catch {
    child.kill("SIGTERM");
  }
  await Promise.race([
    new Promise((resolve) => child.once("exit", resolve)),
    new Promise((resolve) => setTimeout(resolve, 3_000)),
  ]);
  if (child.exitCode === null) {
    try {
      process.kill(-child.pid, "SIGKILL");
    } catch {
      child.kill("SIGKILL");
    }
  }
}

before(async () => {
  persistDir = await mkdtemp(path.join(tmpdir(), "do-edits-test-"));
  const started = await startServer();
  server = started.child;
  baseUrl = started.url;
});

after(async () => {
  await stopServer(server);
  if (persistDir) await rm(persistDir, { recursive: true, force: true });
});

interface Options {
  method?: string;
  body?: unknown;
  rawBody?: string | Uint8Array<ArrayBuffer>;
  authToken?: string | null;
}

async function api(pathname: string, { method = "GET", body, rawBody, authToken = token }: Options = {}) {
  const headers: Record<string, string> = {};
  if (authToken !== null) headers.Authorization = `Bearer ${authToken}`;
  let payload;
  if (rawBody !== undefined) {
    payload = rawBody;
  } else if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    payload = JSON.stringify(body);
  }
  const response = await fetch(`${baseUrl}${pathname}`, { method, headers, body: payload });
  const text = await response.text();
  let json;
  try {
    json = JSON.parse(text);
  } catch {
    json = undefined;
  }
  return { status: response.status, headers: response.headers, json, text };
}

const stage = (workspace: string, taskId: string, patch: object) =>
  api(`/workspaces/${workspace}/tasks/${taskId}`, { method: "POST", body: patch });
const commit = (workspace: string, taskId: string) =>
  api(`/workspaces/${workspace}/tasks/${taskId}/commit`, { method: "POST" });
const snapshot = (workspace: string) => api(`/workspaces/${workspace}`);

test("requires bearer auth and serves the seeded snapshot", async () => {
  const missing = await api("/workspaces/auth", { authToken: null });
  assert.equal(missing.status, 401);
  assert.equal(missing.headers.get("www-authenticate"), 'Bearer realm="do-edits"');
  assert.equal(missing.headers.get("cache-control"), "no-store");
  assert.deepEqual(missing.json, { error: "unauthorized" });

  const wrong = await api("/workspaces/auth", { authToken: "wrong" });
  assert.equal(wrong.status, 401);

  const initial = await snapshot("auth");
  assert.equal(initial.status, 200);
  assert.equal(initial.headers.get("cache-control"), "no-store");
  assert.deepEqual(initial.json, {
    revision: 0,
    files: [
      { path: "README.md", text: "# Example workspace\n" },
      { path: "src/message.ts", text: 'export const message = "hello from revision zero";\n' },
    ],
  });

  assert.equal((await snapshot("Not_Valid")).status, 404);
  assert.equal((await stage("auth", "Not_Valid", { baseRevision: 0, edits: [] })).status, 404);
  assert.equal((await api("/workspaces/auth", { method: "POST" })).status, 404);
  assert.equal((await api("/workspaces/auth/tasks/t/commit")).status, 404);
});

test("stages immutably, commits atomically, and replays idempotently", async () => {
  const patch = {
    baseRevision: 0,
    edits: [
      { op: "create", path: "notes.txt", text: "v1\n" },
      { op: "replace", path: "README.md", text: "# Edited\n" },
      { op: "delete", path: "src/message.ts" },
    ],
  };

  assert.deepEqual((await stage("lifecycle", "task-1", patch)).json, { baseRevision: 0 });
  // Staging must not mutate the workspace.
  assert.equal((await snapshot("lifecycle")).json.revision, 0);

  // Same task + same patch is an idempotent retry.
  const retriedStage = await stage("lifecycle", "task-1", patch);
  assert.equal(retriedStage.status, 200);
  assert.deepEqual(retriedStage.json, { baseRevision: 0 });

  // Same task + different patch is rejected.
  const changedStage = await stage("lifecycle", "task-1", {
    baseRevision: 0,
    edits: [{ op: "create", path: "other.txt", text: "x" }],
  });
  assert.equal(changedStage.status, 409);
  assert.equal(changedStage.json.error, "task ID already has a different patch");

  const firstCommit = await commit("lifecycle", "task-1");
  assert.equal(firstCommit.status, 200);
  assert.deepEqual(firstCommit.json, { revision: 1, replayed: false });

  const afterCommit = await snapshot("lifecycle");
  assert.deepEqual(afterCommit.json, {
    revision: 1,
    files: [
      { path: "README.md", text: "# Edited\n" },
      { path: "notes.txt", text: "v1\n" },
    ],
  });

  // Replaying a commit returns the original receipt without advancing state.
  const replay = await commit("lifecycle", "task-1");
  assert.equal(replay.status, 200);
  assert.deepEqual(replay.json, { revision: 1, replayed: true });
  assert.equal((await snapshot("lifecycle")).json.revision, 1);

  // The receipt stays tied to the original revision even after later commits.
  const next = { baseRevision: 1, edits: [{ op: "create", path: "second.txt", text: "2" }] };
  assert.equal((await stage("lifecycle", "task-2", next)).status, 200);
  assert.deepEqual((await commit("lifecycle", "task-2")).json, { revision: 2, replayed: false });
  assert.deepEqual((await commit("lifecycle", "task-1")).json, { revision: 1, replayed: true });

  // Committing an unknown task is a 404.
  const missing = await commit("lifecycle", "never-staged");
  assert.equal(missing.status, 404);
  assert.equal(missing.json.error, "task has no staged patch");
});

test("rejects stale stages and stale commits with the current revision", async () => {
  const staleStage = await stage("conflicts", "stale-stage", {
    baseRevision: 5,
    edits: [{ op: "create", path: "a.txt", text: "a" }],
  });
  assert.equal(staleStage.status, 409);
  assert.deepEqual(staleStage.json, { error: "stale revision", currentRevision: 0 });

  // A rejected stage does not reserve the task ID.
  const recoveredStage = await stage("conflicts", "stale-stage", {
    baseRevision: 0,
    edits: [{ op: "create", path: "a.txt", text: "a" }],
  });
  assert.equal(recoveredStage.status, 200);

  const taskA = { baseRevision: 0, edits: [{ op: "create", path: "left.txt", text: "L" }] };
  const taskB = { baseRevision: 0, edits: [{ op: "create", path: "right.txt", text: "R" }] };
  assert.equal((await stage("conflicts", "task-a", taskA)).status, 200);
  assert.equal((await stage("conflicts", "task-b", taskB)).status, 200);

  assert.deepEqual((await commit("conflicts", "task-a")).json, { revision: 1, replayed: false });

  const staleCommit = await commit("conflicts", "task-b");
  assert.equal(staleCommit.status, 409);
  assert.deepEqual(staleCommit.json, { error: "stale revision", currentRevision: 1 });

  const afterConflict = await snapshot("conflicts");
  assert.equal(afterConflict.json.revision, 1);
  assert.deepEqual(
    afterConflict.json.files.map((file: { path: string }) => file.path),
    ["README.md", "left.txt", "src/message.ts"],
  );

  // The stale task stays uncommitted, so retrying the commit still conflicts.
  const retriedCommit = await commit("conflicts", "task-b");
  assert.equal(retriedCommit.status, 409);
  assert.deepEqual(retriedCommit.json, { error: "stale revision", currentRevision: 1 });

  // A fresh task ID based on the new revision succeeds.
  const fresh = {
    baseRevision: 1,
    edits: [{ op: "create", path: "right.txt", text: "R" }],
  };
  assert.equal((await stage("conflicts", "task-c", fresh)).status, 200);
  assert.deepEqual((await commit("conflicts", "task-c")).json, { revision: 2, replayed: false });

  const nowStale = await stage("conflicts", "task-d", {
    baseRevision: 1,
    edits: [{ op: "create", path: "late.txt", text: "late" }],
  });
  assert.equal(nowStale.status, 409);
  assert.deepEqual(nowStale.json, { error: "stale revision", currentRevision: 2 });
});

test("serializes concurrent commits so only one wins a revision", async () => {
  assert.equal(
    (await stage("concurrent", "left", {
      baseRevision: 0,
      edits: [{ op: "create", path: "left.txt", text: "L" }],
    })).status,
    200,
  );
  assert.equal(
    (await stage("concurrent", "right", {
      baseRevision: 0,
      edits: [{ op: "create", path: "right.txt", text: "R" }],
    })).status,
    200,
  );

  const results = await Promise.all([commit("concurrent", "left"), commit("concurrent", "right")]);
  const statuses = results.map((result) => result.status).sort();
  assert.deepEqual(statuses, [200, 409]);
  const winner = results.find((result) => result.status === 200);
  const loser = results.find((result) => result.status === 409);
  assert.ok(winner && loser);
  assert.deepEqual(winner.json, { revision: 1, replayed: false });
  assert.deepEqual(loser.json, { error: "stale revision", currentRevision: 1 });

  const state = await snapshot("concurrent");
  assert.equal(state.json.revision, 1);
  const created = (state.json.files as { path: string }[]).map(({ path }) => path).filter((path) => path.endsWith(".txt"));
  assert.equal(created.length, 1);
  assert.ok(created[0] === "left.txt" || created[0] === "right.txt");

  assert.equal(
    (await stage("concurrent", "same", {
      baseRevision: 1,
      edits: [{ op: "create", path: "same.txt", text: "S" }],
    })).status,
    200,
  );
  const sameResults = await Promise.all([commit("concurrent", "same"), commit("concurrent", "same")]);
  assert.deepEqual(sameResults.map((result) => result.status), [200, 200]);
  assert.deepEqual(
    sameResults.map((result) => result.json).sort((a, b) => Number(a.replayed) - Number(b.replayed)),
    [
      { revision: 2, replayed: false },
      { revision: 2, replayed: true },
    ],
  );
  assert.equal((await snapshot("concurrent")).json.revision, 2);
});

test("validates patch shape, body limits, paths, and workspace limits", async () => {
  const valid = { baseRevision: 0, edits: [{ op: "create", path: "ok.txt", text: "ok" }] };

  const malformed = await api("/workspaces/validation/tasks/bad", {
    method: "POST",
    rawBody: "{",
    body: undefined,
  });
  assert.equal(malformed.status, 400);
  assert.equal(malformed.json.error, "expected a valid UTF-8 JSON patch body");

  const invalidUtf8 = await api("/workspaces/validation/tasks/bad", {
    method: "POST",
    rawBody: Buffer.from([0xff, 0xfe]),
  });
  assert.equal(invalidUtf8.status, 400);
  assert.equal(invalidUtf8.json.error, "expected a valid UTF-8 JSON patch body");

  const tooLarge = await api("/workspaces/validation/tasks/bad", {
    method: "POST",
    rawBody: JSON.stringify({ ...valid, padding: "x".repeat(128 * 1024) }),
  });
  assert.equal(tooLarge.status, 413);
  assert.equal(tooLarge.json.error, "patch body exceeds 128 KiB");

  const invalidShapes = [
    { ...valid, extra: true },
    { baseRevision: -1, edits: valid.edits },
    { baseRevision: 0, edits: [] },
    { baseRevision: 0, edits: Array.from({ length: 17 }, (_, i) => ({ op: "create", path: `f${i}.txt`, text: "x" })) },
    { baseRevision: 0, edits: [{ op: "create", path: "../escape.txt", text: "x" }] },
    { baseRevision: 0, edits: [{ op: "create", path: "a//b.txt", text: "x" }] },
    { baseRevision: 0, edits: [{ op: "create", path: "big.txt", text: "x".repeat(16 * 1024 + 1) }] },
    { baseRevision: 0, edits: [{ op: "create", path: "a.txt", text: "x" }, { op: "delete", path: "a.txt" }] },
  ];
  for (const patch of invalidShapes) {
    const result = await api("/workspaces/validation/tasks/bad", { method: "POST", body: patch });
    assert.equal(result.status, 400, JSON.stringify(patch).slice(0, 120));
  }

  const semanticCases = [
    [
      "create-existing",
      { op: "create", path: "README.md", text: "x" },
      "cannot create README.md: already exists",
    ],
    [
      "replace-missing",
      { op: "replace", path: "missing.txt", text: "x" },
      "cannot replace missing.txt: not found",
    ],
    [
      "delete-missing",
      { op: "delete", path: "missing.txt" },
      "cannot delete missing.txt: not found",
    ],
    [
      "collision",
      { op: "create", path: "src", text: "x" },
      "file/directory collision at src/message.ts",
    ],
  ] as const;
  for (const [taskId, edit, error] of semanticCases) {
    const result = await stage("validation", taskId, { baseRevision: 0, edits: [edit] });
    assert.equal(result.status, 422, taskId);
    assert.deepEqual(result.json, { error });
  }

  // Semantic rejection also does not reserve the task ID.
  assert.equal(
    (await stage("validation", "create-existing", valid)).status,
    200,
  );

  const oversized = {
    baseRevision: 0,
    edits: Array.from({ length: 5 }, (_, i) => ({
      op: "create",
      path: `large-${i}.txt`,
      text: "x".repeat(16 * 1024),
    })),
  };
  const oversizedResult = await stage("validation", "oversized", oversized);
  assert.equal(oversizedResult.status, 422);
  assert.deepEqual(oversizedResult.json, { error: "workspace size limit exceeded" });
});

test("persists workspace state and commit receipts across a server restart", async () => {
  const text = 'export const message = "written by a task";\n';
  const patch = {
    baseRevision: 0,
    edits: [{ op: "replace", path: "src/message.ts", text }],
  };
  assert.equal((await stage("restart", "a", patch)).status, 200);
  assert.equal((await stage("restart", "b", patch)).status, 200);
  assert.deepEqual((await commit("restart", "a")).json, { revision: 1, replayed: false });
  const staleBefore = await commit("restart", "b");
  assert.equal(staleBefore.status, 409);
  assert.equal(staleBefore.json.currentRevision, 1);

  // Stop the worker process and start a fresh one against the same persisted state.
  await stopServer(server);
  const started = await startServer();
  server = started.child;
  baseUrl = started.url;

  const afterRestart = await snapshot("restart");
  assert.equal(afterRestart.status, 200);
  assert.equal(afterRestart.json.revision, 1);
  assert.ok(
    afterRestart.json.files.some((file: { path: string; text: string }) => file.path === "src/message.ts" && file.text === text),
  );

  // Commit receipts survive the restart, so replay is still idempotent.
  assert.deepEqual((await commit("restart", "a")).json, { revision: 1, replayed: true });
  const staleAfter = await commit("restart", "b");
  assert.equal(staleAfter.status, 409);
  assert.equal(staleAfter.json.currentRevision, 1);

  // The immutable staged task also survives the restart.
  assert.deepEqual((await stage("restart", "a", patch)).json, { baseRevision: 0 });
});
