import { DurableObject } from "cloudflare:workers";
import { Effect } from "effect";
import { applyPatch, decodePatch, validName, type Patch, type SourceFile } from "./patch";

interface Env {
  WORKSPACES: DurableObjectNamespace<SourceWorkspace>;
  TASKS: DurableObjectNamespace<EditTask>;
  DEMO_TOKEN?: string;
}

type Snapshot = { revision: number; files: SourceFile[] };
type Task = { workspace: string; taskId: string; patch: Patch };
type Commit = { revision: number; replayed: boolean };
type Outcome<T> =
  | { status: 200; body: T }
  | { status: 404 | 409 | 422; body: { error: string; currentRevision?: number } };

const conflict = (currentRevision: number) => ({
  status: 409 as const,
  body: { error: "stale revision", currentRevision },
});

export class SourceWorkspace extends DurableObject<Env> {
  private readonly sql = this.ctx.storage.sql;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.storage.transactionSync(() => {
      this.sql.exec("CREATE TABLE IF NOT EXISTS head (id INTEGER PRIMARY KEY CHECK (id = 1), revision INTEGER NOT NULL)");
      this.sql.exec("CREATE TABLE IF NOT EXISTS files (path TEXT PRIMARY KEY, content TEXT NOT NULL)");
      this.sql.exec("CREATE TABLE IF NOT EXISTS commits (task_id TEXT PRIMARY KEY, revision INTEGER NOT NULL)");
      const initialized = this.sql.exec("INSERT OR IGNORE INTO head VALUES (1, 0) RETURNING id").toArray();
      if (initialized.length > 0) {
        this.write("src/message.ts", 'export const message = "hello from revision zero";\n');
        this.write("README.md", "# Example workspace\n");
      }
    });
  }

  private write(path: string, text: string) {
    this.sql.exec("INSERT INTO files VALUES (?, ?) ON CONFLICT(path) DO UPDATE SET content = excluded.content", path, JSON.stringify(text));
  }

  snapshot(): Snapshot {
    // Synchronous reads in one turn: no other request can interleave.
    return {
      revision: this.sql.exec<{ revision: number }>("SELECT revision FROM head WHERE id = 1").one().revision,
      files: this.sql.exec<{ path: string; content: string }>("SELECT path, content FROM files ORDER BY path")
        .toArray().map(({ path, content }) => ({ path, text: JSON.parse(content) as string })),
    };
  }

  commit(taskId: string, patch: Patch): Outcome<Commit> {
    return this.ctx.storage.transactionSync(() => {
      // Only the task DO calls this method, using its immutable staged input.
      const [receipt] = this.sql.exec<{ revision: number }>("SELECT revision FROM commits WHERE task_id = ?", taskId).toArray();
      if (receipt) return { status: 200, body: { revision: receipt.revision, replayed: true } };

      const current = this.snapshot();
      if (current.revision !== patch.baseRevision) return conflict(current.revision);
      const { error } = applyPatch(current.files, patch);
      if (error) return { status: 422, body: { error } };

      for (const edit of patch.edits) {
        if (edit.op === "delete") this.sql.exec("DELETE FROM files WHERE path = ?", edit.path);
        else this.write(edit.path, edit.text);
      }
      const revision = current.revision + 1;
      this.sql.exec("UPDATE head SET revision = ? WHERE id = 1", revision);
      this.sql.exec("INSERT INTO commits VALUES (?, ?)", taskId, revision);
      return { status: 200, body: { revision, replayed: false } };
    });
  }
}

export class EditTask extends DurableObject<Env> {
  private get staged() {
    return this.ctx.storage.kv.get<Task>("staged");
  }

  private stageResult(stored: Task, requested: Task): Outcome<{ baseRevision: number }> {
    return JSON.stringify(stored) === JSON.stringify(requested)
      ? { status: 200, body: { baseRevision: stored.patch.baseRevision } }
      : { status: 409, body: { error: "task ID already has a different patch" } };
  }

  async stage(task: Task): Promise<Outcome<{ baseRevision: number }>> {
    const existing = this.staged;
    if (existing) return this.stageResult(existing, task);

    // Another task can advance the workspace between this check and writeback.
    const snapshot = await this.env.WORKSPACES.getByName(task.workspace).snapshot();
    const concurrentlyStaged = this.staged;
    if (concurrentlyStaged) return this.stageResult(concurrentlyStaged, task);
    if (snapshot.revision !== task.patch.baseRevision) return conflict(snapshot.revision);
    const { error } = applyPatch(snapshot.files, task.patch);
    if (error) return { status: 422, body: { error } };

    this.ctx.storage.kv.put("staged", task);
    return this.stageResult(task, task);
  }

  async commit(): Promise<Outcome<Commit>> {
    const task = this.staged;
    if (!task) return { status: 404, body: { error: "task has no staged patch" } };
    return this.env.WORKSPACES.getByName(task.workspace).commit(task.taskId, task.patch);
  }
}

const reply = (body: unknown, status = 200, headers?: HeadersInit) => {
  const response = Response.json(body, { status, headers });
  response.headers.set("Cache-Control", "no-store");
  return response;
};

async function authorized(request: Request, secret: string | undefined): Promise<boolean> {
  const header = request.headers.get("Authorization");
  if (!secret || !header?.startsWith("Bearer ")) return false;
  const digest = (value: string) => crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  const [expected, actual] = await Promise.all([digest(secret), digest(header.slice(7))]);
  return crypto.subtle.timingSafeEqual(expected, actual);
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (!await authorized(request, env.DEMO_TOKEN)) {
      return reply({ error: "unauthorized" }, 401, { "WWW-Authenticate": 'Bearer realm="do-edits"' });
    }

    const segments = new URL(request.url).pathname.split("/");
    const [, resource, workspace, tasks, taskId, action] = segments;
    if (resource === "workspaces" && validName(workspace ?? "")) {
      if (segments.length === 3 && request.method === "GET") {
        return reply(await env.WORKSPACES.getByName(workspace).snapshot());
      }
      if (tasks === "tasks" && validName(taskId ?? "") && request.method === "POST") {
        const stub = env.TASKS.getByName(`${workspace}/${taskId}`);
        if (segments.length === 5) {
          return Effect.runPromise(decodePatch(request).pipe(Effect.matchEffect({
            onFailure: ({ status, error }) => Effect.succeed(reply({ error }, status)),
            onSuccess: (patch) => Effect.promise(async () => {
              const result = await stub.stage({ workspace, taskId, patch });
              return reply(result.body, result.status);
            }),
          })));
        }
        if (segments.length === 6 && action === "commit") {
          const result = await stub.commit();
          return reply(result.body, result.status);
        }
      }
    }
    return reply({ error: "not found" }, 404);
  },
} satisfies ExportedHandler<Env>;
