import { Data, Effect, Schema } from "effect";

const path = Schema.String.check(
  Schema.isMaxLength(160),
  Schema.isPattern(/^(?:[A-Za-z0-9_-][A-Za-z0-9._-]*\/)*[A-Za-z0-9_-][A-Za-z0-9._-]*$/),
);
const text = Schema.String.check(Schema.isMaxLength(16 * 1024));
const edit = Schema.Union([
  Schema.Struct({ op: Schema.Literal("create"), path, text }),
  Schema.Struct({ op: Schema.Literal("replace"), path, text }),
  Schema.Struct({ op: Schema.Literal("delete"), path }),
]);
const patch = Schema.Struct({
  baseRevision: Schema.Int.check(Schema.isGreaterThanOrEqualTo(0)),
  edits: Schema.Array(edit).check(Schema.isMinLength(1), Schema.isMaxLength(16)),
});

export type Patch = typeof patch.Type;
export type SourceFile = { path: string; text: string };
export const validName = (value: string) => /^[a-z0-9][a-z0-9-]{0,47}$/.test(value);

class BadPatch extends Data.TaggedError("BadPatch")<{
  status: 400 | 413;
  error: string;
}> {}

const maxRequestBytes = 128 * 1024;

async function readJson(request: Request): Promise<unknown> {
  const reader = request.body?.getReader();
  if (!reader) throw new BadPatch({ status: 400, error: "expected a JSON patch body" });
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let size = 0;
  let body = "";
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > maxRequestBytes) {
        throw new BadPatch({ status: 413, error: "patch body exceeds 128 KiB" });
      }
      body += decoder.decode(value, { stream: true });
    }
    return JSON.parse(body + decoder.decode());
  } finally {
    await reader.cancel().catch(() => undefined);
    reader.releaseLock();
  }
}

export function decodePatch(request: Request) {
  return Effect.tryPromise({
    try: () => readJson(request),
    catch: (cause) => cause instanceof BadPatch
      ? cause
      : new BadPatch({ status: 400, error: "expected a valid UTF-8 JSON patch body" }),
  }).pipe(
    Effect.flatMap(Schema.decodeUnknownEffect(patch, { onExcessProperty: "error" })),
    Effect.catchTag("SchemaError", () =>
      Effect.fail(new BadPatch({ status: 400, error: "invalid baseRevision, edits, path, or text" }))),
    Effect.filterOrFail(
      (value) => new Set(value.edits.map(({ path }) => path)).size === value.edits.length,
      () => new BadPatch({ status: 400, error: "patch contains duplicate paths" }),
    ),
  );
}

export function applyPatch(current: readonly SourceFile[], { edits }: Patch) {
  const files = new Map(current.map(({ path, text }) => [path, text]));
  for (const edit of edits) {
    if ((edit.op === "create") === files.has(edit.path)) {
      return { error: `cannot ${edit.op} ${edit.path}: ${edit.op === "create" ? "already exists" : "not found"}` };
    }
    if (edit.op === "delete") files.delete(edit.path);
    else files.set(edit.path, edit.text);
  }

  let size = 0;
  for (const [path, text] of files) {
    size += text.length;
    for (let slash = path.indexOf("/"); slash !== -1; slash = path.indexOf("/", slash + 1)) {
      if (files.has(path.slice(0, slash))) return { error: `file/directory collision at ${path}` };
    }
  }
  if (files.size > 32 || size > 64 * 1024) return { error: "workspace size limit exceeded" };
  return {};
}
