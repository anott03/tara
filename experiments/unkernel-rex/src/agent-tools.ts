// Tools for the coding agent (src/agent.ts). The agent runs in its own
// Durable Object; every tool acts on the Rex guest through
// RexMachine.guestExec(), which owns the guest and its filesystem. Paths and
// text always travel as script arguments or stdin, never inside the script.

import { defineTool } from "@earendil-works/pi-durable";
import type { ToolExecutionResult, ToolRegistration } from "@earendil-works/pi-durable";
import { bool, int, obj, opt, str } from "@earendil-works/pi-schema";
import type { GuestExecRequest, GuestExecResult } from "./guest-exec.ts";

export type GuestExec = (request: GuestExecRequest) => Promise<GuestExecResult>;

const maxReadLines = 2000;
const maxListEntries = 500;
const maxGrepLines = 200;

/** BusyBox awk and find take `--` as a file name, so protect leading dashes the portable way. */
function safePath(path: string) {
  return path.startsWith("-") ? `./${path}` : path;
}

function text(output: string, isError = false): ToolExecutionResult {
  return { output: [{ type: "text", text: output || "(no output)" }], ...(isError ? { isError: true } : null) };
}

/** A command's outcome as the model sees it: output, then the exit status when it failed. */
function report(result: GuestExecResult): ToolExecutionResult {
  const parts = [result.stdout.trimEnd(), result.stderr.trimEnd()].filter(Boolean);
  const failed = result.exitCode !== 0;
  if (failed) {
    parts.push(result.timedOut
      ? "[timed out]"
      : `[exit ${result.exitCode ?? `signal ${result.signal ?? "?"}`}]`);
  }
  return text(parts.join("\n"), failed);
}

const ReadFile = obj({
  path: str({ description: "File path, absolute or relative to /home/user" }),
  offset: opt(int({ description: "First line to read, 1-based. Default 1", minimum: 1 })),
  limit: opt(int({ description: `Most lines to read. Default and maximum ${maxReadLines}`, minimum: 1 })),
});

const WriteFile = obj({
  path: str({ description: "File path, absolute or relative to /home/user. Parent directories are created" }),
  content: str({ description: "The complete new file content" }),
});

const EditFile = obj({
  path: str({ description: "File path, absolute or relative to /home/user" }),
  old_text: str({ description: "Exact text to replace, including whitespace. Must occur exactly once unless replace_all" }),
  new_text: str({ description: "Replacement text" }),
  replace_all: opt(bool({ description: "Replace every occurrence. Default false" })),
});

const ListFiles = obj({
  path: opt(str({ description: "Directory. Default /home/user" })),
  depth: opt(int({ description: "How many levels deep. Default 2", minimum: 1, maximum: 6 })),
});

const Grep = obj({
  pattern: str({ description: "Extended regular expression (grep -E)" }),
  path: opt(str({ description: "File or directory to search. Default /home/user" })),
});

const Run = obj({
  command: str({ description: "Shell command (POSIX sh). Use start_process instead for servers and anything long-running" }),
  cwd: opt(str({ description: "Working directory. Default /home/user" })),
  timeout_seconds: opt(int({ description: "Kill the command after this long. Default 120, maximum 900", minimum: 1, maximum: 900 })),
});

const StartProcess = obj({
  name: str({ description: "Session name, letters, digits, dashes and underscores", pattern: "^[A-Za-z0-9_-]{1,40}$" }),
  command: str({ description: "Shell command to run in the background, such as a dev server" }),
  cwd: opt(str({ description: "Working directory. Default /home/user" })),
});

const ProcessName = obj({
  name: str({ description: "Session name given to start_process", pattern: "^[A-Za-z0-9_-]{1,40}$" }),
});

const ProcessOutput = obj({
  name: str({ description: "Session name given to start_process", pattern: "^[A-Za-z0-9_-]{1,40}$" }),
  lines: opt(int({ description: "Last lines of output to show. Default 100", minimum: 1, maximum: 2000 })),
});

export function rexTools(exec: GuestExec): Array<ToolRegistration> {
  /** Read a whole file exactly, for edits. */
  async function readExact(path: string): Promise<{ ok: true; content: string } | { ok: false; error: ToolExecutionResult }> {
    const result = await exec({ script: 'cat "$1"', args: [safePath(path)], maxOutputBytes: 8 * 1024 * 1024 });
    if (result.exitCode !== 0) {
      return { ok: false, error: report(result) };
    }
    return { ok: true, content: result.stdout };
  }

  /** Replace a file atomically: write a sibling temp file, then rename it. */
  async function writeExact(path: string, content: string): Promise<GuestExecResult> {
    return exec({
      script: 'p="$1"; mkdir -p "$(dirname "$p")" && t="$p.agent-tmp.$$" && cat > "$t" && mv -f "$t" "$p"',
      args: [safePath(path)],
      input: content,
    });
  }

  const tools = [
    defineTool({
      name: "read_file",
      description: "Read a text file from the Linux machine, with line numbers.",
      parameters: ReadFile,
      replay: "safe",
      async execute({ path, offset, limit }) {
        const first = offset ?? 1;
        const last = first + Math.min(limit ?? maxReadLines, maxReadLines) - 1;
        const result = await exec({
          script: String.raw`awk -v s="$2" -v e="$3" 'NR>=s && NR<=e { printf "%6d\t%s\n", NR, $0 } END { if (NR > e) printf "[%d more lines; continue with offset %d]\n", NR - e, e + 1 }' "$1"`,
          args: [safePath(path), String(first), String(last)],
          maxOutputBytes: 256 * 1024,
        });
        return report(result);
      },
    }),
    defineTool({
      name: "write_file",
      description: "Create or overwrite a file with the given content.",
      parameters: WriteFile,
      replay: "safe",
      async execute({ path, content }) {
        const result = await writeExact(path, content);
        return result.exitCode === 0 ? text(`Wrote ${content.length} characters to ${path}`) : report(result);
      },
    }),
    defineTool({
      name: "edit_file",
      description: "Replace exact text in a file. old_text must match the file exactly, including indentation.",
      parameters: EditFile,
      // Not replay-safe: a rerun after the edit landed would no longer find old_text.
      async execute({ path, old_text: oldText, new_text: newText, replace_all: replaceAll }) {
        if (!oldText) {
          return text("old_text must not be empty", true);
        }
        const read = await readExact(path);
        if (!read.ok) {
          return read.error;
        }
        const count = read.content.split(oldText).length - 1;
        if (count === 0) {
          return text(`old_text was not found in ${path}`, true);
        }
        if (count > 1 && !replaceAll) {
          return text(`old_text occurs ${count} times in ${path}; add surrounding context or set replace_all`, true);
        }
        const updated = replaceAll
          ? read.content.split(oldText).join(newText)
          : read.content.replace(oldText, () => newText);
        const result = await writeExact(path, updated);
        return result.exitCode === 0
          ? text(`Replaced ${replaceAll ? count : 1} occurrence${count === 1 || !replaceAll ? "" : "s"} in ${path}`)
          : report(result);
      },
    }),
    defineTool({
      name: "list_files",
      description: "List files and directories (skips .git and node_modules).",
      parameters: ListFiles,
      replay: "safe",
      async execute({ path, depth }) {
        const result = await exec({
          script: `find "$1" -maxdepth "$2" \\( -name .git -o -name node_modules \\) -prune -o -print | sort | head -n ${maxListEntries}`,
          args: [safePath(path ?? "/home/user"), String(depth ?? 2)],
        });
        return report(result);
      },
    }),
    defineTool({
      name: "grep",
      description: "Search file contents recursively with an extended regular expression. Returns file:line:text.",
      parameters: Grep,
      replay: "safe",
      async execute({ pattern, path }) {
        const result = await exec({
          // BusyBox grep has no --exclude-dir. No matches is not an error;
          // anything grep printed to stderr (a bad pattern or path) is.
          script: String.raw`err=$(mktemp); grep -rnE -e "$1" "$2" 2>"$err" | grep -vE '/(\.git|node_modules)/' | head -n "$3"
            if [ -s "$err" ]; then cat "$err" >&2; rm -f "$err"; exit 2; fi; rm -f "$err"`,
          args: [pattern, safePath(path ?? "/home/user"), String(maxGrepLines)],
        });
        if (result.exitCode !== 0) {
          return report(result);
        }
        return result.stdout.trim() ? report(result) : text("No matches");
      },
    }),
    defineTool({
      name: "run",
      description: "Run a shell command on the Linux machine and return its output. For commands that finish; use start_process for servers.",
      parameters: Run,
      async execute({ command, cwd, timeout_seconds: timeoutSeconds }) {
        const result = await exec({
          script: command,
          ...(cwd ? { cwd } : null),
          timeoutMs: (timeoutSeconds ?? 120) * 1000,
        });
        return report(result);
      },
    }),
    defineTool({
      name: "start_process",
      description: "Start a long-running command (such as a dev server) in a named Rex session. It keeps running after this call; the user can attach to it in Rex. Read its output with process_output.",
      parameters: StartProcess,
      async execute({ name, command, cwd }) {
        const result = await exec({
          script: 'cd -- "$3" && rex new "$1" -- sh -c "$2"',
          args: [name, command, cwd ?? "/home/user"],
          timeoutMs: 60_000,
        });
        return result.exitCode === 0 ? text(`Started ${name}. Read its output with process_output.`) : report(result);
      },
    }),
    defineTool({
      name: "process_output",
      description: "Show the recent output of a session started with start_process.",
      parameters: ProcessOutput,
      replay: "safe",
      async execute({ name, lines }) {
        const result = await exec({
          script: 'rex capture -s "$1" | tail -n "$2"',
          args: [name, String(lines ?? 100)],
          timeoutMs: 60_000,
        });
        return report(result);
      },
    }),
    defineTool({
      name: "stop_process",
      description: "Stop a session started with start_process.",
      parameters: ProcessName,
      async execute({ name }) {
        const result = await exec({ script: 'rex kill "$1"', args: [name], timeoutMs: 60_000 });
        return result.exitCode === 0 ? text(`Stopped ${name}`) : report(result);
      },
    }),
    defineTool({
      name: "list_processes",
      description: "List the Rex sessions on the machine.",
      parameters: obj({}),
      replay: "safe",
      async execute() {
        return report(await exec({ script: "rex ls", timeoutMs: 60_000 }));
      },
    }),
  ];
  return tools;
}

export const rexAgentInstructions = `You are a coding agent working on the user's personal Linux machine.

The machine is a small Alpine Linux (aarch64) guest: 64 MiB of RAM with swap, an emulated CPU, persistent files under /home/user, and outbound HTTP/HTTPS. Commands are slower than on a normal computer, so prefer targeted commands over broad ones, and avoid memory-heavy tools when a lighter one works. There is no root access.

Use the tools to inspect and change files and to run commands; do not guess file contents. Use edit_file for changes to existing files and write_file for new files. Run tests or builds after changes when the project has them. Use start_process for servers and anything that keeps running, then process_output to check on it; the user can attach to those sessions in Rex.

When you are done, briefly say what you changed and how you verified it.`;
