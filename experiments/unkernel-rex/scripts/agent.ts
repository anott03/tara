// Talk to the coding agent (src/agent.ts) from a terminal:
//
//   REX_URL=https://… REX_PROBE_TOKEN=… node scripts/agent.ts "add a test for foo"
//   node scripts/agent.ts --messages     print the transcript
//   node scripts/agent.ts --status       is it busy, what is queued
//   node scripts/agent.ts --abort        stop the current run

interface AgentMessage {
  kind: string;
  role?: string;
  text?: string;
  toolCalls?: Array<{ name: string; arguments: string }>;
  toolName?: string;
  isError?: boolean;
}

const baseUrl = process.env.REX_URL?.replace(/\/+$/, "");
const token = process.env.REX_PROBE_TOKEN;
if (!baseUrl || !token) {
  console.error("Set REX_URL (the Worker URL) and REX_PROBE_TOKEN.");
  process.exit(2);
}

async function api<T>(method: string, path: string, body?: unknown): Promise<T> {
  const response = await fetch(`${baseUrl}${path}`, {
    method,
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
    ...(body === undefined ? null : { body: JSON.stringify(body) }),
    signal: AbortSignal.timeout(120_000),
  });
  const text = await response.text();
  if (!response.ok) {
    throw new Error(`${method} ${path}: HTTP ${response.status} ${text}`);
  }
  return JSON.parse(text) as T;
}

function clip(value: string, max: number) {
  return value.length > max ? `${value.slice(0, max)}…` : value;
}

function show(message: AgentMessage) {
  if (message.toolCalls) {
    for (const call of message.toolCalls) console.log(`→ ${call.name} ${clip(call.arguments, 200)}`);
    if (message.text) console.log(message.text);
  } else if (message.role === "toolResult") {
    console.log(`  ${message.isError ? "✗" : "✓"} ${clip((message.text ?? "").replaceAll("\n", "\n    "), 600)}`);
  } else if (message.role === "assistant" && message.text) {
    console.log(`\n${message.text}\n`);
  } else if (message.role === "user") {
    console.log(`\n> ${message.text ?? ""}`);
  }
}

const [arg] = process.argv.slice(2);
if (!arg || arg === "--help") {
  console.log('Usage: node scripts/agent.ts "prompt" | --messages | --status | --abort');
} else if (arg === "--messages") {
  for (const message of await api<Array<AgentMessage>>("GET", "/agent/messages")) show(message);
} else if (arg === "--status") {
  console.log(JSON.stringify(await api("GET", "/agent/status"), null, 2));
} else if (arg === "--abort") {
  await api("POST", "/agent/abort");
  console.log("Aborted.");
} else {
  const shown = (await api<Array<AgentMessage>>("GET", "/agent/messages")).length;
  const { operationId } = await api<{ operationId: string }>("POST", "/agent/prompt", { prompt: arg });
  let printed = shown;
  for (;;) {
    const result = await api<{ status: string; text?: string; reason?: string }>(
      "GET",
      `/agent/wait?operation=${encodeURIComponent(operationId)}&seconds=10`,
    );
    const messages = await api<Array<AgentMessage>>("GET", "/agent/messages");
    for (const message of messages.slice(printed)) show(message);
    printed = messages.length;
    if (result.status !== "running") {
      if (result.status !== "done") console.log(`[${result.status}${result.reason ? `: ${result.reason}` : ""}]`);
      break;
    }
  }
}
