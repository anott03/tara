import { execFileSync, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { startLocalWorkerd, type LocalWorkerd } from "./local-workerd.ts";

const experimentRoot = resolve(import.meta.dirname, "..");
type Status = "pass" | "fail" | "skip" | "expected-loss" | "warn";

interface Check {
  name: string;
  status: Status;
  durationMs: number;
  details?: unknown;
  error?: string;
}
interface Options {
  local: boolean;
  sshUrl?: string;
  managementUrl?: string;
  probeToken?: string;
  identity?: string;
  knownHosts?: string;
  knownHostsExplicit: boolean;
  stateDir?: string;
  reportPath?: string;
  timeoutMs: number;
  heartbeatMs: number;
  disconnectMs: number;
  allowStop: boolean;
  skipDisk: boolean;
  idleProbeMs: number;
  sshPort?: number;
  httpPort?: number;
  storageDir?: string;
  preventEviction: boolean;
  simulateFrozenClock: boolean;
  guestMemoryMiB?: number;
  rexBin?: string;
}
interface RunResult {
  code: number | null;
  signal: NodeJS.Signals | null;
  stdout: string;
  stderr: string;
  durationMs: number;
  timedOut: boolean;
  error?: string;
}
interface HostSample {
  rssMiB?: number;
  peakRssMiB?: number;
  threads?: number;
  cpuSeconds?: number;
}
interface GuestMetrics {
  uptimeSeconds?: number;
  bootId?: string;
  memTotalMiB: number;
  memFreeMiB: number;
  memAvailableMiB: number;
  processes: string[];
  disk: string;
}
interface SessionInfo {
  sessionId?: string;
  label?: string;
}
interface ReportMetrics {
  guest?: GuestMetrics;
  guestAfter?: GuestMetrics;
  host?: { pid: number; baseline?: HostSample; afterPrewarm?: HostSample; final?: HostSample; bootCpuSeconds?: number; bootRssDeltaMiB?: number } | null;
  diagnostics?: { statusCode: number; durationMs: number; running?: boolean; rexExitCode?: number; rexError?: string; hasGuestLog?: boolean } | null;
  localWorkerd?: { pid: number; workDir: string; logPath: string; logErrorCount: number; logErrors: string[] };
  latencies?: Array<{ name: string; durationMs: number }>;
}

const usage = `Usage: node scripts/verify-ssh.ts [options]

Native Rex-over-SSH reliability checks.
  --local                     Build the Worker and start local workerd (12722/12723)
  --ssh-url URL               Remote Rex SSH URL (or REX_SSH_URL)
  --management-url URL        Worker HTTP URL (or REX_MANAGEMENT_URL / REX_URL)
  --probe-token TOKEN         Probe bearer token (or REX_PROBE_TOKEN)
  --allow-stop                Allow POST /remote/stop for the durable disk check
  --identity PATH             SSH private key (or REX_SSH_IDENTITY)
  --known-hosts PATH          Existing known_hosts; enables strict checking
  --rex-bin PATH              Rex CLI binary (or REX_BIN; default: rex on PATH)
  --state-dir DIR             Isolated HOME/XDG/ssh-wrapper directory
  --report PATH               Write the JSON report to PATH
  --timeout-ms N              Rex/SSH timeout (default 60000)
  --heartbeat-ms N            Heartbeat interval (default 1000)
  --disconnect-ms N           Idle wait between client connections (default 3500)
  --idle-probe-ms N           Optional idle wait before eviction probe (default 0)
  --skip-disk                 Skip the stop/start disk check
  --ssh-port N                Local workerd TCP port (default 12722)
  --http-port N               Local workerd HTTP port (default 12723)
  --storage-dir DIR           Local workerd durable-object localDisk directory
  --prevent-eviction          Set workerd DO preventEviction=true locally
  --simulate-frozen-clock     Freeze the local host clock between event-loop turns, as hosted Workers do
  --guest-memory-mib N        Local guest RAM in MiB (REX_GUEST_MEMORY_MIB)`;

function parseNumber(flag: string, value: string) {
  const number = Number(value);
  if (!Number.isFinite(number) || number < 0) throw new Error(`${flag} must be a non-negative number`);
  return number;
}

function parseArgs(argv: string[]): Options {
  const options: Options = { local: false, knownHostsExplicit: false, timeoutMs: 60_000, heartbeatMs: 1_000, disconnectMs: 3_500, allowStop: false, skipDisk: false, idleProbeMs: 0, preventEviction: false, simulateFrozenClock: false };
  for (let index = 0; index < argv.length; index++) {
    let arg = argv[index];
    let inline: string | undefined;
    if (arg.startsWith("--") && arg.includes("=")) {
      const equals = arg.indexOf("=");
      inline = arg.slice(equals + 1);
      arg = arg.slice(0, equals);
    }
    const value = () => {
      if (inline !== undefined) return inline;
      const next = argv[++index];
      if (next === undefined) throw new Error(`${arg} requires a value`);
      return next;
    };
    switch (arg) {
      case "--help": case "-h": console.log(usage); process.exit(0); break;
      case "--local": options.local = true; break;
      case "--allow-stop": options.allowStop = true; break;
      case "--skip-disk": options.skipDisk = true; break;
      case "--prevent-eviction": options.preventEviction = true; break;
      case "--simulate-frozen-clock": options.simulateFrozenClock = true; break;
      case "--guest-memory-mib": options.guestMemoryMiB = parseNumber(arg, value()); break;
      case "--ssh-url": options.sshUrl = value(); break;
      case "--management-url": options.managementUrl = value(); break;
      case "--probe-token": options.probeToken = value(); break;
      case "--identity": options.identity = value(); break;
      case "--known-hosts": options.knownHosts = value(); options.knownHostsExplicit = true; break;
      case "--state-dir": options.stateDir = value(); break;
      case "--report": options.reportPath = value(); break;
      case "--rex-bin": options.rexBin = value(); break;
      case "--storage-dir": options.storageDir = value(); break;
      case "--ssh-port": options.sshPort = parseNumber(arg, value()); break;
      case "--http-port": options.httpPort = parseNumber(arg, value()); break;
      case "--timeout-ms": options.timeoutMs = parseNumber(arg, value()); break;
      case "--heartbeat-ms": options.heartbeatMs = parseNumber(arg, value()); break;
      case "--disconnect-ms": options.disconnectMs = parseNumber(arg, value()); break;
      case "--idle-probe-ms": options.idleProbeMs = parseNumber(arg, value()); break;
      default: throw new Error(`Unknown option: ${arg}\n\n${usage}`);
    }
  }
  options.sshUrl ??= process.env.REX_SSH_URL;
  options.managementUrl ??= process.env.REX_MANAGEMENT_URL ?? process.env.REX_URL;
  options.probeToken ??= process.env.REX_PROBE_TOKEN;
  options.identity ??= process.env.REX_SSH_IDENTITY;
  options.knownHosts ??= process.env.REX_SSH_KNOWN_HOSTS;
  if (options.knownHosts) options.knownHostsExplicit = true;
  options.rexBin ??= process.env.REX_BIN;
  if (options.local && options.sshUrl) throw new Error("Use either --local or --ssh-url, not both");
  if (!options.local && !options.sshUrl) throw new Error(`Specify --local or --ssh-url (or REX_SSH_URL).\n\n${usage}`);
  if (options.managementUrl && !options.probeToken) throw new Error("--management-url requires --probe-token or REX_PROBE_TOKEN");
  if (options.heartbeatMs <= 0) throw new Error("--heartbeat-ms must be positive");
  return options;
}

const errorText = (error: unknown) => error instanceof Error ? error.message : String(error);
const sleep = (ms: number) => new Promise<void>((resolvePromise) => setTimeout(resolvePromise, ms));
const escapedQuote = String.raw`'\''`;
const shellQuote = (value: string) => `'${value.replaceAll("'", escapedQuote)}'`;

function redactUrl(value: string | undefined) {
  if (!value) return undefined;
  try {
    const url = new URL(value);
    url.username = url.username ? "<redacted>" : "";
    url.password = url.password ? "<redacted>" : "";
    url.pathname = url.pathname.replaceAll(/\/r\/[A-Za-z0-9_-]{32,128}/g, "/r/<redacted>");
    return url.toString();
  } catch {
    return value.replaceAll(/\/r\/[A-Za-z0-9_-]{32,128}/g, "/r/<redacted>");
  }
}

function runProcess(file: string, args: string[], options: { env?: NodeJS.ProcessEnv; timeoutMs?: number } = {}): Promise<RunResult> {
  return new Promise((resolvePromise) => {
    const started = performance.now();
    const child = spawn(file, args, { env: options.env, stdio: ["ignore", "pipe", "pipe"] });
    const stdout: Buffer[] = [];
    const stderr: Buffer[] = [];
    let timedOut = false;
    let settled = false;
    let spawnError: string | undefined;
    const timer = setTimeout(() => { timedOut = true; child.kill("SIGKILL"); }, options.timeoutMs ?? 60_000);
    const finish = (code: number | null, signal: NodeJS.Signals | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolvePromise({
        code, signal, timedOut, error: spawnError,
        stdout: new TextDecoder().decode(Buffer.concat(stdout)),
        stderr: new TextDecoder().decode(Buffer.concat(stderr)),
        durationMs: Math.round(performance.now() - started),
      });
    };
    child.stdout.on("data", (chunk: Buffer) => stdout.push(chunk));
    child.stderr.on("data", (chunk: Buffer) => stderr.push(chunk));
    child.on("error", (error) => { spawnError = error.message; finish(null, null); });
    child.on("close", finish);
  });
}

function ensureOk(result: RunResult, label: string) {
  if (result.timedOut) throw new Error(`${label} timed out after ${result.durationMs}ms`);
  if (result.code !== 0) throw new Error(`${label} exited ${result.code ?? result.signal}: ${(result.stderr || result.stdout).trim().slice(0, 400)}`);
  return result;
}

function startBackground(file: string, args: string[], env: NodeJS.ProcessEnv) {
  const child = spawn(file, args, { env, stdio: ["ignore", "pipe", "pipe"] });
  const stdout: Buffer[] = [];
  const stderr: Buffer[] = [];
  child.stdout.on("data", (chunk: Buffer) => stdout.push(chunk));
  child.stderr.on("data", (chunk: Buffer) => stderr.push(chunk));
  const decoder = new TextDecoder();
  return {
    child,
    async stop() {
      if (child.exitCode !== null) return;
      child.kill("SIGTERM");
      await new Promise<void>((resolvePromise) => {
        const timer = setTimeout(() => { if (child.exitCode === null) child.kill("SIGKILL"); resolvePromise(); }, 2_000);
        child.once("exit", () => { clearTimeout(timer); resolvePromise(); });
      });
    },
    output: () => decoder.decode(Buffer.concat(stdout)),
    error: () => decoder.decode(Buffer.concat(stderr)),
  };
}

async function sampleHost(pid: number | undefined): Promise<HostSample | undefined> {
  if (!pid) return undefined;
  try {
    const status = await readFile(`/proc/${pid}/status`, "utf8");
    const stat = await readFile(`/proc/${pid}/stat`, "utf8");
    const kb = (pattern: RegExp) => Number(pattern.exec(status)?.[1] ?? 0);
    const afterComm = stat.slice(stat.lastIndexOf(")") + 2).trim().split(/\s+/);
    const ticks = Number(afterComm[11] ?? 0) + Number(afterComm[12] ?? 0);
    return {
      rssMiB: Math.round((kb(/VmRSS:\s+(\d+)\s+kB/) / 1024) * 10) / 10,
      peakRssMiB: Math.round((kb(/VmHWM:\s+(\d+)\s+kB/) / 1024) * 10) / 10,
      threads: kb(/Threads:\s+(\d+)/),
      cpuSeconds: Math.round((ticks / 100) * 100) / 100,
    };
  } catch {
    return undefined;
  }
}

function parseStartResponse(data: unknown) {
  if (typeof data !== "object" || data === null) return { ok: false };
  return {
    ok: "ok" in data && data.ok === true,
    sshFingerprint: "sshFingerprint" in data && typeof data.sshFingerprint === "string" ? data.sshFingerprint : undefined,
  };
}
function parseOkResponse(data: unknown) {
  return { ok: typeof data === "object" && data !== null && "ok" in data && data.ok === true };
}
function parseDiagnostics(data: unknown) {
  if (typeof data !== "object" || data === null) return {};
  return {
    running: "running" in data && typeof data.running === "boolean" ? data.running : undefined,
    rexExitCode: "rexExitCode" in data && typeof data.rexExitCode === "number" ? data.rexExitCode : undefined,
    rexError: "rexError" in data && typeof data.rexError === "string" ? data.rexError : undefined,
    guest: "guest" in data && typeof data.guest === "string" ? data.guest : undefined,
  };
}
const extractFingerprint = (value: string | undefined) => value?.match(/SHA256:[A-Za-z0-9+/=]+/)?.[0];

function parseGuestMetrics(text: string): GuestMetrics {
  const section = (name: string) => {
    const marker = `__${name}__`;
    const start = text.indexOf(marker);
    if (start === -1) return "";
    const rest = text.slice(start + marker.length);
    const next = rest.search(/\n__[A-Z]+__/);
    return (next === -1 ? rest : rest.slice(0, next)).trim();
  };
  const uptimeText = section("UPTIME").split(/\s+/)[0];
  const meminfo = section("MEMINFO");
  const memMiB = (key: string) => Number(new RegExp(`${key}:\\s+(\\d+)\\s+kB`).exec(meminfo)?.[1] ?? 0) / 1024;
  const processes = section("PS").split("\n").map((line) => line.trim()).filter(Boolean)
    .filter((line) => !line.includes("__UPTIME__") && /rex|sshd|verify|sh/.test(line)).slice(0, 20);
  return {
    uptimeSeconds: uptimeText ? Number(uptimeText) : undefined,
    bootId: section("BOOT").split("\n")[0]?.trim() || undefined,
    memTotalMiB: Math.round(memMiB("MemTotal") * 10) / 10,
    memFreeMiB: Math.round(memMiB("MemFree") * 10) / 10,
    memAvailableMiB: Math.round(memMiB("MemAvailable") * 10) / 10,
    processes,
    disk: section("DF"),
  };
}

function parseSessions(stdout: string): SessionInfo[] {
  const parsed: unknown = JSON.parse(stdout);
  const list: unknown = Array.isArray(parsed) ? parsed : typeof parsed === "object" && parsed !== null && "sessions" in parsed ? parsed.sessions : undefined;
  if (!Array.isArray(list)) throw new Error(`Unexpected rex ls --json output: ${stdout.slice(0, 300)}`);
  return list.map((item) => {
    if (typeof item !== "object" || item === null) return {};
    return {
      sessionId: "session_id" in item && typeof item.session_id === "string" ? item.session_id : undefined,
      label: "label" in item && typeof item.label === "string" ? item.label : undefined,
    };
  });
}

function parseSshUrl(value: string) {
  const url = new URL(value);
  if (url.protocol !== "ssh:") throw new Error(`Expected ssh:// URL, got ${value}`);
  return { user: decodeURIComponent(url.username || "user"), host: url.hostname, port: url.port ? Number(url.port) : 22 };
}

async function main() {
  const options = parseArgs(process.argv.slice(2));
  const runId = `${new Date().toISOString().replaceAll(/[:.]/g, "-")}-${randomBytes(3).toString("hex")}`;
  const shortId = randomBytes(4).toString("hex");
  const stateDir = resolve(options.stateDir ?? join(experimentRoot, ".artifacts/verify-ssh", runId));
  for (const dir of ["bin", "home", "state", "config", "cache", "data"]) await mkdir(join(stateDir, dir), { recursive: true });
  const local: LocalWorkerd | undefined = options.local
    ? await startLocalWorkerd({ sshPort: options.sshPort, httpPort: options.httpPort, storageDir: options.storageDir, preventEviction: options.preventEviction, simulateFrozenClock: options.simulateFrozenClock, guestMemoryMiB: options.guestMemoryMiB })
    : undefined;
  const sshUrl = options.local ? local!.sshUrl : options.sshUrl!;
  const managementUrl = options.local ? local!.httpUrl : options.managementUrl;
  const probeToken = options.local ? local!.probeToken : options.probeToken;
  const identity = options.local ? local!.identityPath : options.identity;
  const knownHosts = options.local || !options.knownHosts ? join(stateDir, "known_hosts") : resolve(options.knownHosts);
  const hostPid = local?.pid;
  const systemSsh = execFileSync("which", ["ssh"], { encoding: "utf8" }).trim();
  const rexBinary = options.rexBin ?? execFileSync("which", ["rex"], { encoding: "utf8" }).trim();
  const sshOptions = [
    ...(identity ? ["-o", "IdentitiesOnly=yes", "-i", resolve(identity)] : []),
    "-o", `StrictHostKeyChecking=${options.knownHostsExplicit && !options.local ? "yes" : "accept-new"}`,
    "-o", `UserKnownHostsFile=${knownHosts}`, "-o", "BatchMode=yes", "-o", "ConnectTimeout=30", "-o", "LogLevel=ERROR",
  ];
  const sshWrapper = join(stateDir, "bin/ssh");
  await writeFile(sshWrapper, `#!/bin/sh\nexec ${shellQuote(systemSsh)} ${sshOptions.map(shellQuote).join(" ")} "$@"\n`, { mode: 0o755 });
  const rexEnv: NodeJS.ProcessEnv = {
    ...process.env,
    PATH: `${join(stateDir, "bin")}:${process.env.PATH ?? ""}`,
    HOME: join(stateDir, "home"), XDG_STATE_HOME: join(stateDir, "state"), XDG_CONFIG_HOME: join(stateDir, "config"),
    XDG_CACHE_HOME: join(stateDir, "cache"), XDG_DATA_HOME: join(stateDir, "data"), TERM: "dumb",
  };
  for (const key of ["REX_SERVER", "REX_CONFIG", "REX_HOST", "REX_URL", "REX_MANAGEMENT_URL", "REX_PROBE_TOKEN", "REX_SSH_URL"]) delete rexEnv[key];
  const sshTarget = parseSshUrl(sshUrl);
  const rexTimeoutSeconds = Math.max(1, Math.ceil(options.timeoutMs / 1000));
  const rexCommandArgs = (args: string[]) => ["-S", sshUrl, "--autostart=false", "--timeout", `${rexTimeoutSeconds}s`, ...args];
  const rex = (args: string[], timeoutMs = options.timeoutMs) => runProcess(rexBinary, rexCommandArgs(args), { env: rexEnv, timeoutMs: timeoutMs + 5_000 });
  const sshExec = (command: string, timeoutMs = Math.min(options.timeoutMs, 30_000)) => runProcess(
    sshWrapper, ["-p", String(sshTarget.port), `${sshTarget.user}@${sshTarget.host}`, command], { env: rexEnv, timeoutMs },
  );
  const management = async (method: string, path: string, timeoutMs = 120_000) => {
    if (!managementUrl || !probeToken) throw new Error("Management URL and probe token are required");
    const started = performance.now();
    const response = await fetch(`${managementUrl.replace(/\/$/, "")}${path}`, {
      method, headers: { Authorization: `Bearer ${probeToken}` }, signal: AbortSignal.timeout(timeoutMs),
    });
    const text = await response.text();
    let data: unknown;
    try { data = JSON.parse(text); } catch { data = undefined; }
    return { ok: response.ok, status: response.status, data, text, durationMs: Math.round(performance.now() - started) };
  };

  const report = {
    runId,
    startedAt: new Date().toISOString(),
    target: { local: options.local, sshUrl, managementUrl: redactUrl(managementUrl), identityProvided: !!identity, knownHostsStrict: options.knownHostsExplicit && !options.local },
    checks: [] as Check[],
    metrics: {} as ReportMetrics,
    notes: [] as string[],
  };
  const addCheck = (name: string, status: Status, durationMs: number, details?: unknown, error?: string) => {
    const item: Check = { name, status, durationMs: Math.round(durationMs) };
    if (details !== undefined) item.details = details;
    if (error) item.error = error;
    report.checks.push(item);
    console.error(`[${status}] ${name} (${item.durationMs}ms)${error ? `: ${error}` : ""}`);
  };
  const check = async (name: string, fn: () => Promise<{ status?: Status; details?: unknown } | void>): Promise<Status | undefined> => {
    const started = performance.now();
    try {
      const result = await fn();
      const status = result?.status ?? "pass";
      addCheck(name, status, performance.now() - started, result?.details);
      return status;
    } catch (error) {
      addCheck(name, "fail", performance.now() - started, undefined, errorText(error));
      return undefined;
    }
  };
  let interrupted = false;
  const onSignal = () => {
    if (interrupted) return;
    interrupted = true;
    void (async () => {
      if (local) await local.stop().catch(() => undefined);
      process.exit(130);
    })();
  };
  process.once("SIGINT", onSignal);
  process.once("SIGTERM", onSignal);

  const createdSessions: string[] = [];
  let eventsProcess: ReturnType<typeof startBackground> | undefined;
  let prewarmFingerprint: string | undefined;
  let hostBaseline: HostSample | undefined;
  let hostAfterPrewarm: HostSample | undefined;
  let fatalError: unknown;
  const guestMetricsCommand = [
    "echo __UPTIME__; cat /proc/uptime", "echo __BOOT__; cat /proc/sys/kernel/random/boot_id 2>/dev/null || true",
    "echo __MEMINFO__; cat /proc/meminfo", "echo __FREE__; free -m", "echo __DF__; df -h", "echo __PS__; ps",
  ].join("; ");
  const collectGuestMetrics = async () => parseGuestMetrics(ensureOk(await sshExec(guestMetricsCommand, 20_000), "guest metrics").stdout);
  const listSessions = async () => parseSessions(ensureOk(await rex(["ls", "--json"]), "rex ls").stdout);

  try {
    hostBaseline = await sampleHost(hostPid);

    if (managementUrl && probeToken) {
      const status = await check("prewarm", async () => {
        const response = await management("POST", "/remote/start");
        const parsed = parseStartResponse(response.data);
        if (!response.ok || !parsed.ok) throw new Error(`POST /remote/start ${response.status}: ${response.text.slice(0, 300)}`);
        prewarmFingerprint = parsed.sshFingerprint;
        return { details: { statusCode: response.status, durationMs: response.durationMs, sshFingerprint: prewarmFingerprint } };
      });
      if (status === "fail") throw new Error("Prewarm failed; cannot continue");
    } else {
      addCheck("prewarm", "skip", 0, { reason: "No management URL/probe token; first SSH connection boots the guest" });
    }
    hostAfterPrewarm = await sampleHost(hostPid);

    const handshakeStatus = await check("ssh_handshake", async () => {
      const result = ensureOk(await sshExec("id; rex version | head -n 1; cat /proc/uptime", Math.max(30_000, options.timeoutMs)), "ssh");
      if (!/uid=1000\(user\)/.test(result.stdout)) throw new Error(`Unexpected SSH identity: ${result.stdout.slice(0, 200)}`);
      if (!/^rex \d/m.test(result.stdout)) throw new Error(`Rex version missing: ${result.stdout.slice(0, 200)}`);
      const known = await readFile(knownHosts, "utf8").catch(() => "");
      if (!known.trim()) throw new Error(`No host key recorded in ${knownHosts}`);
      const fingerprint = ensureOk(await runProcess("ssh-keygen", ["-lf", knownHosts], { timeoutMs: 10_000 }), "ssh-keygen");
      const observed = extractFingerprint(fingerprint.stdout) ?? null;
      const expected = extractFingerprint(prewarmFingerprint) ?? null;
      if (expected && observed && expected !== observed) throw new Error(`Host key fingerprint mismatch: expected ${expected}, observed ${observed}`);
      return {
        status: expected && observed ? "pass" : "warn",
        details: { durationMs: result.durationMs, output: result.stdout.trim(), hostKey: { observed, expected } },
      };
    });
    if (handshakeStatus === "fail") throw new Error("SSH handshake failed; cannot continue");

    await check("guest_metrics", async () => {
      const guestMetrics = await collectGuestMetrics();
      report.metrics.guest = guestMetrics;
      return { details: guestMetrics };
    });

    await check("rex_list", async () => {
      const started = performance.now();
      const sessions = await listSessions();
      return { details: { durationMs: Math.round(performance.now() - started), sessionCount: sessions.length } };
    });

    let heartbeatFirst = 0;
    let heartbeatSecond = 0;
    const heartbeatLabel = `verify-hb-${shortId}`;
    createdSessions.push(heartbeatLabel);
    await check("session_persistent_heartbeat", async () => {
      const marker = `HB_${shortId}`;
      const script = `i=0; while :; do i=$((i+1)); printf "${marker} %s %s\\n" "$i" "$(date +%s)"; sleep ${options.heartbeatMs / 1000}; done`;
      const created = ensureOk(await rex(["new", heartbeatLabel, "--", "sh", "-c", script]), "rex new");
      await sleep(Math.max(2500, options.heartbeatMs * 3));
      if (!(await listSessions()).some((session) => session.label === heartbeatLabel)) throw new Error(`Session ${heartbeatLabel} missing after disconnect`);
      const counters = (text: string) => text.split("\n").map((line) => line.trim())
        .map((line) => new RegExp(`^${marker} (\\d+) (\\d+)$`).exec(line))
        .filter((match): match is RegExpExecArray => match !== null)
        .map((match) => Number(match[1]));
      const capture1 = ensureOk(await rex(["capture", "-s", heartbeatLabel]), "capture 1");
      const first = counters(capture1.stdout);
      if (first.length < 2) throw new Error(`Expected heartbeat output after disconnect, got: ${capture1.stdout.slice(0, 300)}`);
      heartbeatFirst = Math.max(...first);
      eventsProcess = startBackground(rexBinary, rexCommandArgs(["events", "-s", heartbeatLabel, "--json"]), rexEnv);
      await sleep(700);
      const detachClientConnected = eventsProcess.child.exitCode === null;
      await eventsProcess.stop();
      const detachEventOutput = eventsProcess.output();
      const detachEventError = eventsProcess.error();
      eventsProcess = undefined;
      if (!detachClientConnected && detachEventError.trim()) throw new Error(`detach client exited early: ${detachEventError.trim().slice(0, 300)}`);
      const detachedAt = performance.now();
      await sleep(options.disconnectMs);
      const detachedMs = Math.round(performance.now() - detachedAt);
      const capture2 = ensureOk(await rex(["capture", "-s", heartbeatLabel]), "capture 2");
      const second = counters(capture2.stdout);
      heartbeatSecond = second.length ? Math.max(...second) : 0;
      const advanced = heartbeatSecond - heartbeatFirst;
      const minimumExpected = Math.max(1, Math.floor(detachedMs / options.heartbeatMs * 0.7));
      if (advanced < minimumExpected) throw new Error(`Heartbeat stalled across reconnect: ${heartbeatFirst} -> ${heartbeatSecond}; expected at least ${minimumExpected} ticks during ${detachedMs}ms detached`);
      return {
        details: {
          label: heartbeatLabel, disconnectMs: detachedMs, firstMaxCounter: heartbeatFirst, secondMaxCounter: heartbeatSecond,
          minimumExpectedTicks: minimumExpected, observedTicks: advanced,
          detachClientConnected, detachEventLines: detachEventOutput.split("\n").filter(Boolean).length,
          sawClientEvent: detachEventOutput.includes("client_connected") || detachEventOutput.includes("client_disconnected"),
          reconnected: true, linesAfterSecondCapture: second.length, newDurationMs: created.durationMs,
          capture1DurationMs: capture1.durationMs, capture2DurationMs: capture2.durationMs,
        },
      };
    });

    let multiPid = "";
    const multiLabel = `verify-multi-${shortId}`;
    createdSessions.push(multiLabel);
    await check("multiple_attach", async () => {
      const pidFile = `/tmp/rex-verify-${shortId}.pid`;
      ensureOk(await rex(["new", multiLabel, "--", "sh", "-c", `echo $$ > ${pidFile}; exec sh`]), "rex new");
      await sleep(400);
      const pidResult = await sshExec(`cat ${pidFile}`, 10_000);
      if (pidResult.code === 0) multiPid = pidResult.stdout.trim();
      eventsProcess = startBackground(rexBinary, rexCommandArgs(["events", "-s", multiLabel, "--json"]), rexEnv);
      await sleep(700);
      const eventsConnected = eventsProcess.child.exitCode === null;
      const captures = await Promise.all([rex(["capture", "-s", multiLabel]), rex(["capture", "-s", multiLabel])]);
      ensureOk(captures[0], "concurrent capture A");
      ensureOk(captures[1], "concurrent capture B");
      const tokenA = `MULTI_A_${shortId}`;
      const tokenB = `MULTI_B_${shortId}`;
      for (const token of [tokenA, tokenB]) {
        ensureOk(await rex(["send", "-s", multiLabel, `echo ${token}`]), "send");
        ensureOk(await rex(["send-key", "-s", multiLabel, "enter"]), "send-key");
        await sleep(300);
      }
      await sleep(300);
      const capture = ensureOk(await rex(["capture", "-s", multiLabel]), "final capture");
      if (!capture.stdout.includes(tokenA) || !capture.stdout.includes(tokenB)) throw new Error(`Missing concurrent tokens in capture: ${capture.stdout.slice(-400)}`);
      await eventsProcess.stop();
      const eventOutput = eventsProcess.output();
      const eventError = eventsProcess.error();
      eventsProcess = undefined;
      if (!eventsConnected && eventError.trim()) throw new Error(`events stream exited early: ${eventError.trim().slice(0, 300)}`);
      return { details: { label: multiLabel, concurrentCaptures: 2, eventsConnected, eventLines: eventOutput.split("\n").filter(Boolean).length, tokens: [tokenA, tokenB], pid: multiPid || null } };
    });

    await check("session_kill_and_cleanup", async () => {
      for (const label of [heartbeatLabel, multiLabel]) ensureOk(await rex(["kill", label]), `rex kill ${label}`);
      for (let index = createdSessions.length - 1; index >= 0; index--) {
        if (createdSessions[index] === heartbeatLabel || createdSessions[index] === multiLabel) createdSessions.splice(index, 1);
      }
      await sleep(300);
      const remaining = (await listSessions()).map((session) => session.label ?? session.sessionId ?? "");
      if (remaining.includes(heartbeatLabel) || remaining.includes(multiLabel)) throw new Error(`Killed sessions still listed: ${remaining.join(", ")}`);
      const captureAfterKill = await rex(["capture", "-s", heartbeatLabel]);
      if (captureAfterKill.code === 0) throw new Error("capture still succeeds after kill");
      let processState: string | undefined;
      if (multiPid) {
        const result = await sshExec(`pid=${shellQuote(multiPid)}; if kill -0 "$pid" 2>/dev/null; then echo ALIVE; else echo DEAD; fi`, 10_000);
        processState = result.stdout.trim();
        if (processState !== "DEAD") throw new Error(`Session process ${multiPid} still alive after kill: ${processState}`);
      }
      return { details: { heartbeatFirst, heartbeatSecond, remainingSessions: remaining, captureAfterKillExitCode: captureAfterKill.code, multiProcessState: processState ?? null } };
    });

    if (managementUrl && probeToken && (options.allowStop || options.local) && !options.skipDisk) {
      await check("durable_disk_after_stop_start", async () => {
        const marker = `DURABLE_${shortId}`;
        const markerFile = `/home/user/rex-verify-${shortId}.txt`;
        const restartLabel = `verify-restart-${shortId}`;
        createdSessions.push(restartLabel);
        ensureOk(await rex(["new", restartLabel, "--", "sh", "-c", "sleep 60"]), "restart session");
        ensureOk(await sshExec(`printf '%s\\n' ${shellQuote(marker)} > ${markerFile}; sync; cat ${markerFile}`, 15_000), "write marker");
        const bootBefore = (await sshExec("cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo unknown", 10_000)).stdout.trim();
        const stop = await management("POST", "/remote/stop", 60_000);
        if (!stop.ok || !parseOkResponse(stop.data).ok) throw new Error(`POST /remote/stop ${stop.status}: ${stop.text.slice(0, 300)}`);
        await sleep(250);
        const start = await management("POST", "/remote/start", 120_000);
        const startData = parseStartResponse(start.data);
        if (!start.ok || !startData.ok) throw new Error(`POST /remote/start ${start.status}: ${start.text.slice(0, 300)}`);
        const post = ensureOk(await sshExec(`if [ -f ${markerFile} ]; then echo PRESENT; cat ${markerFile}; else echo MISSING; fi`, 30_000), "post-restart ssh");
        const bootAfter = (await sshExec("cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo unknown", 10_000)).stdout.trim();
        const restartSessionListedAfterRestart = (await listSessions()).some((session) => session.label === restartLabel);
        if (restartSessionListedAfterRestart) await rex(["kill", restartLabel], 15_000).catch(() => undefined);
        for (let index = createdSessions.length - 1; index >= 0; index--) {
          if (createdSessions[index] === restartLabel) createdSessions.splice(index, 1);
        }
        const expected = extractFingerprint(prewarmFingerprint);
        const observed = extractFingerprint(startData.sshFingerprint);
        const filePersisted = post.stdout.includes("PRESENT") && post.stdout.includes(marker);
        return {
          status: filePersisted ? "pass" : "expected-loss",
          details: {
            supported: filePersisted, filePersisted, bootIdBefore: bootBefore, bootIdAfter: bootAfter,
            fingerprintSame: expected && observed ? expected === observed : null, restartSessionListedAfterRestart,
            stopDurationMs: stop.durationMs, startDurationMs: start.durationMs,
            reason: filePersisted ? undefined : "Guest file did not survive stop/start; check DO SQLite storage and persistent data disk configuration.",
          },
        };
      });
    } else {
      addCheck("durable_disk_after_stop_start", "skip", 0, {
        reason: !managementUrl || !probeToken ? "Requires management URL and probe token" : !options.allowStop ? "Requires --allow-stop" : "Skipped by --skip-disk",
        note: "Guest files persist across stop/start only when the Durable Object has SQLite-backed storage and the persistent data disk is enabled.",
      });
    }

    await check("resource_metrics", async () => {
      const after = await collectGuestMetrics();
      report.metrics.guestAfter = after;
      const hostFinal = await sampleHost(hostPid);
      const bootCpuSeconds = hostBaseline?.cpuSeconds !== undefined && hostAfterPrewarm?.cpuSeconds !== undefined
        ? Math.round((hostAfterPrewarm.cpuSeconds - hostBaseline.cpuSeconds) * 100) / 100 : undefined;
      const bootRssDeltaMiB = hostBaseline?.rssMiB !== undefined && hostAfterPrewarm?.rssMiB !== undefined
        ? Math.round((hostAfterPrewarm.rssMiB - hostBaseline.rssMiB) * 10) / 10 : undefined;
      const hostMetrics = hostPid ? { pid: hostPid, baseline: hostBaseline, afterPrewarm: hostAfterPrewarm, final: hostFinal, bootCpuSeconds, bootRssDeltaMiB } : null;
      report.metrics.host = hostMetrics;
      let diagnostics: ReportMetrics["diagnostics"] = null;
      if (managementUrl && probeToken) {
        try {
          const response = await management("GET", "/remote/diagnostics", 20_000);
          const parsed = parseDiagnostics(response.data);
          diagnostics = {
            statusCode: response.status, durationMs: response.durationMs, running: parsed.running,
            rexExitCode: parsed.rexExitCode, rexError: parsed.rexError, hasGuestLog: typeof parsed.guest === "string",
          };
        } catch (error) {
          diagnostics = { statusCode: 0, durationMs: 0, rexError: errorText(error) };
        }
      }
      report.metrics.diagnostics = diagnostics;
      return {
        details: {
          guest: {
            uptimeSeconds: after.uptimeSeconds, bootId: after.bootId, memTotalMiB: after.memTotalMiB,
            memFreeMiB: after.memFreeMiB, memAvailableMiB: after.memAvailableMiB, processCount: after.processes.length,
          },
          host: hostMetrics, diagnostics,
        },
      };
    });

    if (options.idleProbeMs > 0 && managementUrl && probeToken) {
      await check("idle_eviction_probe", async () => {
        const hostBefore = await sampleHost(hostPid);
        await sleep(options.idleProbeMs);
        const hostAfter = await sampleHost(hostPid);
        const response = await management("GET", "/remote/diagnostics", 20_000);
        const diagnosticsRunning = parseDiagnostics(response.data).running;
        const sshResult = await sshExec("echo IDLE_ALIVE", Math.max(30_000, options.timeoutMs));
        const sshAlive = sshResult.code === 0 && sshResult.stdout.includes("IDLE_ALIVE");
        const cpuDeltaSeconds = hostBefore?.cpuSeconds !== undefined && hostAfter?.cpuSeconds !== undefined
          ? Math.round((hostAfter.cpuSeconds - hostBefore.cpuSeconds) * 100) / 100 : undefined;
        const details = {
          idleMs: options.idleProbeMs, diagnosticsRunning, sshAlive, sshExitCode: sshResult.code, sshTimedOut: sshResult.timedOut,
          sshError: sshAlive ? undefined : sshResult.stderr.trim().slice(0, 400),
          hostRssBeforeMiB: hostBefore?.rssMiB, hostRssAfterMiB: hostAfter?.rssMiB, hostCpuDeltaSeconds: cpuDeltaSeconds,
        };
        if (!sshAlive) return { status: "warn", details: { ...details, diagnosis: "Guest/DO did not remain reachable after idle period" } };
        return { status: diagnosticsRunning === false ? "warn" : "pass", details };
      });
    } else if (options.idleProbeMs > 0) {
      addCheck("idle_eviction_probe", "skip", 0, { reason: "Requires management URL and probe token" });
    }
  } catch (error) {
    fatalError = error;
    addCheck("harness", "fail", 0, undefined, errorText(error));
  } finally {
    try {
      for (const label of createdSessions) await rex(["kill", label], 15_000).catch(() => undefined);
      if (eventsProcess) await eventsProcess.stop();
    } finally {
      if (local) await local.stop();
    }
  }

  if (local) {
    const log = await readFile(local.logPath, "utf8").catch(() => "");
    const errors = log.split("\n").filter((line) => /Error|Uncaught|Guest already running/.test(line));
    report.metrics.localWorkerd = { pid: local.pid, workDir: local.workDir, logPath: local.logPath, logErrorCount: errors.length, logErrors: errors.slice(0, 5) };
  }
  report.metrics.latencies = report.checks.filter((item) => item.status !== "skip").map((item) => ({ name: item.name, durationMs: item.durationMs }));
  report.notes.push(
    "Durable disk is reported as pass when a file survives stop/start; expected-loss means the guest root is in-memory or the DO lacks SQLite-backed persistent disk storage.",
    "Local workerd does not enforce the hosted CPU/memory/DO limits; use --idle-probe-ms and hosted analytics to verify platform eviction/limits.",
  );
  const finished = {
    ...report,
    finishedAt: new Date().toISOString(),
    ok: !fatalError && !report.checks.some((item) => item.status === "fail"),
    error: fatalError ? errorText(fatalError) : undefined,
  };
  const reportPath = options.reportPath ? resolve(options.reportPath) : join(stateDir, "report.json");
  await mkdir(resolve(reportPath, ".."), { recursive: true });
  await writeFile(reportPath, `${JSON.stringify(finished, null, 2)}\n`);
  process.off("SIGINT", onSignal);
  process.off("SIGTERM", onSignal);
  console.log(JSON.stringify(finished, null, 2));
  console.error(`Report: ${reportPath}`);
  process.exitCode = finished.ok ? 0 : 1;
}

await main();
