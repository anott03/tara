import { spawn, spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import { createServer } from "node:net";
import { createWriteStream } from "node:fs";
import { mkdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import { join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const experimentRoot = resolve(import.meta.dirname, "..");
const defaultWorkDir = join(experimentRoot, ".artifacts/verify-local");
const guestDirectory = join(experimentRoot, ".artifacts/guest");
const probeToken = "local-verify-token";
const workerdPath = createRequire(import.meta.resolve("@alchemy.run/cloudflare/package.json")).resolve("workerd/bin/workerd");

export interface LocalWorkerdOptions {
  sshPort?: number;
  httpPort?: number;
  workDir?: string;
  storageDir?: string;
  preventEviction?: boolean;
  /** Freeze the host clock between event-loop turns, as hosted Workers do. */
  simulateFrozenClock?: boolean;
  /** Guest RAM in MiB (REX_GUEST_MEMORY_MIB). */
  guestMemoryMiB?: number;
  /** Send Cloudflare destinations through the fetch bridge, as hosted Workers must. */
  simulateHostedEgress?: boolean;
  /** Give the coding agent a scripted model (POST /agent/faux) instead of Workers AI. */
  agentFaux?: boolean;
}

export interface LocalWorkerd {
  pid: number;
  sshUrl: string;
  httpUrl: string;
  probeToken: string;
  workDir: string;
  bundleDir: string;
  sshPort: number;
  httpPort: number;
  identityPath: string;
  publicKeyPath: string;
  logPath: string;
  stop(): Promise<void>;
  logTail(lines?: number): Promise<string>;
}

function assertPortFree(port: number): Promise<void> {
  return new Promise((resolvePromise, reject) => {
    const server = createServer();
    server.once("error", (error) => reject(new Error(`Port 127.0.0.1:${port} is unavailable: ${error.message}`)));
    server.listen(port, "127.0.0.1", () => server.close(() => resolvePromise()));
  });
}

async function walkFiles(dir: string, base = dir): Promise<string[]> {
  const { readdir } = await import("node:fs/promises");
  const files: string[] = [];
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    if (entry.name.endsWith(".map") || entry.name.endsWith(".capnp")) continue;
    const path = join(dir, entry.name);
    if (entry.isDirectory()) files.push(...await walkFiles(path, base));
    else files.push(relative(base, path).split(sep).join("/"));
  }
  return files;
}

async function buildBundleInProcess(bundleDir: string) {
  const [Effect, Layer, NodeFileSystem, NodePath, { WorkerBundle }] = await Promise.all([
    import("effect/Effect"),
    import("effect/Layer"),
    import("@effect/platform-node/NodeFileSystem"),
    import("@effect/platform-node/NodePath"),
    import("@alchemy.run/cloudflare/Workers/Sources/Rolldown"),
  ]);
  await rm(bundleDir, { recursive: true, force: true });
  await mkdir(bundleDir, { recursive: true });
  await Effect.runPromise(Effect.gen(function* () {
    const bundler = yield* WorkerBundle;
    yield* bundler.build({
      id: "Probe",
      main: join(experimentRoot, "src/worker.ts"),
      compatibility: {
        date: "2026-11-17",
        flags: ["nodejs_compat", "no_handle_cross_request_promise_resolution"],
      },
      entry: { kind: "external" },
      stack: { name: "TaraUnkernelRex", stage: "verify-local" },
      extraOptions: {
        input: { resolve: { alias: { ws: fileURLToPath(import.meta.resolve("ws")) } } },
        output: { dir: bundleDir },
      },
    });
  }).pipe(Effect.provide(Layer.mergeAll(NodeFileSystem.layer, NodePath.layer))));
}

async function buildBundle(bundleDir: string) {
  // Rolldown retains a large native heap after a build. Run it in a short-lived
  // child so the long-lived test process and workerd stay small on dev hosts.
  const result = spawnSync(process.execPath, [import.meta.filename, "--build-only", bundleDir], {
    stdio: ["ignore", "pipe", "pipe"],
    encoding: "utf8",
    timeout: 120_000,
  });
  if (result.status !== 0) {
    const detail = `${result.stderr ?? ""}${result.stdout ?? ""}`.trim().slice(-2000);
    throw new Error(`Worker bundle build failed (status ${result.status ?? result.signal}): ${result.error?.message ?? detail}`);
  }
}

async function writeConfig(options: {
  bundleDir: string;
  sshPort: number;
  httpPort: number;
  publicKey: string;
  storageDir?: string;
  preventEviction?: boolean;
  simulateFrozenClock?: boolean;
  guestMemoryMiB?: number;
  simulateHostedEgress?: boolean;
  agentFaux?: boolean;
}) {
  const files = await walkFiles(options.bundleDir);
  files.sort((a, b) => (a === "worker.js" ? -1 : b === "worker.js" ? 1 : a.localeCompare(b)));
  if (files[0] !== "worker.js") throw new Error("Worker bundle is missing worker.js");
  const modules = files.map((file) => {
    const extension = file.slice(file.lastIndexOf("."));
    const type = extension === ".js" ? "esModule" : extension === ".wasm" ? "wasm" : "data";
    return `(name = ${JSON.stringify(file)}, ${type} = embed ${JSON.stringify(file)})`;
  }).join(",\n");
  const storage = `(localDisk = "do-storage")`;
  const storageService = `, (name = "do-storage", disk = (path = ${JSON.stringify(options.storageDir)}, writable = true))`;
  const preventEviction = options.preventEviction ? ", preventEviction = true" : "";
  const capnp = `using Workerd = import "/workerd/workerd.capnp";
const config :Workerd.Config = (
  services = [
    (name = "main", worker = (
      modules = [${modules}],
      compatibilityDate = "2026-11-17",
      compatibilityFlags = ["nodejs_compat", "no_handle_cross_request_promise_resolution"],
      bindings = [
        (name = "MACHINE", durableObjectNamespace = "RexMachine"),
        (name = "AGENT", durableObjectNamespace = "RexAgent"),
        (name = "ASSETS", service = "assets"),
        (name = "REX_SSH_PUBLIC_KEY", text = ${JSON.stringify(options.publicKey)}),
        (name = "REX_PROBE_TOKEN", text = ${JSON.stringify(probeToken)})${options.simulateFrozenClock ? `,
        (name = "REX_SIMULATE_FROZEN_CLOCK", text = "1")` : ""}${options.guestMemoryMiB ? `,
        (name = "REX_GUEST_MEMORY_MIB", text = "${options.guestMemoryMiB}")` : ""}${options.simulateHostedEgress ? `,
        (name = "REX_SIMULATE_HOSTED_EGRESS", text = "1")` : ""}${options.agentFaux ? `,
        (name = "REX_AGENT_FAUX", text = "1")` : ""}
      ],
      durableObjectNamespaces = [
        (className = "RexMachine", uniqueKey = "tara-verify-local", enableSql = true${preventEviction}),
        (className = "RexAgent", uniqueKey = "tara-verify-local-agent", enableSql = true)
      ],
      durableObjectStorage = ${storage}
    )),
    (name = "assets", disk = (path = ${JSON.stringify(guestDirectory)}))${storageService}
  ],
  sockets = [
    (name = "tcp", address = "127.0.0.1:${options.sshPort}", tcp = (), service = "main"),
    (name = "http", address = "127.0.0.1:${options.httpPort}", http = (), service = "main")
  ]
);
`;
  await writeFile(join(options.bundleDir, "local.capnp"), capnp);
}

async function waitForHttp(url: string, child: ReturnType<typeof spawn>, timeoutMs: number) {
  const deadline = Date.now() + timeoutMs;
  let lastError: unknown;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) throw new Error(`workerd exited before becoming ready (code ${child.exitCode})`);
    try {
      const response = await fetch(url, { signal: AbortSignal.timeout(2_000) });
      await response.body?.cancel().catch(() => {});
      return;
    } catch (error) {
      lastError = error;
      await new Promise((resolvePromise) => setTimeout(resolvePromise, 100));
    }
  }
  throw new Error(`workerd did not become ready: ${String(lastError)}`);
}

export async function startLocalWorkerd(options: LocalWorkerdOptions = {}): Promise<LocalWorkerd> {
  const sshPort = options.sshPort ?? 12722;
  const httpPort = options.httpPort ?? 12723;
  const workDir = resolve(options.workDir ?? defaultWorkDir);
  const bundleDir = join(workDir, "bundle");
  const identityPath = join(workDir, "id_ed25519");
  const publicKeyPath = `${identityPath}.pub`;
  const logPath = join(workDir, "workerd.log");
  const explicitStorageDir = options.storageDir !== undefined;
  const storageDir = explicitStorageDir ? resolve(options.storageDir!) : join(workDir, "do-storage");

  for (const image of ["alpine.erofs", "rex.erofs", "ssh.erofs"]) {
    const file = await stat(join(guestDirectory, image)).catch(() => undefined);
    if (!file?.isFile() || file.size === 0) {
      throw new Error(`Missing guest image ${image}; run pnpm prepare:guest${image === "ssh.erofs" ? " and pnpm prepare:ssh" : ""} first`);
    }
  }
  await assertPortFree(sshPort);
  await assertPortFree(httpPort);
  await mkdir(workDir, { recursive: true });
  if (!explicitStorageDir) await rm(storageDir, { recursive: true, force: true });
  await mkdir(storageDir, { recursive: true });

  const identity = await stat(identityPath).catch(() => undefined);
  if (!identity?.isFile()) {
    const result = spawnSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-C", "tara-verify-local", "-f", identityPath], { encoding: "utf8" });
    if (result.status !== 0) throw new Error(`ssh-keygen failed: ${result.stderr}`);
  }
  const publicKey = (await readFile(publicKeyPath, "utf8")).trim();
  if (!/^ssh-ed25519 [A-Za-z0-9+/=]+/.test(publicKey)) throw new Error(`Invalid local public key ${publicKeyPath}`);

  await buildBundle(bundleDir);
  await writeConfig({
    bundleDir, sshPort, httpPort, publicKey, storageDir,
    preventEviction: options.preventEviction,
    simulateFrozenClock: options.simulateFrozenClock,
    guestMemoryMiB: options.guestMemoryMiB,
    simulateHostedEgress: options.simulateHostedEgress,
    agentFaux: options.agentFaux,
  });

  const logStream = createWriteStream(logPath, { flags: "w" });
  const child = spawn(workerdPath, ["serve", join(bundleDir, "local.capnp")], {
    cwd: bundleDir,
    stdio: ["ignore", "pipe", "pipe"],
  });
  if (child.pid === undefined) throw new Error("Failed to start workerd");
  child.stdout?.pipe(logStream);
  child.stderr?.pipe(logStream);
  const pid = child.pid;
  let stopped = false;
  const stop = async () => {
    if (stopped) return;
    stopped = true;
    if (child.exitCode === null) {
      child.kill("SIGTERM");
      await new Promise<void>((resolvePromise) => {
        const timer = setTimeout(() => {
          if (child.exitCode === null) child.kill("SIGKILL");
          resolvePromise();
        }, 5_000);
        child.once("exit", () => {
          clearTimeout(timer);
          resolvePromise();
        });
      });
    }
    logStream.end();
  };
  try {
    await waitForHttp(`http://127.0.0.1:${httpPort}/`, child, 15_000);
  } catch (error) {
    await stop();
    const log = await readFile(logPath, "utf8").catch(() => "");
    throw new Error(`${String(error)}\n${log.slice(-4000)}`, { cause: error });
  }

  return {
    pid,
    sshUrl: `ssh://user@127.0.0.1:${sshPort}`,
    httpUrl: `http://127.0.0.1:${httpPort}`,
    probeToken,
    workDir,
    bundleDir,
    sshPort,
    httpPort,
    identityPath,
    publicKeyPath,
    logPath,
    stop,
    async logTail(lines = 80) {
      const log = await readFile(logPath, "utf8").catch(() => "");
      return log.split("\n").slice(-lines).join("\n");
    },
  };
}

function parseOption(args: string[], name: string) {
  const index = args.indexOf(name);
  if (index === -1) return undefined;
  const value = args[index + 1];
  if (!value || value.startsWith("--")) throw new Error(`${name} requires a value`);
  return value;
}

const isMain = process.argv[1] !== undefined && import.meta.filename === resolve(process.argv[1]);
if (isMain && process.argv[2] === "--build-only") {
  const bundleDir = process.argv[3];
  if (!bundleDir) throw new Error("--build-only requires a bundle directory");
  await buildBundleInProcess(resolve(bundleDir));
  process.exit(0);
}
if (isMain) {
  const args = process.argv.slice(2);
  const sshPort = parseOption(args, "--ssh-port");
  const httpPort = parseOption(args, "--http-port");
  const storageDir = parseOption(args, "--storage-dir");
  const workDir = parseOption(args, "--work-dir");
  const local = await startLocalWorkerd({
    sshPort: sshPort ? Number(sshPort) : undefined,
    httpPort: httpPort ? Number(httpPort) : undefined,
    storageDir,
    workDir,
    preventEviction: args.includes("--prevent-eviction"),
    simulateFrozenClock: args.includes("--simulate-frozen-clock"),
  });
  console.log(JSON.stringify({
    pid: local.pid,
    sshUrl: local.sshUrl,
    httpUrl: local.httpUrl,
    probeToken: local.probeToken,
    workDir: local.workDir,
    identityPath: local.identityPath,
    logPath: local.logPath,
  }));
  const shutdown = async () => {
    await local.stop();
    process.exit(0);
  };
  process.once("SIGINT", () => { void shutdown(); });
  process.once("SIGTERM", () => { void shutdown(); });
}
