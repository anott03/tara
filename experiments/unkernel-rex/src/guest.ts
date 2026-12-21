import * as Effect from "effect/Effect";
import { createKernel, type BlockDevice, type KernelHandle, type NetBackend, type NetDevice, type NetSpec } from "unkernel/web";
import { DataDisk, MemoryDataDisk } from "./data-disk.ts";
import { openGuestImage, type GuestAssets } from "./image-disk.ts";
import { acquireKernelLease, KernelBusyError, type KernelLease } from "./kernel-lease.ts";
import { createGuestNetwork, type GuestNetwork } from "./network.ts";
import { generateCaCertificate } from "./network/ca.ts";

export type { GuestAssets } from "./image-disk.ts";
export type { GuestNetwork } from "./network.ts";

export type GuestNetworkOption = GuestNetwork | NetDevice | NetBackend | NetSpec;

const rex = "/mnt/rex/rex";
const runMarker = "TARA_REX_PTY_OK";

// A Durable Object isolate is limited to 128 MB, and the guest's RAM is one
// fixed allocation within it. 96 MiB left too little headroom and the isolate
// was reset under load; 64 MiB relies on the SQLite-backed swapfile instead.
export const DEFAULT_MEMORY_MIB = 64;
const MIN_FREE_KBYTES = 4096;
export const DEFAULT_SWAP_MIB = 128;

export type GuestSwapMode = "zswap" | "zram" | "none";
export type GuestSwap = GuestSwapMode | { mode: GuestSwapMode; mib?: number };

/** Minimal Durable Object state surface used here; Node probes omit it. */
export interface GuestRuntimeContext {
  waitUntil?(promise: Promise<unknown>): void;
  readonly storage?: DurableObjectStorage;
}

export interface RemoteOptions {
  http: boolean;
  ssh?: { publicKey: string; hostKey?: string; saveHostKey(key: string): Promise<void> };
  /** SQLite-backed DO storage: enables the durable kwdata disk and chunked image cache. */
  storage?: DurableObjectStorage;
  /** Optional DO context; supplies waitUntil and/or storage if not passed directly. */
  context?: GuestRuntimeContext;
  /** Optional network override; remote guests create a GuestNetwork by default. null disables it. */
  net?: GuestNetworkOption | null;
  /** Guest RAM in MiB (default DEFAULT_MEMORY_MIB). */
  memoryMiB?: number;
  /** Swap mode (default: 128 MiB zswap swapfile on /data). */
  swap?: GuestSwap;
  /** Raw TCP probe before the fetch bridge for Cloudflare IPs; 0 always bridges, as hosted Workers must. */
  cloudflareRawProbeMs?: number;
}

export interface ProbeOptions {
  /** Optional DO storage used for the chunked image cache (and persistent disk when persistentDisk is true). */
  storage?: DurableObjectStorage;
  context?: GuestRuntimeContext;
  /** Probe stays offline unless a network is explicitly supplied. */
  net?: GuestNetworkOption | null;
  swap?: GuestSwap;
  /** Use the DO's persistent data disk for the probe instead of an ephemeral in-memory one (default false). */
  persistentDisk?: boolean;
}

interface BootOptions {
  storage?: DurableObjectStorage;
  persistentDisk: boolean;
  ssh: boolean;
  net?: GuestNetworkOption | null;
  swap?: GuestSwap;
}

const networks = new WeakMap<KernelHandle, GuestNetwork>();

function isGuestNetwork(network: GuestNetworkOption | null | undefined): network is GuestNetwork {
  return !!network && typeof network === "object" && "pumpWhile" in network &&
    typeof network.pumpWhile === "function" && "installCaCert" in network;
}

/** The network attached to a running remote guest, for worker stream/request pumping. */
export function guestNetwork(vm: KernelHandle): GuestNetwork | undefined {
  return networks.get(vm);
}

/** Run an operation on a guest while pumping its queued network jobs from the current request. */
export function pumpGuest<T>(vm: KernelHandle, operation: Promise<T>): Promise<T> {
  const network = networks.get(vm);
  return network ? network.pumpWhile(operation) : operation;
}

function closeNetwork(network: GuestNetworkOption | null | undefined) {
  if (isGuestNetwork(network)) {
    try {
      network.close();
    } catch {
      // Best effort cleanup on boot failure or guest exit.
    }
  }
}

async function remoteNetwork(storage?: DurableObjectStorage, cloudflareRawProbeMs?: number) {
  if (!storage) return createGuestNetwork({ cloudflareRawProbeMs });
  // The guest trust bundle persists across boots. Keep its signing key in
  // private host storage so subsequent boots reuse the same trust anchor.
  let ca = await storage.get<{ keyPem: string; certPem: string }>("rex:network-ca");
  if (!ca) {
    const { keyPem, certPem } = await generateCaCertificate();
    ca = { keyPem, certPem };
    await storage.put("rex:network-ca", ca);
  }
  return createGuestNetwork({ caKeyPem: ca.keyPem, caCertPem: ca.certPem, cloudflareRawProbeMs });
}

function swapOptions(swap: GuestSwap | undefined): { zram?: boolean | number; zswap?: boolean | number } {
  const config = typeof swap === "object" ? swap : { mode: swap ?? "zswap", mib: undefined as number | undefined };
  if (config.mode === "none") return {};
  if (config.mode === "zram") return { zram: config.mib ?? true };
  // The data disk is always attached (persistent in a DO, in-memory in probes),
  // so the base initramfs can create /data/swapfile and enable zswap.
  const mib = config.mib ?? DEFAULT_SWAP_MIB;
  return mib > 0 ? { zswap: mib } : {};
}

async function command(vm: KernelHandle, program: string, args: string[], user = "user", abort?: AbortSignal) {
  const { stdout, stderr, exitCode, signal } = await pumpGuest(vm, vm.exec(program, args, { user, timeout: 12_000, signal: abort }));
  if (exitCode !== 0) throw new Error(`${program} ${args.join(" ")} (${signal ?? exitCode}): ${stderr || stdout}`);
  return stdout.trim();
}

async function bootGuest(
  kernel: WebAssembly.Module,
  assets: GuestAssets,
  memoryMiB: number,
  steps: Record<string, string>,
  setStage: (stage: string) => void,
  options: BootOptions,
) {
  let vm: KernelHandle | undefined;
  try {
    setStage("load guest images");
    // Open sequentially so a first DO seed streams one image at a time and
    // never holds all ~32 MiB of guest images resident together.
    const distro = await openGuestImage(assets, "alpine.erofs", { storage: options.storage });
    const rexDisk = await openGuestImage(assets, "rex.erofs", { storage: options.storage });
    const sshDisk = options.ssh ? await openGuestImage(assets, "ssh.erofs", { storage: options.storage }) : undefined;
    setStage("open data disk");
    const dataDisk = options.persistentDisk && options.storage?.sql
      ? await DataDisk.open(options.storage, kernel)
      : await MemoryDataDisk.open(kernel);
    // Keep rex on /dev/wdb and ssh on /dev/wdc; init finds kwdata by label.
    const disks: BlockDevice[] = [rexDisk, ...(sshDisk ? [sshDisk] : []), dataDisk];
    setStage("boot Alpine");
    vm = await createKernel({
      kernel,
      distro,
      disks,
      worker: false,
      cpus: 1,
      jit: false,
      memoryMiB,
      memoryFallbackMiB: [],
      net: options.net ?? undefined,
      ...swapOptions(options.swap),
    });
    if (isGuestNetwork(options.net)) {
      networks.set(vm, options.net);
    }
    steps.linux = await command(vm, "uname", ["-sm"], "user", AbortSignal.timeout(10_000));
    // EROFS decompresses lz4 clusters with allocations that may fail rather
    // than reclaim. In a small guest under memory pressure that fails page
    // reads of /mnt/rex (programs then die of SIGBUS); keep a larger reserve.
    await command(vm, "/bin/sh", ["-c", `echo ${MIN_FREE_KBYTES} > /proc/sys/vm/min_free_kbytes`], "root");
    setStage("mount Rex disk");
    await command(vm, "mkdir", ["-p", "/mnt/rex"], "root");
    try {
      await command(vm, "mount", ["-t", "erofs", "-o", "ro", "/dev/wdb", "/mnt/rex"], "root");
    } catch (error) {
      steps.kernelLog = await command(vm, "dmesg", [], "root")
        .then((log) => log.split("\n").slice(-25).join("\n"))
        .catch((cause) => String(cause));
      throw error;
    }
    // Deployed Workers advance their clock across I/O, rather than during
    // CPU-bound guest boot. Go refuses to start if CLOCK_MONOTONIC is zero.
    setStage("wait for guest clock");
    const clockStart = performance.now();
    for (let attempt = 0; attempt < 10; attempt++) {
      await new Promise((resolve) => setTimeout(resolve, 50));
      steps.guestUptime = await command(vm, "cat", ["/proc/uptime"]);
      if (Number(steps.guestUptime.split(/\s+/)[0]) > 0) break;
    }
    steps.hostClockElapsedMs = String(performance.now() - clockStart);
    if (!(Number(steps.guestUptime.split(/\s+/)[0]) > 0)) {
      throw new Error("Guest CLOCK_MONOTONIC did not advance after waiting for host timers");
    }
    return vm;
  } catch (error) {
    if (vm) {
      networks.delete(vm);
      await vm.stop();
    }
    throw error;
  }
}

async function writeGuestFile(vm: KernelHandle, path: string, data: string) {
  const result = await pumpGuest(vm, vm.exec("/bin/sh", ["-c", 'umask 077; cat > "$1"', "sh", path], { user: "root", input: data }));
  if (result.exitCode !== 0) throw new Error(`Writing ${path}: ${result.stderr}`);
}

async function startSsh(vm: KernelHandle, ssh: NonNullable<RemoteOptions["ssh"]>) {
  await command(vm, "/bin/sh", ["-ec", `
    mkdir -p /mnt/ssh /etc/ssh /var/empty /run/sshd /usr/lib/ssh
    mount -t erofs -o ro /dev/wdc /mnt/ssh
    ln -sf /mnt/rex/rex /usr/bin/rex
    ln -sf /mnt/ssh/usr/sbin/sshd /usr/sbin/sshd
    ln -sf /mnt/ssh/usr/bin/ssh-keygen /usr/bin/ssh-keygen
    for file in /mnt/ssh/usr/lib/ssh/*; do ln -sf "$file" /usr/lib/ssh/; done
    for file in /mnt/ssh/usr/lib/libcrypto.so.3 /mnt/ssh/usr/lib/libz.so.1*; do ln -sf "$file" /usr/lib/; done
    # Unlock the account for key login; password authentication is disabled.
    sed -i 's/^user:[^:]*:/user:*:/' /etc/shadow
    chmod 755 /var/empty
  `], "root");
  const hostKeyPath = "/etc/ssh/ssh_host_ed25519_key";
  if (ssh.hostKey) {
    await writeGuestFile(vm, hostKeyPath, ssh.hostKey);
  } else {
    // Keep a key already in the persistent root overlay; otherwise generate.
    const existing = await pumpGuest(vm, vm.exec("/bin/sh", ["-c", 'if [ -s "$1" ]; then cat "$1"; fi', "sh", hostKeyPath], { user: "root" }));
    let key = existing.exitCode === 0 ? existing.stdout.trim() : "";
    if (!key) {
      await command(vm, "rm", ["-f", hostKeyPath, `${hostKeyPath}.pub`], "root");
      await command(vm, "/usr/bin/ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", hostKeyPath], "root");
      key = await command(vm, "cat", [hostKeyPath], "root");
    }
    await ssh.saveHostKey(key + "\n");
  }
  await writeGuestFile(vm, "/etc/ssh/authorized_keys", ssh.publicKey.trim() + "\n");
  await command(vm, "chmod", ["644", "/etc/ssh/authorized_keys"], "root");
  await writeGuestFile(vm, "/etc/ssh/sshd_config", [
    "Port 2222", "ListenAddress 127.0.0.1", `HostKey ${hostKeyPath}`,
    "AuthorizedKeysFile /etc/ssh/authorized_keys", "AuthenticationMethods publickey",
    "PasswordAuthentication no", "KbdInteractiveAuthentication no", "PermitRootLogin no",
    "AllowUsers user", "UseDNS no", "AllowAgentForwarding no", "X11Forwarding no",
    // OpenSSH also uses the TCP forwarding permission table for Unix sockets.
    // Allow local forwarding so Rex can connect to its remote Unix socket.
    "AllowTcpForwarding local", "AllowStreamLocalForwarding local", "PermitTunnel no",
    "MaxStartups 2:50:4", "MaxSessions 4", "LoginGraceTime 30",
    "ClientAliveInterval 30", "ClientAliveCountMax 4",
    "PidFile /run/sshd.pid", "",
  ].join("\n"));
  await command(vm, "/usr/sbin/sshd", ["-t", "-f", "/etc/ssh/sshd_config"], "root");
  await command(vm, "/usr/sbin/sshd", ["-f", "/etc/ssh/sshd_config", "-E", "/var/log/sshd.log"], "root");
}

function releaseOnExit(vm: KernelHandle, lease: KernelLease) {
  void vm.exited.then(() => lease.release(), () => lease.release());
}

export function startRemoteRex(kernel: WebAssembly.Module, assets: GuestAssets, options: RemoteOptions) {
  return Effect.tryPromise(async () => {
    const lease = await acquireKernelLease({ timeoutMs: 8_000 });
    let vm: KernelHandle | undefined;
    let network: GuestNetworkOption | null | undefined;
    let networkClosed = false;
    const close = () => {
      if (networkClosed) {
        return;
      }
      networkClosed = true;
      closeNetwork(network);
    };
    try {
      const storage = options.storage ?? options.context?.storage;
      // A cold local workerd guest occasionally never starts kwtty. Retry
      // only before Rex has accepted any sessions, as Computerplease does.
      for (let attempt = 0; ; attempt++) {
        network = options.net === undefined ? await remoteNetwork(storage, options.cloudflareRawProbeMs) : options.net;
        networkClosed = false;
        try {
          vm = await bootGuest(kernel, assets, options.memoryMiB ?? DEFAULT_MEMORY_MIB, {}, () => {}, {
            storage,
            persistentDisk: true,
            ssh: !!options.ssh,
            net: network,
            swap: options.swap,
          });
          break;
        } catch (error) {
          close();
          const retryable = attempt < 1 && options.net === undefined &&
            ["ABORTED", "ETIMEDOUT"].includes(String((error as { code?: string })?.code));
          if (!retryable) throw error;
        }
      }
      // createKernel owns the network on exit, but close explicitly on our
      // error paths and delete the lookup entry when the kernel exits.
      const cleanup = () => {
        if (vm) {
          networks.delete(vm);
        }
        close();
      };
      vm.exited.then(cleanup, cleanup);
      if (isGuestNetwork(network)) {
        await pumpGuest(vm, network.installCaCert(vm));
      }
      if (options.ssh) await startSsh(vm, options.ssh);
      await command(vm, rex, ["server", "start", ...(options.http ? ["--extra-listen", "http://127.0.0.1:7297", "--allow-anonymous"] : [])]);
      releaseOnExit(vm, lease);
      return vm;
    } catch (error) {
      try {
        if (vm) {
          networks.delete(vm);
          await vm.stop();
        }
        close();
      } finally {
        lease.release();
      }
      throw error;
    }
  });
}

export function probeRex(kernel: WebAssembly.Module, assets: GuestAssets, memoryMiB: number, options: ProbeOptions = {}) {
  return Effect.tryPromise(async () => {
    let lease: KernelLease;
    try {
      lease = await acquireKernelLease({ timeoutMs: 0 });
    } catch (error) {
      if (error instanceof KernelBusyError) return { ok: false, busy: true } as const;
      throw error;
    }
    const startedAt = Date.now();
    const steps: Record<string, string> = {};
    let vm: KernelHandle | undefined;
    let stage = "load guest images";
    try {
      const storage = options.storage ?? options.context?.storage;
      vm = await bootGuest(kernel, assets, memoryMiB, steps, (value) => { stage = value; }, {
        storage,
        persistentDisk: options.persistentDisk ?? false,
        ssh: false,
        net: options.net ?? null,
        swap: options.swap,
      });
      stage = "run Rex binary";
      steps.version = await command(vm, rex, ["version"]);
      stage = "start and query Rex server";
      await command(vm, rex, ["server", "start"]);
      steps.status = await command(vm, rex, ["server", "status"]);
      stage = "create a Rex session";
      await command(vm, rex, ["new", "probe", "--", "sh", "-c", `echo ${runMarker}; exec sh`]);
      stage = "capture Rex PTY output";
      let capture = "";
      for (let attempt = 0; attempt < 10; attempt++) {
        capture = await command(vm, rex, ["capture", "-s", "probe"]);
        if (capture.split("\n").some((line) => line.trim() === runMarker)) break;
        await new Promise((resolve) => setTimeout(resolve, 100));
      }
      if (!capture.split("\n").some((line) => line.trim() === runMarker)) throw new Error(`PTY marker missing: ${capture}`);
      steps.capture = capture;
      stage = "stop Rex";
      await command(vm, rex, ["server", "stop"]);
      return { ok: true, memoryMiB, elapsedMs: Date.now() - startedAt, steps } as const;
    } catch (error) {
      return { ok: false, stage, error: String(error), memoryMiB, elapsedMs: Date.now() - startedAt, steps } as const;
    } finally {
      try {
        await vm?.stop();
      } finally {
        lease.release();
      }
    }
  });
}
