import * as Effect from "effect/Effect";
import { createKernel, type BlockDevice, type KernelHandle } from "unkernel/web";

const MiB = 1024 * 1024;
const rex = "/mnt/rex/rex";
const runMarker = "TARA_REX_PTY_OK";
let guestActive = false;

function imageDisk(bytes: Uint8Array): BlockDevice {
  return {
    size: bytes.byteLength,
    readOnly: true,
    flags: 1,
    read(offset, views) {
      for (const view of views) {
        view.set(bytes.subarray(offset, offset + view.byteLength));
        offset += view.byteLength;
      }
    },
    write() {
      throw new Error("Guest image is read-only");
    },
  };
}

type GuestAssets = { getImage(name: string): Promise<Response> };
export interface RemoteOptions {
  http: boolean;
  ssh?: { publicKey: string; hostKey?: string; saveHostKey(key: string): Promise<void> };
}

async function readImage(assets: GuestAssets, name: string) {
  const response = await assets.getImage(name);
  if (!response.ok) throw new Error(`Guest asset ${name} unavailable: ${response.status}`);
  const bytes = new Uint8Array(await response.arrayBuffer());
  if (bytes.byteLength < 4096 || bytes.byteLength > 25 * MiB || bytes.byteLength % 512 !== 0) {
    throw new Error(`Invalid guest disk size: ${name}`);
  }
  const superblock = new DataView(bytes.buffer, bytes.byteOffset + 1024);
  if (superblock.getUint32(0, true) !== 0xe0f5e1e2) throw new Error(`Invalid EROFS magic: ${name}`);
  if (superblock.getUint8(12) !== 12) {
    throw new Error(`Unsupported EROFS block size ${2 ** superblock.getUint8(12)} in ${name}; rebuild with 4096-byte blocks`);
  }
  return imageDisk(bytes);
}

async function command(vm: KernelHandle, program: string, args: string[], user = "user", abort?: AbortSignal) {
  const { stdout, stderr, exitCode, signal } = await vm.exec(program, args, { user, timeout: 12_000, signal: abort });
  if (exitCode !== 0) throw new Error(`${program} ${args.join(" ")} (${signal ?? exitCode}): ${stderr || stdout}`);
  return stdout.trim();
}

async function bootGuest(kernel: WebAssembly.Module, assets: GuestAssets, memoryMiB: number, steps: Record<string, string>, setStage: (stage: string) => void, ssh = false) {
  let vm: KernelHandle | undefined;
  try {
    const [distro, rexDisk] = await Promise.all([readImage(assets, "alpine.erofs"), readImage(assets, "rex.erofs")]);
    const disks = ssh ? [rexDisk, await readImage(assets, "ssh.erofs")] : [rexDisk];
    setStage("boot Alpine");
    vm = await createKernel({ kernel, distro, disks, worker: false, cpus: 1, jit: false, memoryMiB, memoryFallbackMiB: [] });
    steps.linux = await command(vm, "uname", ["-sm"], "user", AbortSignal.timeout(10_000));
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
    await vm?.stop();
    throw error;
  }
}

async function writeGuestFile(vm: KernelHandle, path: string, data: string) {
  const result = await vm.exec("/bin/sh", ["-c", 'umask 077; cat > "$1"', "sh", path], { user: "root", input: data });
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
    await command(vm, "/usr/bin/ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", hostKeyPath], "root");
    await ssh.saveHostKey(await command(vm, "cat", [hostKeyPath], "root") + "\n");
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

export function startRemoteRex(kernel: WebAssembly.Module, assets: GuestAssets, options: RemoteOptions) {
  return Effect.tryPromise(async () => {
    if (guestActive) throw new Error("Guest already running in this isolate");
    guestActive = true;
    let vm: KernelHandle | undefined;
    try {
      // A cold local workerd guest occasionally never starts kwtty. Retry
      // only before Rex has accepted any sessions, as Computerplease does.
      for (let attempt = 0; ; attempt++) {
        try {
          vm = await bootGuest(kernel, assets, 96, {}, () => {}, !!options.ssh);
          break;
        } catch (error) {
          if (attempt >= 1 || !["ABORTED", "ETIMEDOUT"].includes(String((error as { code?: string })?.code))) throw error;
        }
      }
      if (options.ssh) await startSsh(vm, options.ssh);
      await command(vm, rex, ["server", "start", ...(options.http ? ["--extra-listen", "http://127.0.0.1:7297", "--allow-anonymous"] : [])]);
      void vm.exited.then(() => { guestActive = false; });
      return vm;
    } catch (error) {
      try { await vm?.stop(); } finally { guestActive = false; }
      throw error;
    }
  });
}

export function probeRex(kernel: WebAssembly.Module, assets: GuestAssets, memoryMiB: number) {
  return Effect.tryPromise(async () => {
    if (guestActive) return { ok: false, busy: true } as const;
    guestActive = true;
    const startedAt = Date.now();
    const steps: Record<string, string> = {};
    let vm: KernelHandle | undefined;
    let stage = "load guest images";
    try {
      vm = await bootGuest(kernel, assets, memoryMiB, steps, (value) => { stage = value; });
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
        guestActive = false;
      }
    }
  });
}
