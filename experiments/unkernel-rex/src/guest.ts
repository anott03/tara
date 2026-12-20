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

async function command(vm: KernelHandle, program: string, args: string[], user = "user") {
  const { stdout, stderr, exitCode, signal } = await vm.exec(program, args, { user, timeout: 12_000 });
  if (exitCode !== 0) throw new Error(`${program} ${args.join(" ")} (${signal ?? exitCode}): ${stderr || stdout}`);
  return stdout.trim();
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
      const [distro, rexDisk] = await Promise.all([readImage(assets, "alpine.erofs"), readImage(assets, "rex.erofs")]);
      stage = "boot Alpine";
      vm = await createKernel({ kernel, distro, disks: [rexDisk], worker: false, cpus: 1, jit: false, memoryMiB, memoryFallbackMiB: [] });
      steps.linux = await command(vm, "uname", ["-sm"]);
      stage = "mount Rex disk";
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
      stage = "wait for guest clock";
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
