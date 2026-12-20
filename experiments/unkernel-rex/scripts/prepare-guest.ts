import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFile, mkdir, mkdtemp, readFile, rename, rm, stat, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import * as Effect from "effect/Effect";
import { fetchDistro } from "unkernel/node";

const archiveUrl = "https://blob.superlogical.com/download/rex/preview/b74a3a36ea94fa14b30a6891bec2f6f7016a647d/rex-linux-arm64-musl.tar.gz";
const archiveHash = "1c075ccb320c7fc9d12141b2bf11e539d044301a6989535ddc00bafc6f4c6c41";
const alpineHash = "562fe5903b78ff621cb06ba89c16a07a62eb951fbbad3a2873975a09541c28bc";
const output = fileURLToPath(new URL("../.artifacts/guest/", import.meta.url));
const artifactRoot = fileURLToPath(new URL("../.artifacts/", import.meta.url));
const mkfs = process.env.MKFS_EROFS ?? "mkfs.erofs";
const docker = process.argv.includes("--docker");

function verify(bytes: Uint8Array, expected: string, label: string) {
  if (createHash("sha256").update(bytes).digest("hex") !== expected) {
    throw new Error(`${label} failed SHA-256 verification`);
  }
}

const tool = spawnSync(docker ? "docker" : mkfs, docker ? ["info", "--format", "{{.ServerVersion}}"] : ["--help"], { stdio: "ignore", timeout: 15_000 });
if (tool.error || tool.status !== 0) {
  console.error(docker
    ? "Cannot connect to the Docker daemon. Start Docker Desktop (macOS: open -a Docker), wait until docker info succeeds, then run pnpm prepare:guest --docker again."
    : `Cannot run ${mkfs}. Install erofs-utils (macOS: brew install erofs-utils; Debian/Ubuntu: sudo apt install erofs-utils), set MKFS_EROFS, or use pnpm prepare:guest --docker.`);
  process.exit(1);
}

await Effect.runPromise(Effect.tryPromise(async () => {
  await mkdir(output, { recursive: true });
  const staging = await mkdtemp(join(artifactRoot, "prepare-"));
  try {
    const alpine = await fetchDistro("alpine");
    verify(await readFile(alpine), alpineHash, "Alpine image");
    const archive = join(staging, "rex.tar.gz");
    const response = await fetch(archiveUrl, { signal: AbortSignal.timeout(60_000) });
    if (!response.ok) throw new Error(`Rex download failed: ${response.status}`);
    const bytes = new Uint8Array(await response.arrayBuffer());
    verify(bytes, archiveHash, "Rex archive");
    await writeFile(archive, bytes);

    const rexRoot = join(staging, "rex-root");
    await mkdir(rexRoot);
    execFileSync("tar", ["-xzf", archive, "-C", rexRoot, "rex"]);
    const image = join(staging, "rex.erofs");
    // Match the guest's 4 KiB pages even on hosts with 16 KiB pages (Apple Silicon).
    const options = ["-b4096", "-x-1", "-zlz4hc,12", "-L", "rex"];
    if (docker) {
      execFileSync("docker", ["run", "--rm", "--mount", `type=bind,source=${staging},target=/guest`,
        "ubuntu:24.04", "sh", "-ec",
        'apt-get update -qq && apt-get install -y -qq --no-install-recommends erofs-utils=1.7.1-1build2 && exec mkfs.erofs "$@"',
        "mkfs.erofs", ...options, "/guest/rex.erofs", "/guest/rex-root"], { stdio: "inherit" });
    } else {
      execFileSync(mkfs, [...options, image, rexRoot], { stdio: "inherit" });
    }
    const imageSize = (await stat(image)).size;
    if (imageSize > 25 * 1024 * 1024) throw new Error("Rex image exceeds the Workers asset size limit");
    await copyFile(alpine, join(staging, "alpine.erofs"));
    await rename(join(staging, "alpine.erofs"), join(output, "alpine.erofs"));
    await rename(image, join(output, "rex.erofs"));
    console.log(`Prepared Alpine and Rex 1.0.2-preview.3 assets (Rex disk: ${imageSize} bytes)`);
  } finally {
    await rm(staging, { recursive: true, force: true });
  }
}));
