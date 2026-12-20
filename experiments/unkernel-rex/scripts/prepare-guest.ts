import { execFileSync } from "node:child_process";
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

function verify(bytes: Uint8Array, expected: string, label: string) {
  if (createHash("sha256").update(bytes).digest("hex") !== expected) {
    throw new Error(`${label} failed SHA-256 verification`);
  }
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
    execFileSync(process.env.MKFS_EROFS ?? "mkfs.erofs", ["-zlz4hc,12", "-L", "rex", image, rexRoot], { stdio: "inherit" });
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
