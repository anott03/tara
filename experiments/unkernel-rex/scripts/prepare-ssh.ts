import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, rename, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import * as Effect from "effect/Effect";

const packages = {
  "openssh-server-10.3_p1-r2": "51d8d9821c862a71502d67e650b3c94da0e2a4c5e6175a227bc0db8a189dfbfd",
  "openssh-keygen-10.3_p1-r2": "c7ba694e102891f34cc53f143356ec28f961d5e98ac58e6333bec352bffed452",
  "libcrypto3-3.5.10-r0": "98038bb712e8e3e9c89e892760c509c4ae2f48a8052d5a5d10973b69c0379ee2",
  "zlib-1.4-r0": "d3e30d012a3445222b0b4a28f1d4d97ce67387f8b48561921111696da174f0de",
};
const artifactRoot = join(import.meta.dirname, "../.artifacts");
const docker = process.argv.includes("--docker");

await Effect.runPromise(Effect.tryPromise(async () => {
  await mkdir(join(artifactRoot, "guest"), { recursive: true });
  const staging = await mkdtemp(join(artifactRoot, "ssh-"));
  try {
    const root = join(staging, "root");
    await mkdir(root);
    for (const [name, hash] of Object.entries(packages)) {
      const response = await fetch(`https://dl-cdn.alpinelinux.org/alpine/v3.24/main/aarch64/${name}.apk`, { signal: AbortSignal.timeout(30_000) });
      if (!response.ok) throw new Error(`${name}: ${response.status}`);
      const bytes = new Uint8Array(await response.arrayBuffer());
      if (createHash("sha256").update(bytes).digest("hex") !== hash) throw new Error(`${name}: SHA-256 mismatch`);
      const file = join(staging, `${name}.apk`);
      await writeFile(file, bytes);
      if (!docker) {
        // APK v2 packages contain multiple gzip/tar members. Only the
        // executables and libraries are needed; guest config is generated.
        execFileSync("tar", ["-ixzf", file, "-C", root, "usr"], { stdio: "inherit" });
      }
    }
    const image = join(staging, "ssh.erofs");
    const options = ["-b4096", "-x-1", "-zlz4hc,12", "-L", "ssh"];
    if (docker) {
      execFileSync("docker", ["run", "--rm", "--mount", `type=bind,source=${staging},target=/guest`,
        "ubuntu:24.04", "sh", "-ec",
        'trap \'rm -rf /guest/root\' EXIT; apt-get update -qq && apt-get install -y -qq --no-install-recommends erofs-utils=1.7.1-1build2 && for apk in /guest/*.apk; do tar -ixzf "$apk" -C /guest/root usr; done && mkfs.erofs "$@"',
        "mkfs.erofs", ...options, "/guest/ssh.erofs", "/guest/root"], { stdio: "inherit" });
    } else {
      execFileSync(process.env.MKFS_EROFS ?? "mkfs.erofs", [...options, image, root], { stdio: "inherit" });
    }
    await rename(image, join(artifactRoot, "guest/ssh.erofs"));
    console.log("Prepared OpenSSH ARM64 guest disk");
  } finally {
    await rm(staging, { recursive: true, force: true });
  }
}));
