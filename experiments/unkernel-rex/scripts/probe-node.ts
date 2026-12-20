import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import * as Effect from "effect/Effect";
import { probeRex } from "../src/guest.ts";

const memoryMiB = Number(process.argv[2] ?? 96);
if (memoryMiB !== 64 && memoryMiB !== 96) throw new Error("Use 64 or 96 MiB");

const require = createRequire(import.meta.url);
const kernel = await WebAssembly.compile(await readFile(require.resolve("unkernel/unkernel.wasm")));
const result = await Effect.runPromise(probeRex(kernel, {
  async fetch(url) {
    const name = new URL(url).pathname.slice(1);
    return new Response(await readFile(new URL(`../.artifacts/guest/${name}`, import.meta.url)));
  },
}, memoryMiB));
console.log(JSON.stringify(result, null, 2));
process.exitCode = result.ok ? 0 : 1;
