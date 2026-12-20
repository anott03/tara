import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import WebSocket from "ws";

const base = process.env.WORKSPACE_URL ?? "http://127.0.0.1:8790";
const token = process.env.WORKSPACE_TOKEN ?? "local_tara_container_token_00000000";
const workspace = `/w/smoke-${randomUUID()}`;
const headers = { Authorization: `Bearer ${token}` };

async function request(path: string, status: number, options?: RequestInit, prefix = workspace) {
  const response = await fetch(`${base}${prefix}/${path}`, { signal: AbortSignal.timeout(60_000), headers, ...options });
  assert.equal(response.status, status, response.status === status ? path : `${path}: ${await response.text()}`);
  return response;
}

await request("preview/", 401, { headers: {} });
const session = await request("session", 204, { method: "POST" });
const cookie = session.headers.get("set-cookie")?.split(";")[0];
assert.ok(cookie);
const browser = { headers: { Cookie: cookie, Origin: new URL(base).origin } };
await request("preview/", 401, browser, `${workspace}-other`);
const initial = await request("preview/", 200, browser);
assert.match(await initial.text(), /Revision 0/);
const boot = initial.headers.get("x-workspace-boot");
assert.ok(boot);

const live = new URL(`${workspace}/preview/live`, base);
live.protocol = live.protocol === "https:" ? "wss:" : "ws:";
const socket = new WebSocket(live.href, { headers: browser.headers, handshakeTimeout: 15_000 });
try {
  const [first] = await once(socket, "message", { signal: AbortSignal.timeout(20_000) });
  assert.deepEqual(JSON.parse(first.toString()), { revision: 0 });
  const event = once(socket, "message", { signal: AbortSignal.timeout(65_000) });
  void event.catch(() => {});
  const edit = { method: "POST", body: JSON.stringify({ expectedRevision: 0, title: "Updated <preview>", message: "Restores from the DO" }) };
  const saved = await (await request("edit", 200, edit)).json() as { previewSynced: boolean };
  assert.equal(saved.previewSynced, true);
  const [updated] = await event;
  assert.deepEqual(JSON.parse(updated.toString()), { revision: 1 });
  await request("edit", 409, edit);
  const checkpoint = await (await request("checkpoint", 200)).json() as { revision: number };
  assert.equal(checkpoint.revision, 1);

  await request("stop", 204, { method: "POST" });
  const restored = await request("preview/", 200, browser);
  const restoredBoot = restored.headers.get("x-workspace-boot");
  assert.ok(restoredBoot);
  assert.notEqual(restoredBoot, boot);
  assert.match(await restored.text(), /Updated &lt;preview&gt;[\s\S]*Revision 1/);
} finally {
  socket.terminate();
  await request("stop", 204, { method: "POST" });
}
console.log("Authenticated HTTP and WebSocket preview, revision conflict, and checkpoint restore passed.");
