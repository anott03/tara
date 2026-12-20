import { readFileSync } from "node:fs";

export interface Checkpoint {
  revision: number;
  title: string;
  message: string;
}

export const contentFile = new URL("./content.json", import.meta.url).pathname;
export const readContent = (): Checkpoint => JSON.parse(readFileSync(contentFile, "utf8"));

const entities: Record<string, string> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
const escape = (text: string) => text.replace(/[&<>"']/g, (character) => entities[character]);

export function renderPage(content: Checkpoint) {
  return `<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escape(content.title)}</title>
<main>
  <h1>${escape(content.title)}</h1>
  <p>${escape(content.message)}</p>
  <small>Revision ${content.revision}</small>
</main>
<script>
  const socketUrl = new URL("./live", location.href);
  socketUrl.protocol = location.protocol === "https:" ? "wss:" : "ws:";
  const socket = new WebSocket(socketUrl);
  socket.onmessage = ({ data }) => {
    if (JSON.parse(data).revision !== ${content.revision}) location.reload();
  };
</script>
</html>`;
}
