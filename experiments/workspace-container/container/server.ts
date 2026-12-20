import { randomUUID } from "node:crypto";
import { renameSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { WebSocketServer, WebSocket } from "ws";
import { contentFile, readContent, renderPage, type Checkpoint } from "./checkout/page.ts";

const bootId = randomUUID();
const temporaryFile = new URL("./checkout/content.tmp", import.meta.url).pathname;
const sockets = new WebSocketServer({ noServer: true, maxPayload: 4096 });
const revisionEvent = (revision: number) => JSON.stringify({ revision });

const server = createServer(async (request, response) => {
  const pathname = new URL(request.url ?? "/", "http://container").pathname;
  if (request.method === "POST" && pathname === "/_checkpoint") {
    try {
      request.setEncoding("utf8");
      let body = "";
      for await (const chunk of request) {
        body += chunk;
        if (body.length > 4096) {
          response.writeHead(413).end();
          return;
        }
      }
      const checkpoint: Checkpoint = JSON.parse(body);
      const current = readContent();
      if (JSON.stringify(current) !== JSON.stringify(checkpoint)) {
        writeFileSync(temporaryFile, JSON.stringify(checkpoint));
        renameSync(temporaryFile, contentFile);
        for (const socket of sockets.clients) {
          if (socket.readyState === WebSocket.OPEN) socket.send(revisionEvent(checkpoint.revision));
        }
      }
      // The local container proxy can fail if the next preview reuses this connection.
      response.writeHead(204, { Connection: "close" }).end();
    } catch (error) {
      console.error("Failed to apply checkout checkpoint", error);
      response.writeHead(500).end();
    }
    return;
  }

  if (request.method === "GET" && pathname === "/") {
    response.writeHead(200, {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      "x-workspace-boot": bootId,
    }).end(renderPage(readContent()));
    return;
  }
  response.writeHead(404).end();
});

server.on("upgrade", (request, socket, head) => {
  if (request.url !== "/live") {
    socket.destroy();
    return;
  }
  sockets.handleUpgrade(request, socket, head, (connection) => {
    connection.send(revisionEvent(readContent().revision));
  });
});

server.listen(8080, "0.0.0.0");
