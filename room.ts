import { randomBytes } from "node:crypto";
import { createServer } from "node:http";
import { once } from "node:events";
import { WebSocketServer, WebSocket } from "ws";

export const protocol = "menterelay.lab.v1";
const limit = 65531;

// Loopback-only test adapter. Each pair has two single-use upgrade tickets.
export async function startLab() {
  const server = createServer((_, res) => res.writeHead(404).end());
  const sockets = new WebSocketServer({ noServer: true, maxPayload: limit, perMessageDeflate: false });
  const tickets = new Map<string, (socket: WebSocket) => void>();
  const stats = { messages: 0, bytes: 0 };
  function pair() {
    const peers: WebSocket[] = [];
    return [0, 1].map(index => {
      const ticket = randomBytes(32).toString("hex");
      tickets.set("Bearer " + ticket, socket => {
        peers[index] = socket;
        socket.on("error", () => socket.terminate());
        socket.on("close", () => peers[1-index]?.close());
        socket.on("message", (data, binary) => {
          const peer = peers[1-index];
          if (!binary || !Buffer.isBuffer(data) || !data.length) return socket.close(1003);
          if (peer?.readyState !== WebSocket.OPEN || peer.bufferedAmount > 262144) return socket.close(1013);
          stats.messages++;
          stats.bytes += data.length;
          peer.send(data, { binary: true });
        });
      });
      return ticket;
    });
  }
  server.on("upgrade", (req, socket, head) => {
    socket.on("error", () => socket.destroy());
    const key = req.headers.authorization ?? "";
    const accept = tickets.get(key);
    if (!accept || req.url !== "/" || req.headers.origin !== undefined ||
        req.headers["sec-websocket-protocol"] !== protocol) {
      socket.end("HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
      return;
    }
    tickets.delete(key);
    sockets.handleUpgrade(req, socket, head, accept);
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("No local port");
  return {
    port: address.port, pair, stats,
    close() {
      tickets.clear();
      for (const socket of sockets.clients) socket.terminate();
      sockets.close();
      server.close();
      server.closeAllConnections();
    },
  };
}
