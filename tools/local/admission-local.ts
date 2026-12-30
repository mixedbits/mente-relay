// Loopback test adapter. Hosted admission must have its own issuer and runtime policy.
import { createServer } from "node:http";
import { once } from "node:events";
import { WebSocket, WebSocketServer } from "ws";
import { Invitations } from "./invitation-local.ts";
import { Returns } from "./return-local.ts";
import {
  verifyGrant,
  verifyInvitation,
  admitDesktop,
  deadlineMs,
  protocol,
  type Policy,
} from "../../relay/src/admission.ts";

export async function listenLocal(issuer: CryptoKey) {
  const server = createServer((_, res) => res.writeHead(404).end());
  const ws = new WebSocketServer({ noServer: true, maxPayload: 405, perMessageDeflate: false });
  const stats = { packets: 0, labTickets: 0, scans: 0, returns: 0 };
  const withdrawn = new Set<string>();
  const passes = new Map<WebSocket, string>();
  const returns = new WeakMap<WebSocket, Returns>();
  const invitations = new WeakMap<WebSocket, Invitations>();
  const active = new Map<string, WebSocket>();
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("Loopback unavailable");
  const origin = "ws://127.0.0.1:" + address.port;
  const policy: Policy = { origin, issuer, now: Date.now, withdrawn: (id) => withdrawn.has(id) };
  let closing = false;
  server.on("upgrade", async (req, socket, head) => {
    if (req.headers["sec-websocket-protocol"] === "menterelay.lab.v1") stats.labTickets++;
    socket.on("error", () => socket.destroy());
    const deny = () => socket.end("HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    if (
      req.url !== "/" ||
      req.headers.origin !== undefined ||
      req.headers["sec-websocket-protocol"] !== protocol ||
      req.headersDistinct.authorization?.length !== 1 ||
      head.length
    )
      return deny();
    try {
      const auth = req.headers.authorization ?? "";
      if (auth.length === 751) {
        // Dispatch on the untrusted role byte. Both paths verify the signed role.
        const roleOffset = "Bearer ".length + 163 * 2;
        if (auth.slice(roleOffset, roleOffset + 2) === "03") {
          const grant = await verifyGrant(policy, auth);
          if (!grant || closing || socket.destroyed) return deny();
          const desktop = active.get(grant.room);
          const attach = desktop && returns.get(desktop)?.admit(grant);
          if (!attach) return deny();
          stats.returns++;
          return ws.handleUpgrade(req, socket, head, attach);
        }
        const scan = await verifyInvitation(policy, auth);
        if (!scan || closing || socket.destroyed) return deny();
        const desktop = active.get(scan.room);
        const attach = desktop && invitations.get(desktop)?.claim(scan);
        if (!attach) return deny();
        stats.scans++;
        return ws.handleUpgrade(req, socket, head, attach);
      }
      const pending = await admitDesktop(policy, auth);
      if (!pending || closing || socket.destroyed) return deny();
      ws.handleUpgrade(req, socket, head, (client) => {
        passes.set(client, pending.passId);
        let timer = setTimeout(() => client.terminate(), deadlineMs);
        client.on("error", () => client.terminate());
        client.on("close", () => {
          clearTimeout(timer);
          passes.delete(client);
          if (active.get(pending.room) === client) active.delete(pending.room);
        });
        let received = false;
        client.on("message", async (data, binary) => {
          if (!binary || !Buffer.isBuffer(data)) return client.terminate();
          const room = invitations.get(client);
          if (room && active.get(pending.room) === client && client.readyState === WebSocket.OPEN) {
            if ([8, 10, 11, 12, 14, 15, 16].includes(data[0])) return returns.get(client)?.control(data);
            return room.control(data);
          }
          if (received) return client.terminate();
          received = true;
          const valid = await pending.prove(new Uint8Array(data)).catch(() => false);
          if (!valid || closing || client.readyState !== WebSocket.OPEN) return client.terminate();
          clearTimeout(timer);
          function expire() {
            const remaining = pending!.expiresMs - Date.now();
            if (remaining <= 0) return client.close(4002, "Expired");
            timer = setTimeout(expire, Math.min(remaining, 86400000));
          }
          expire();
          if (client.readyState !== WebSocket.OPEN) return;
          const old = active.get(pending.room);
          active.set(pending.room, client);
          returns.set(client, new Returns(client, pending.passId, stats));
          if (old) returns.get(old)?.clear();
          invitations.set(client, new Invitations(client, pending.passId, pending.expiresMs));
          if (old) invitations.get(old)?.cancel();
          old?.close(4001, "Replaced");
          client.send(Uint8Array.of(1));
        });
        client.send(pending.nonce);
      });
    } catch {
      socket.destroy();
    }
  });
  return {
    origin,
    stats,
    port: address.port,
    withdraw(passId: string) {
      withdrawn.add(passId);
      for (const [client, id] of passes)
        if (id === passId) {
          returns.get(client)?.clear();
          invitations.get(client)?.cancel();
          client.close(4003, "Withdrawn");
        }
    },
    close() {
      closing = true;
      for (const client of ws.clients) client.terminate();
      ws.close();
      server.close();
      server.closeAllConnections();
    },
  };
}
