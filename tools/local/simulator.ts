import { spawnSync } from "node:child_process";
import { X509Certificate } from "node:crypto";
import { once } from "node:events";
import { connect, type Socket } from "node:net";
import { createServer } from "node:tls";
import { listenWorker } from "./worker-harness.ts";

function identity() {
  // Both outputs go to the child pipe. Only the public DER leaves this process.
  const result = spawnSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-noenc",
      "-days",
      "1",
      "-keyout",
      "-",
      "-out",
      "-",
      "-subj",
      "/CN=localhost",
      "-addext",
      "subjectAltName=IP:127.0.0.1",
      "-addext",
      "extendedKeyUsage=serverAuth",
      "-addext",
      "basicConstraints=critical,CA:FALSE",
    ],
    { timeout: 10000 },
  );
  if (result.status !== 0) throw new Error("OpenSSL 3 required");
  const pem = result.stdout.toString("ascii");
  const cert = new X509Certificate(pem);
  return { key: pem, cert: cert.toString(), der: cert.raw };
}

export async function simulator(issuer: CryptoKey, port: 0 | 8787 = 0, wake?: (platform: string) => boolean) {
  const { key, cert, der } = identity();
  const sockets = new Set<Socket>();
  const worker = await listenWorker(issuer, true);
  const tls = createServer(
    {
      key,
      cert,
      ...(wake ? { ALPNProtocols: ["http/1.1", "mr17-ios", "mr17-android"] } : {}),
      minVersion: "TLSv1.2",
      handshakeTimeout: 5000,
    },
    (client) => {
      if (wake && (client.alpnProtocol === "mr17-ios" || client.alpnProtocol === "mr17-android")) {
        client.on("error", () => client.destroy());
        client.end(Buffer.from([wake(client.alpnProtocol.slice(5)) ? 1 : 0]));
        return;
      }
      const upstream = connect(worker.port, "127.0.0.1");
      client.on("error", () => upstream.destroy());
      upstream.on("error", () => client.destroy());
      client.on("close", () => upstream.destroy());
      upstream.on("close", () => client.destroy());
      client.pipe(upstream).pipe(client);
    },
  );
  tls.maxConnections = 32;
  tls.on("connection", (socket) => {
    sockets.add(socket);
    socket.once("close", () => sockets.delete(socket));
  });
  async function close() {
    tls.close();
    for (const socket of sockets) socket.destroy();
    await worker.close();
  }
  try {
    tls.listen(port, "127.0.0.1");
    await once(tls, "listening");
    const address = tls.address();
    if (!address || typeof address === "string") throw new Error("Listener unavailable");
    return { port: address.port, der, origin: worker.origin, worker, close };
  } catch {
    await close();
    throw new Error("Local port unavailable");
  }
}
