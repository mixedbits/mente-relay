import assert from "node:assert/strict";
import { X509Certificate } from "node:crypto";
import { once } from "node:events";
import { get } from "node:https";
import test from "node:test";
import { WebSocket } from "ws";
import { issue, newIdentity } from "../../tools/local/fixture-issuer.ts";
import { simulator } from "../../tools/local/simulator.ts";
import { proofInput, protocol } from "../src/admission.ts";

test("simulator TLS checks the Worker without granting room access", { timeout: 20000 }, async (t) => {
  const issuer = await newIdentity();
  const server = await simulator(issuer.publicKey);
  t.after(server.close);
  const ca = new X509Certificate(server.der).toString();
  const host = "127.0.0.1:" + server.port;
  async function probe(path: string, trusted = true, headers = {}) {
    const req = get("https://" + host + path, { agent: false, ca: trusted ? ca : undefined, headers });
    const [res] = await once(req, "response");
    res.resume();
    return res;
  }
  await assert.rejects(probe("/ready", false));
  {
    const response = await probe("/ready");
    assert.equal(response.statusCode, 204);
    assert.equal(response.headers["x-menterelay"], "v1");
    assert.equal(response.headers["cache-control"], "no-store");
  }
  assert.equal((await probe("/ready?query=1")).statusCode, 403);
  assert.equal((await probe("/ready", true, { Origin: "https://other.invalid" })).statusCode, 403);
  assert.equal((await probe("/")).statusCode, 403);
  const desktop = await newIdentity();
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", desktop.publicKey));
  const pass = await issue(issuer.privateKey, raw, server.origin);
  const socket = new WebSocket("wss://" + host + "/", protocol, {
    ca,
    headers: { Authorization: "Bearer " + pass.token },
  });
  try {
    const [nonce] = await once(socket, "message");
    const accepted = once(socket, "message");
    socket.send(await crypto.subtle.sign("Ed25519", desktop.privateKey, proofInput(pass.body, nonce)));
    assert.equal((await accepted)[0][0], 1);
  } finally {
    socket.terminate();
  }
});

test(
  "simulator wake signals are platform specific and never carry lesson data",
  { timeout: 20000 },
  async (t) => {
    const issuer = await newIdentity();
    const requested: string[] = [];
    const server = await simulator(issuer.publicKey, 0, (platform) => {
      requested.push(platform);
      return platform === "ios";
    });
    t.after(server.close);
    const { connect } = await import("node:tls");
    for (const platform of ["ios", "android"]) {
      const socket = connect({
        host: "127.0.0.1",
        port: server.port,
        ca: new X509Certificate(server.der).toString(),
        ALPNProtocols: ["mr17-" + platform],
      });
      const response = [];
      for await (const chunk of socket) response.push(...chunk);
      assert.deepEqual(response, [platform === "ios" ? 1 : 0]);
    }
    assert.deepEqual(requested, ["ios", "android"]);
  },
);
