import assert from "node:assert/strict";
import { once } from "node:events";
import test from "node:test";
import { WebSocket } from "ws";
import { proofInput, protocol } from "../src/admission.ts";
import { newIdentity } from "../../tools/local/fixture-issuer.ts";
import { fixture, phoneFor } from "../../tools/phone/fixture-phone.ts";
import { listenWorker } from "../../tools/local/worker-harness.ts";

type Desktop = Awaited<ReturnType<typeof fixture>>;
type Phone = Awaited<ReturnType<typeof phoneFor>>;

async function message(socket: WebSocket): Promise<Buffer> {
  return (await once(socket, "message"))[0];
}

async function command(socket: WebSocket, op: number, bytes = Buffer.alloc(0), expected = op) {
  const reply = new Promise<number>((resolve) => {
    function receive(data: Buffer) {
      if (data[0] === 12 && data.length === 17) return;
      socket.off("message", receive);
      resolve(data[0]);
    }
    socket.on("message", receive);
  });
  socket.send(Buffer.concat([Buffer.from([op]), bytes]));
  assert.equal(await reply, expected);
}

test(
  "Worker enforces removal, overlapping passes, parent withdrawal and retirement",
  { timeout: 30000 },
  async (t) => {
    const issuer = await newIdentity();
    const lab = await listenWorker(issuer.publicKey);
    const sockets = new Set<WebSocket>();
    t.after(async () => {
      for (const socket of sockets) socket.terminate();
      await lab.close();
    });
    const now = Math.floor(Date.now() / 1000);
    const create = (identity?: CryptoKeyPair) => fixture(issuer.privateKey, lab.origin, now, identity);
    function connect(auth: string) {
      const socket = new WebSocket("ws://127.0.0.1:" + lab.port + "/", protocol, {
        headers: { Authorization: auth },
      });
      sockets.add(socket);
      socket.once("close", () => sockets.delete(socket));
      return socket;
    }
    async function refused(auth: string) {
      const socket = connect(auth);
      const [req, res] = await once(socket, "unexpected-response");
      assert.equal(res.statusCode, 403);
      res.resume();
      req.destroy();
      sockets.delete(socket);
    }
    async function prove(d: Desktop) {
      const socket = connect("Bearer " + d.pass.token);
      const nonce = await message(socket);
      const reply = message(socket);
      socket.send(await d.sign(proofInput(d.pass.body, nonce)));
      assert.equal((await reply)[0], 1);
      return socket;
    }
    async function pending(desk: WebSocket, phone: Phone) {
      const socket = connect(phone.grant.auth);
      const nonce = await message(socket);
      const offer = message(desk);
      const reply = message(socket);
      socket.send(await phone.sign(nonce));
      const id = await reply;
      assert.equal(id[0], 9);
      assert.ok((await offer).subarray(0, 17).equals(id));
      return { socket, id: id.subarray(1) };
    }
    // Only frame sizes and direction matter for this transport check.
    async function activate(desk: WebSocket, phone: Phone) {
      const { socket, id } = await pending(desk, phone);
      for (const [from, to, op, size] of [
        [socket, desk, 10, 32],
        [desk, socket, 10, 32],
        [socket, desk, 10, 64],
        [desk, socket, 11, 32],
      ] as const) {
        const reply = message(to);
        from.send(Buffer.concat([Buffer.from([op]), id, Buffer.alloc(size)]));
        assert.equal((await reply)[0], op);
      }
      return socket;
    }
    const old = await create();
    const other = await prove(await create());
    const initial = await prove(old);
    const a = await phoneFor(old);
    const b = await phoneFor(old);
    const renewed = await create(old.key);
    const replaced = once(initial, "close");
    const desk = await prove(renewed);
    assert.equal((await replaced)[0], 4001);
    await command(desk, 8, a.raw);
    await command(desk, 15, b.raw);
    const active = await activate(desk, a);
    const waiting = await pending(desk, a);
    const proof = connect(a.grant.auth);
    const lateSignature = await a.sign(await message(proof));
    let lateOffers = 0;
    proof.on("message", () => lateOffers++);
    const closed = [active, waiting.socket, proof].map(async (s, i) => {
      const result = await once(s, "close");
      t.diagnostic(["Active", "Pending", "Proof"][i] + " close (ms) " + Math.ceil(performance.now() - start));
      return result;
    });
    const start = performance.now();
    await command(desk, 19, a.raw);
    t.diagnostic("Acknowledgement (ms) " + Math.ceil(performance.now() - start));
    if (proof.readyState === WebSocket.OPEN) proof.send(lateSignature);
    await refused(a.grant.auth);
    while (!lab.stats.proofStops && performance.now() - start < 12000)
      await new Promise((resolve) => setTimeout(resolve, 10));
    t.diagnostic(
      "Proof close issued by room, observed via counter (ms) " + Math.ceil(performance.now() - start),
    );
    assert.equal(lab.stats.proofStops, 1);
    assert.ok(performance.now() - start < 5000, "proof removal waited for its deadline");
    for (const result of await Promise.all(closed)) assert.equal(result[0], 4003);

    await command(desk, 19, a.raw);
    assert.equal(lateOffers, 0);
    await command(desk, 15, a.raw, 0);
    await refused((await phoneFor(renewed, a.phone)).grant.auth);
    const second = await activate(desk, b);
    const withdrawn = once(second, "close");
    await command(desk, 21, Buffer.from(old.pass.id, "hex"));
    assert.equal((await withdrawn)[0], 4003);
    await refused("Bearer " + old.pass.token);
    await refused(b.grant.auth);
    // The same local key still proves ownership after refusal with a refreshed grant.
    const refreshed = await phoneFor(renewed, b.phone);
    const current = await activate(desk, refreshed);
    const retired = [desk, current].map((s) => once(s, "close"));
    await command(desk, 20);
    for (const result of await Promise.all(retired)) assert.equal(result[0], 4003);
    await refused(refreshed.grant.auth);
    await refused("Bearer " + (await create(old.key)).pass.token);
    await command(other, 4);
  },
);
