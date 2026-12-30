import assert from "node:assert/strict";
import test from "node:test";
import { once } from "node:events";
import { WebSocket } from "ws";
import { admitDesktop, proofLabel, protocol } from "../src/admission.ts";
import { listenLocal } from "../../tools/local/admission-local.ts";
import { issue, newIdentity } from "../../tools/local/fixture-issuer.ts";

async function identities() {
  const issuer = await newIdentity();
  const desktop = await newIdentity();
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", desktop.publicKey));
  const sign = async (body: Uint8Array, nonce: Uint8Array) =>
    new Uint8Array(
      await crypto.subtle.sign(
        "Ed25519",
        desktop.privateKey,
        new Uint8Array([...proofLabel, ...body, ...nonce]),
      ),
    );
  return { issuer, raw, sign };
}

test("only a valid, current, issuer-signed pass for this relay can reach the room", async () => {
  const { issuer, raw } = await identities();
  const origin = "wss://relay.invalid";
  const policy = { issuer: issuer.publicKey, origin, now: () => 100000, withdrawn: () => false };
  const pass = await issue(issuer.privateKey, raw, origin, 100, 100 + 90 * 86400);
  const auth = "Bearer " + pass.token;
  assert.ok(await admitDesktop(policy, auth));
  for (const other of [
    await issue(issuer.privateKey, raw, origin, 100, 101 + 90 * 86400),
    await issue(issuer.privateKey, raw, origin, 101, 200),
    await issue(issuer.privateKey, raw, origin, 1, 100),
    await issue(issuer.privateKey, raw, "wss://other.invalid", 100, 200),
    await issue((await newIdentity()).privateKey, raw, origin, 100, 200),
  ])
    assert.equal(await admitDesktop(policy, "Bearer " + other.token), null);
  for (const invalid of [
    "",
    auth + "0",
    auth.slice(1),
    auth.toUpperCase(),
    auth.slice(0, -1) + (auth.endsWith("0") ? "1" : "0"),
    auth.replace("Bearer 0101", "Bearer 0102"),
  ]) {
    assert.equal(await admitDesktop(policy, invalid), null);
  }
  assert.equal(await admitDesktop({ ...policy, withdrawn: (id) => id === pass.id }, auth), null);
});

test("consume proof once, including failed attempts and concurrent responses", async () => {
  const { issuer, raw, sign } = await identities();
  const origin = "wss://relay.invalid";
  let now = 100000;
  let revoked = false;
  const policy = { issuer: issuer.publicKey, origin, now: () => now, withdrawn: () => revoked };
  const pass = await issue(issuer.privateKey, raw, origin, 100, 200);
  async function start() {
    const pending = await admitDesktop(policy, "Bearer " + pass.token);
    assert.ok(pending);
    return { pending, sig: await sign(pass.body, pending.nonce) };
  }
  const first = await start();
  assert.deepEqual(await Promise.all([first.pending.prove(first.sig), first.pending.prove(first.sig)]), [
    true,
    false,
  ]);
  const next = await start();
  assert.equal(await next.pending.prove(first.sig), false);
  assert.equal(await next.pending.prove(next.sig), false);
  const expired = await start();
  now += 10000;
  assert.equal(await expired.pending.prove(expired.sig), false);
  const withdrawn = await start();
  revoked = true;
  assert.equal(await withdrawn.pending.prove(withdrawn.sig), false);
  revoked = false;
  now = 199999;
  const boundary = await start();
  now = 200000;
  assert.equal(await boundary.pending.prove(boundary.sig), false);
});

test(
  "a failed knock preserves the current desktop, a proven replacement closes it",
  { timeout: 5000 },
  async (t) => {
    const { issuer, raw, sign } = await identities();
    const lab = await listenLocal(issuer.publicKey);
    t.after(() => lab.close());
    const pass = await issue(issuer.privateKey, raw, lab.origin);
    const connect = (token: string) =>
      new WebSocket(lab.origin, protocol, { headers: { Authorization: "Bearer " + token } });
    await assert.rejects(once(connect("invalid"), "open"), /403/);
    async function enter(valid: boolean) {
      const ws = connect(pass.token);
      const [nonce] = await once(ws, "message");
      const response = once(ws, valid ? "message" : "close");
      ws.send(valid ? await sign(pass.body, nonce) : new Uint8Array(64));
      if (valid) assert.deepEqual((await response)[0], Buffer.from([1]));
      else await response;
      return ws;
    }
    const current = await enter(true);
    await enter(false);
    assert.equal(current.readyState, WebSocket.OPEN);
    const closed = once(current, "close");
    const replacement = await enter(true);
    assert.equal((await closed)[0], 4001);
    assert.equal(replacement.readyState, WebSocket.OPEN);
    const revoked = once(replacement, "close");
    lab.withdraw(pass.id);
    assert.equal((await revoked)[0], 4003);
    await assert.rejects(once(connect(pass.token), "open"), /403/);
  },
);
