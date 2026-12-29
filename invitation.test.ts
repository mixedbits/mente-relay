import assert from "node:assert/strict";
import { once } from "node:events";
import test from "node:test";
import { WebSocket } from "ws";
import {
  digest,
  grantLabel,
  verifyGrant,
  invitationLabel,
  proofInput,
  protocol,
  verifyInvitation,
} from "./admission.ts";
import { listenLocal } from "./admission-local.ts";
import { issue, newIdentity } from "./fixture-issuer.ts";

async function fixture(issuer: CryptoKey, origin: string, now: number) {
  const key = await newIdentity();
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", key.publicKey));
  const pass = await issue(issuer, raw, origin, now, now + 600);
  const sign = async (data: Uint8Array<ArrayBuffer>) =>
    Buffer.from(await crypto.subtle.sign("Ed25519", key.privateKey, data));
  async function invitation(edit?: (body: Buffer) => void, label = invitationLabel) {
    const body = Buffer.alloc(146);
    body.set([1, 2]);
    body.set(pass.body.slice(2, 18), 2);
    body.set(crypto.getRandomValues(new Uint8Array(16)), 18);
    body.set(await digest(raw), 34);
    body.set(pass.body.slice(66), 66);
    body.set(crypto.getRandomValues(new Uint8Array(32)), 98);
    body.writeBigUInt64BE(BigInt(now), 130);
    body.writeBigUInt64BE(BigInt(now + 300), 138);
    edit?.(body);
    const signature = await sign(new Uint8Array([...label, ...body]));
    const envelope = Buffer.concat([Buffer.from(pass.token, "hex"), body, signature]);
    const frame = Buffer.concat([
      Buffer.from([2]),
      body.subarray(18, 34),
      body.subarray(138),
      await digest(new Uint8Array(envelope)),
    ]);
    return { frame, body, auth: "Bearer " + envelope.toString("hex") };
  }
  return { invitation, pass, sign };
}

test("issuer and desktop signatures, role, room, parent, audience and time are required", async () => {
  const issuer = await newIdentity();
  const origin = "wss://relay.invalid";
  const { invitation } = await fixture(issuer.privateKey, origin, 100);
  const policy = { origin, issuer: issuer.publicKey, now: () => 100000, withdrawn: () => false };
  const { auth } = await invitation();
  assert.ok(await verifyInvitation(policy, auth));
  for (const index of [0, 1, 2, 34, 66]) {
    const changed = await invitation((b) => {
      b[index] ^= 1;
    });
    assert.equal(await verifyInvitation(policy, changed.auth), null);
  }
  for (const [start, end] of [
    [99, 200],
    [101, 200],
    [100, 100],
    [100, 401],
    [500, 701],
  ]) {
    const changed = await invitation((b) => {
      b.writeBigUInt64BE(BigInt(start), 130);
      b.writeBigUInt64BE(BigInt(end), 138);
    });
    assert.equal(await verifyInvitation(policy, changed.auth), null);
  }
  for (const index of [7 + 98 * 2, auth.length - 1]) {
    const changed = auth.slice(0, index) + (auth[index] === "0" ? "1" : "0") + auth.slice(index + 1);
    assert.equal(await verifyInvitation(policy, changed), null);
  }
  for (const invalid of [auth.toUpperCase(), auth + "0", auth.slice(0, -1)])
    assert.equal(await verifyInvitation(policy, invalid), null);
  assert.equal(await verifyInvitation({ ...policy, now: () => 400000 }, auth), null);
  assert.equal(await verifyInvitation({ ...policy, withdrawn: () => true }, auth), null);
});

test(
  "only a registered scan can claim once, competing scans cancel pending access",
  { timeout: 5000 },
  async (t) => {
    const issuer = await newIdentity();
    const lab = await listenLocal(issuer.publicKey);
    t.after(() => lab.close());
    const now = Math.floor(Date.now() / 1000);
    const { invitation, pass, sign } = await fixture(issuer.privateKey, lab.origin, now);
    const connect = (auth: string) =>
      new WebSocket(lab.origin, protocol, { headers: { Authorization: auth } });
    const deny = async (auth: string) => assert.rejects(once(connect(auth), "open"), /403/);
    const desktop = connect("Bearer " + pass.token);
    const [nonce] = await once(desktop, "message");
    async function command(bytes: Uint8Array, reply: number) {
      const ack = once(desktop, "message");
      desktop.send(bytes);
      assert.deepEqual((await ack)[0], Buffer.from([reply]));
    }
    await command(await sign(proofInput(pass.body, nonce)), 1);
    const first = await invitation();
    await deny(first.auth);
    await command(first.frame, 2);
    await command(Uint8Array.of(3), 3);
    await command(first.frame, 0);
    await deny(first.auth);
    const current = await invitation();
    await command(current.frame, 2);
    await deny(first.auth);
    const other = await fixture(issuer.privateKey, lab.origin, now);
    await deny((await other.invitation()).auth);
    const notice = once(desktop, "message");
    const cancelled = new Promise<number>((resolve) =>
      desktop.on("message", (data) => {
        if (Buffer.isBuffer(data) && data[0] === 7) resolve(data[0]);
      }),
    );
    const scans = [connect(current.auth), connect(current.auth)];
    const closed = scans.map((ws) => new Promise<void>((resolve) => ws.once("close", () => resolve())));
    const results = await Promise.allSettled(scans.map((ws) => once(ws, "open")));
    assert.equal(results.filter((r) => r.status === "fulfilled").length, 1);
    assert.equal((await notice)[0][0], 5);
    await Promise.all(closed);
    assert.equal(await cancelled, 7);
    await deny(current.auth);
    const next = await invitation();
    await command(next.frame, 2);
    const pending = once(desktop, "message");
    const scan = connect(next.auth);
    await once(scan, "message");
    assert.equal((await pending)[0][0], 5);
    const ended = once(scan, "close");
    const frame = Buffer.concat([Buffer.from([6]), next.frame.subarray(1, 17), Buffer.from([1])]);
    const stale = Buffer.from(frame);
    stale[1] ^= 1;
    const forwarded = once(desktop, "message");
    scan.send(stale);
    scan.send(frame);
    assert.ok(frame.equals((await forwarded)[0]));
    const interrupted = once(desktop, "message");
    scan.send(frame); // Desktop must reply first.
    assert.equal((await interrupted)[0][0], 7);
    await ended;
    await deny(next.auth);
    assert.equal(desktop.readyState, WebSocket.OPEN);
  },
);

async function returning(issuer: CryptoKey, origin: string, now: number) {
  const desktop = await fixture(issuer, origin, now);
  return phoneFor(desktop);
}

async function phoneFor(desktop: Awaited<ReturnType<typeof fixture>>) {
  const phone = await newIdentity();
  const raw = Buffer.from(await crypto.subtle.exportKey("raw", phone.publicKey));
  const grant = await desktop.invitation((body) => {
    body[1] = 3;
    body.set(raw, 98);
  }, grantLabel);
  async function sign(nonce: Uint8Array) {
    const input = Buffer.concat([Buffer.from("menterelay/v1/phone-proof\0"), grant.body, nonce]);
    return new Uint8Array(await crypto.subtle.sign("Ed25519", phone.privateKey, input));
  }
  return { desktop, grant, raw, sign };
}

test("return proof is fresh, single use and time limited even during withdrawal", async () => {
  const issuer = await newIdentity();
  const origin = "wss://relay.invalid";
  const { desktop, grant, sign } = await returning(issuer.privateKey, origin, 100);
  let now = 100000;
  let withdrawn = false;
  const policy = { origin, issuer: issuer.publicKey, now: () => now, withdrawn: () => withdrawn };
  const verified = await verifyGrant(policy, grant.auth);
  assert.ok(verified);
  assert.equal(await verifyInvitation(policy, grant.auth), null);
  assert.equal(await verifyGrant(policy, (await desktop.invitation()).auth), null);
  const other = await desktop.invitation((body) => {
    body[1] = 3;
  });
  assert.equal(await verifyGrant(policy, other.auth), null);
  const first = verified.challenge();
  const signature = await sign(first.nonce);
  assert.deepEqual(await Promise.all([first.prove(signature), first.prove(signature)]), [true, false]);
  const next = verified.challenge();
  assert.equal(await next.prove(signature), false);
  assert.equal(await next.prove(await sign(next.nonce)), false);
  const late = verified.challenge();
  now += 10000;
  assert.equal(await late.prove(await sign(late.nonce)), false);
  const removed = verified.challenge();
  withdrawn = true;
  assert.equal(await removed.prove(await sign(removed.nonce)), false);
  withdrawn = false;
  now = 399999;
  const expired = verified.challenge();
  now++;
  assert.equal(await expired.prove(await sign(expired.nonce)), false);
  assert.equal(await verifyGrant(policy, grant.auth), null);
});

test(
  "only the allowed phone can resume and failed contenders preserve the accepted socket",
  { timeout: 5000 },
  async (t) => {
    const issuer = await newIdentity();
    const lab = await listenLocal(issuer.publicKey);
    t.after(() => lab.close());
    const { desktop, grant, raw, sign } = await returning(
      issuer.privateKey,
      lab.origin,
      Math.floor(Date.now() / 1000),
    );
    const connect = (auth: string) =>
      new WebSocket(lab.origin, protocol, { headers: { Authorization: auth } });
    const ws = connect("Bearer " + desktop.pass.token);
    const [nonce] = await once(ws, "message");
    async function exchange(from: WebSocket, to: WebSocket, frame: Uint8Array): Promise<Buffer> {
      const received = once(to, "message");
      from.send(frame);
      return (await received)[0];
    }
    await exchange(ws, ws, await desktop.sign(proofInput(desktop.pass.body, nonce)));
    const register = Buffer.concat([Buffer.from([8]), raw]);
    const denied = () => assert.rejects(once(connect(grant.auth), "open"), /403/);
    await denied();
    const wrong = Buffer.from(register);
    wrong[1] ^= 1;
    await exchange(ws, ws, wrong);
    await denied();
    await exchange(ws, ws, Buffer.from([8]));
    await exchange(ws, ws, register);
    // Force the confirmation deadline without sleeping. A delayed handshake cannot reclaim the slot.
    t.mock.timers.enable({ apis: ["Date"], now: Date.now() });
    const slow = connect(grant.auth);
    const [slowNonce] = await once(slow, "message");
    const slowNotice = once(ws, "message");
    const slowOffer = await exchange(slow, slow, await sign(slowNonce));
    await slowNotice;
    const cancelled = once(ws, "message");
    const ended = once(slow, "close");
    t.mock.timers.tick(15000);
    slow.send(Buffer.concat([Buffer.from([10]), slowOffer.subarray(1), Buffer.alloc(32)]));
    assert.equal((await cancelled)[0][0], 12);
    await ended;
    const phone = connect(grant.auth);
    const [challenge] = await once(phone, "message");
    const proof = await sign(challenge);
    const notice = once(ws, "message");
    const offer = await exchange(phone, phone, proof);
    assert.ok((await notice)[0].subarray(17).equals(raw));
    const packet = (op: number, size: number) =>
      Buffer.concat([Buffer.from([op]), offer.subarray(1), Buffer.alloc(size)]);
    // Exercise only relay sequencing here. The Rust smoke test uses real encrypted frames.
    await exchange(phone, ws, packet(10, 32));
    await exchange(ws, phone, packet(10, 32));
    await exchange(phone, ws, packet(10, 64));
    assert.equal((await exchange(ws, phone, packet(11, 32)))[0], 11);
    assert.equal((await exchange(ws, ws, wrong))[0], 0);
    const replay = connect(grant.auth);
    await once(replay, "message");
    const failed = once(replay, "close");
    replay.send(proof);
    await failed;

    async function alive(socket: WebSocket) {
      const pong = once(socket, "pong");
      socket.ping();
      await pong;
    }

    async function attempt(auth: string, signer: typeof sign, op: number) {
      const client = connect(auth);
      const [fresh] = await once(client, "message");
      const notice = once(ws, "message");
      const offer = await exchange(client, client, await signer(fresh));
      assert.equal(offer[0], op);
      assert.equal((await notice)[0][0], op);
      const frame = (code: number, n: number) =>
        Buffer.concat([Buffer.from([code]), offer.subarray(1), Buffer.alloc(n)]);
      return {
        client,
        frame,
        async confirm(bytes: number) {
          await exchange(client, ws, frame(10, 32));
          await exchange(ws, client, frame(10, 32));
          await exchange(client, ws, frame(10, bytes));
        },
      };
    }
    const early = await attempt(grant.auth, sign, 9);
    const blocked = once(ws, "message");
    early.client.send(early.frame(16, 32));
    assert.equal((await blocked)[0][0], 12);
    assert.equal(lab.stats.packets, 0);
    await alive(phone);
    const interrupted = await attempt(grant.auth, sign, 9);
    const lost = once(ws, "message");
    interrupted.client.terminate();
    assert.equal((await lost)[0][0], 12);
    await alive(phone);

    const retry = await attempt(grant.auth, sign, 9);
    ws.send(interrupted.frame(12, 0));
    await retry.confirm(64);
    const oldClosed = once(phone, "close");
    await exchange(ws, retry.client, retry.frame(11, 32));
    assert.equal((await oldClosed)[0], 4004);
    await alive(retry.client);

    const second = await phoneFor(desktop);
    const add = Buffer.concat([Buffer.from([15]), second.raw]);
    assert.equal((await exchange(ws, ws, add))[0], 15);
    assert.equal((await exchange(ws, ws, Buffer.concat([Buffer.from([15]), wrong.subarray(1)])))[0], 0);
    const takeover = () => attempt(second.grant.auth, second.sign, 13);
    for (const reason of ["timeout", "missing intent", "normal approval", "refusal"]) {
      const pending = await takeover();
      const closed = once(pending.client, "close");
      if (reason === "normal approval" || reason === "refusal") await pending.confirm(65);
      else if (reason === "missing intent") {
        await exchange(pending.client, ws, pending.frame(10, 32));
        await exchange(ws, pending.client, pending.frame(10, 32));
      }
      const cancel = once(ws, "message");
      if (reason === "timeout") {
        t.mock.timers.tick(15000);
        pending.client.send(pending.frame(10, 32));
      } else if (reason === "missing intent") pending.client.send(pending.frame(10, 64));
      else ws.send(reason === "normal approval" ? pending.frame(11, 32) : pending.frame(12, 0));
      assert.equal((await cancel)[0][0], 12);
      await closed;
      await alive(retry.client);
    }
    const approved = await takeover();
    const late = connect(grant.auth);
    await once(late, "message");
    const lateClose = once(late, "close");
    await approved.confirm(65);
    await alive(retry.client);
    const replaced = once(retry.client, "close");
    assert.equal((await exchange(ws, approved.client, approved.frame(14, 32)))[0], 14);
    assert.equal((await replaced)[0], 4004);
    await lateClose;
    ws.send(retry.frame(12, 0));
    await alive(approved.client);
    // Old IDs in either direction must not reach the replacement socket.
    ws.send(retry.frame(16, 32));
    approved.client.send(retry.frame(16, 32));
    const down = approved.frame(16, 388);
    assert.ok(down.equals(await exchange(ws, approved.client, down)));
    const up = approved.frame(16, 17);
    assert.ok(up.equals(await exchange(approved.client, ws, up)));
    assert.equal(lab.stats.packets, 2);
    const disconnected = once(approved.client, "close");
    await exchange(ws, ws, Buffer.from([8]));
    await disconnected;
    await denied();
    assert.equal(ws.readyState, WebSocket.OPEN);
  },
);
