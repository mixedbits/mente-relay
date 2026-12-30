import { once } from "node:events";
import test from "node:test";
import assert from "node:assert/strict";
import { WebSocket } from "ws";
import { listenWorker } from "./worker-harness.ts";
import { issue, newIdentity } from "./fixture-issuer.ts";
import { proofInput, protocol } from "./admission.ts";
import { RelayRoom, type RoomState, type Peer } from "./worker-room.ts";
import type { Bindings } from "./worker.ts";

test("a silent desktop proof expires without disturbing a proven socket", { timeout: 45000 }, async (t) => {
  const issuer = await newIdentity();
  const lab = await listenWorker(issuer.publicKey);
  t.after(() => lab.close());
  const key = await newIdentity();
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", key.publicKey));
  const pass = await issue(issuer.privateKey, raw, lab.origin);
  const connect = () =>
    new WebSocket("ws://127.0.0.1:" + lab.port + "/", protocol, {
      headers: { Authorization: "Bearer " + pass.token },
    });
  const desktop = connect();
  const [nonce] = await once(desktop, "message");
  const accepted = once(desktop, "message");
  desktop.send(await crypto.subtle.sign("Ed25519", key.privateKey, proofInput(pass.body, nonce)));
  assert.equal((await accepted)[0][0], 1);
  const silent = connect();
  await once(silent, "message");
  const start = Date.now();
  assert.equal((await once(silent, "close"))[0], 4002);
  assert.ok(Date.now() - start >= 9000);
  const clock = once(desktop, "message");
  desktop.send(Uint8Array.of(4));
  assert.equal((await clock)[0][0], 4);
  desktop.terminate();
});

function sleepingRoom() {
  const sockets: Peer[] = [];
  const delivered: Uint8Array[] = [];
  function peer(value: Parameters<Peer["serializeAttachment"]>[0]) {
    const socket: Peer = {
      readyState: 1,
      send(data) {
        delivered.push(data);
      },
      close() {
        socket.readyState = 3;
      },
      serializeAttachment(data) {
        value = structuredClone(data);
      },
      deserializeAttachment() {
        return structuredClone(value);
      },
    };
    sockets.push(socket);
    return socket;
  }
  let next: number | null = null;
  const store = new Map<string, unknown>();
  const ctx: RoomState = {
    acceptWebSocket() {
      throw new Error("unexpected upgrade");
    },
    getWebSockets: () => sockets,
    blockConcurrencyWhile: (fn) => fn(),
    storage: {
      async get<T>(key: string) {
        return structuredClone(store.get(key)) as T | undefined;
      },
      async put<T>(key: string, value: T) {
        store.set(key, structuredClone(value));
      },
      async getAlarm() {
        return next;
      },
      async setAlarm(at) {
        next = at;
      },
      async deleteAlarm() {
        next = null;
      },
    },
  };
  const env = { ISSUER_PUBLIC_KEY: "issuer", WITHDRAWN: [] } as unknown as Bindings;
  const base = {
    issuer: "issuer",
    room: "room",
    owner: "session",
    pass: "parent",
    expires: Date.now() + 60000,
  };
  const desktop = peer({ ...base, kind: "desktop", keys: ["device"], used: [] });
  const phone = peer({
    ...base,
    kind: "active",
    id: "00".repeat(16),
    key: "device",
    takeover: false,
    step: 3,
    until: 0,
  });
  return { ctx, env, desktop, phone, peer, base, delivered, alarm: () => next };
}

test("wake applies retirement before a late message or stale attachment can restore access", async () => {
  const { ctx, env, desktop, phone, peer, delivered } = sleepingRoom();
  const stale = desktop.deserializeAttachment();
  await new RelayRoom(ctx, env).webSocketMessage(desktop, Uint8Array.of(20).buffer);
  assert.equal(desktop.readyState, 3);
  assert.equal(phone.readyState, 3);
  const late = peer(stale);
  await new RelayRoom(ctx, env).webSocketMessage(late, Uint8Array.of(4).buffer);
  assert.equal(late.readyState, 3);
  assert.deepEqual(delivered, [Uint8Array.of(20)]);
});

test("issuer cutover invalidates live attachments on wake", async () => {
  const { ctx, env, desktop, phone, delivered } = sleepingRoom();
  env.ISSUER_PUBLIC_KEY = "replacement";
  await new RelayRoom(ctx, env).webSocketMessage(desktop, Uint8Array.of(4).buffer);
  assert.equal(desktop.readyState, 3);
  assert.equal(phone.readyState, 3);
  assert.equal(delivered.length, 0);
});

test("a fresh room instance restores routing using only attached metadata", async () => {
  const { ctx, env, desktop, phone, peer, base, delivered, alarm } = sleepingRoom();
  const stale = peer({
    ...base,
    owner: "prior",
    kind: "active",
    id: "11".repeat(16),
    key: "device",
    takeover: false,
    step: 3,
    until: 0,
  });
  const staleFrame = new Uint8Array(34);
  staleFrame[0] = 16;
  staleFrame.fill(17, 1, 17);
  await new RelayRoom(ctx, env).webSocketMessage(stale, staleFrame.buffer);
  await new RelayRoom(ctx, env).webSocketClose(stale);
  await new RelayRoom(ctx, env).webSocketMessage(desktop, staleFrame.buffer);
  assert.equal(stale.readyState, 3);
  assert.equal(delivered.length, 0);
  const frame = new Uint8Array(34);
  frame[0] = 16;
  await new RelayRoom(ctx, env).webSocketMessage(phone, frame.buffer);
  await new RelayRoom(ctx, env).webSocketMessage(desktop, frame.buffer);
  assert.equal(delivered.length, 2);
  // Flow credits must not be replenished just because the object woke up.
  const bulk = frame.slice();
  bulk[0] = 17;
  for (let i = 0; i < 4; i++) await new RelayRoom(ctx, env).webSocketMessage(desktop, bulk.buffer);
  assert.equal(delivered.length, 6);
  const ack = new Uint8Array(21);
  ack[0] = 18;
  ack[20] = 5;
  await new RelayRoom(ctx, env).webSocketMessage(phone, ack.buffer);
  await new RelayRoom(ctx, env).webSocketMessage(phone, ack.buffer);
  assert.equal(delivered.length, 7);
  const state = phone.deserializeAttachment();
  assert.ok(state?.kind === "active");
  assert.equal(state.flow?.toPhone.acked, 5);
  assert.equal(state.usage?.messages, 3);
  env.WITHDRAWN.push("parent");
  await new RelayRoom(ctx, env).alarm();
  assert.equal(phone.readyState, 3);
  assert.equal(desktop.readyState, 3);
  assert.equal(alarm(), null);
});

test("removal clears a silent proof before another event and survives wake", async () => {
  const { ctx, env, desktop, base, peer, delivered } = sleepingRoom();
  const key = crypto.getRandomValues(new Uint8Array(32));
  const frame = new Uint8Array([8, ...key]);
  await new RelayRoom(ctx, env).webSocketMessage(desktop, new Uint8Array([8]).buffer);
  await new RelayRoom(ctx, env).webSocketMessage(desktop, frame.buffer);
  const state = desktop.deserializeAttachment();
  assert.ok(state?.kind === "desktop" && state.keys.length === 1);
  const silent = peer({
    ...base,
    kind: "proof",
    phone: true,
    key,
    signing: state.keys[0],
    input: new Uint8Array(32),
    until: Date.now() + 10000,
  });
  await new RelayRoom(ctx, env).webSocketMessage(desktop, new Uint8Array([19, ...key]).buffer);
  assert.equal(silent.deserializeAttachment(), null);
  assert.equal(silent.readyState, 3);
  await new RelayRoom(ctx, env).webSocketMessage(desktop, frame.buffer);
  assert.deepEqual(
    delivered.map((frame) => frame[0]),
    [8, 8, 19, 0],
  );
});
