import assert from "node:assert/strict";
import test from "node:test";
import { once } from "node:events";
import { WebSocket } from "ws";
import { credit, emptyUsage, limits, newFlow, RoomBudget } from "../src/traffic.ts";
import { issue, newIdentity } from "../../tools/local/fixture-issuer.ts";
import { listenWorker } from "../../tools/local/worker-harness.ts";
import { proofInput, protocol } from "../src/admission.ts";

function storage() {
  let data: unknown;
  let writes = 0;
  return {
    get writes() {
      return writes;
    },
    async get<T>() {
      return structuredClone(data) as T | undefined;
    },
    async put<T>(key: string, value: T) {
      assert.equal(key, "traffic");
      data = structuredClone(value);
      writes++;
    },
  };
}

test("room reservations survive wake, churn and desktop replacement with a fixed reset", async () => {
  const db = storage();
  for (let i = 0; i < limits.upgrades; i++) assert.ok(await new RoomBudget(db).admit(59999));
  assert.equal(await new RoomBudget(db).admit(59999), false);
  assert.ok(await new RoomBudget(db).admit(60000));
  assert.ok(await new RoomBudget(storage()).admit(59999));
});

test("inclusive socket and room boundaries, amortized writes and independent credits", async () => {
  const db = storage();
  const room = new RoomBudget(db);
  const socket = emptyUsage(0);
  for (let i = 0; i < limits.socket.messages; i++) assert.ok(await room.charge(socket, 34, false, 0));
  assert.equal(await room.charge(socket, 34, false, 0), false);
  assert.ok(db.writes <= 33);
  const resumed = new RoomBudget(db);
  for (let i = 0; i < limits.socket.messages; i++)
    assert.ok(await resumed.charge(emptyUsage(0), 34, false, 0));
  assert.equal(await new RoomBudget(db).charge(emptyUsage(0), 34, false, 59999), false);
  assert.ok(await resumed.charge(socket, 34, false, 60000));
  assert.equal(socket.messages, 1);
  assert.ok(await new RoomBudget(storage()).charge(emptyUsage(0), 34, false, 0));
});

test("bulk byte and message caps preserve foreground capacity across reconnects", async () => {
  for (const size of [34, limits.chunk]) {
    const db = storage();
    const n = size === 34 ? limits.socket.bulkMessages : limits.socket.bulkBytes / size;
    for (let client = 0; client < 2; client++) {
      const room = new RoomBudget(db);
      const usage = emptyUsage(0);
      for (let i = 0; i < n; i++) assert.ok(await room.charge(usage, size, true, 0));
      assert.equal(await room.charge(usage, size, true, 0), false);
      assert.ok(await room.charge(usage, 405, false, 0));
    }
    const after = new RoomBudget(db);
    assert.equal(await after.charge(emptyUsage(0), size, true, 0), false);
    assert.ok(await after.charge(emptyUsage(0), 405, false, 0));
    assert.ok(await after.charge(emptyUsage(0), size, true, 60000));
  }
});

test("each direction reserves foreground slots, ignores duplicate credit and rejects future ACKs", () => {
  const flow = newFlow();
  const frame = (op: number, n: number) => {
    const data = new Uint8Array(n);
    data[0] = op;
    return data;
  };
  const ack = (n: number) => {
    const data = frame(18, 21);
    new DataView(data.buffer).setUint32(17, n);
    return data;
  };
  for (let i = 0; i < 4; i++) assert.equal(credit(flow, true, frame(17, 16384)), "forward");
  assert.equal(credit(flow, true, frame(17, 34)), "full");
  for (let i = 0; i < 8; i++) assert.equal(credit(flow, true, frame(16, 405)), "forward");
  assert.equal(credit(flow, true, frame(16, 34)), "full");
  assert.equal(credit(flow, false, frame(16, 34)), "forward");
  assert.equal(credit(flow, false, ack(13)), "invalid");
  assert.equal(credit(flow, true, ack(4)), "invalid");
  assert.equal(credit(flow, false, ack(2)), "forward");
  assert.equal(credit(flow, false, ack(2)), "duplicate");
  assert.equal(credit(flow, false, ack(1)), "duplicate");
  assert.equal(credit(flow, true, frame(16, 34)), "full");
  assert.equal(credit(flow, true, frame(17, 16384)), "forward");
  assert.equal(credit(flow, false, ack(13)), "forward");
  for (const [op, n] of [
    [16, 33],
    [16, 406],
    [17, 16385],
    [18, 20],
    [18, 22],
  ])
    assert.equal(credit(flow, true, frame(op, n)), "invalid");
});

test("room byte allowance and per-socket byte ceiling include routing bytes", async () => {
  const room = new RoomBudget(storage());
  const usage = { ...emptyUsage(0), bytes: limits.socket.bytes - 405 };
  assert.ok(await room.charge(usage, 405, false, 0));
  assert.equal(await room.charge(usage, 1, false, 0), false);
  const db = storage();
  await db.put("traffic", { ...emptyUsage(0), upgrades: 0, bytes: limits.room.bytes - 34 });
  const last = new RoomBudget(db);
  assert.ok(await last.charge(emptyUsage(0), 34, false, 0));
  assert.equal(await last.charge(emptyUsage(0), 34, false, 0), false);
});

test(
  "workerd limits pending proofs and upgrades per room without interrupting another desktop",
  { timeout: 30000 },
  async (t) => {
    const issuer = await newIdentity();
    const lab = await listenWorker(issuer.publicKey);
    t.after(() => lab.close());
    async function desktop() {
      const key = await newIdentity();
      const pass = await issue(
        issuer.privateKey,
        new Uint8Array(await crypto.subtle.exportKey("raw", key.publicKey)),
        lab.origin,
      );
      const connect = () =>
        new WebSocket("ws://127.0.0.1:" + lab.port + "/", protocol, {
          headers: { Authorization: "Bearer " + pass.token },
        });
      async function prove() {
        const socket = connect();
        const [nonce] = await once(socket, "message");
        const ack = once(socket, "message");
        socket.send(await crypto.subtle.sign("Ed25519", key.privateKey, proofInput(pass.body, nonce)));
        assert.equal((await ack)[0][0], 1);
        return socket;
      }
      return { connect, prove };
    }
    const busy = await desktop();
    const separate = await desktop();
    const other = await separate.prove();
    t.after(() => other.terminate());
    const pending: WebSocket[] = [];
    for (let i = 0; i < limits.proofs; i++) {
      const socket = busy.connect();
      await once(socket, "message");
      pending.push(socket);
    }
    await assert.rejects(once(busy.connect(), "open"), /429/);
    await Promise.all(
      pending.map(async (s) => {
        const gone = once(s, "close");
        s.close();
        await gone;
      }),
    );
    // Allow a window boundary during the loop. The deterministic tests check exact reset timing.
    let accepted = 0;
    let current: WebSocket | undefined;
    for (let i = 0; i < 2 * limits.upgrades; i++) {
      try {
        const next = await busy.prove();
        current = next;
        accepted++;
      } catch (e) {
        if (!(e instanceof Error && /429/.test(e.message))) throw e;
        break;
      }
    }
    assert.ok(accepted >= limits.upgrades - limits.proofs - 1 && accepted < 2 * limits.upgrades);
    assert.ok(current);
    t.diagnostic("Accepted " + accepted + " successive desktop proofs before rate refusal.");
    for (const socket of [current, other]) {
      const response = once(socket, "message");
      socket.send(Uint8Array.of(4));
      assert.equal((await response)[0][0], 4);
      socket.terminate();
    }
  },
);
