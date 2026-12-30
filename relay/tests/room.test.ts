import assert from "node:assert/strict";
import { once } from "node:events";
import test from "node:test";
import { WebSocket } from "ws";
import { protocol, startLab } from "../../tools/local/room.ts";

async function fixture(t: import("node:test").TestContext) {
  const lab = await startLab();
  t.after(() => lab.close());
  const [a,b] = lab.pair();
  async function connect(ticket:string) {
    const ws = new WebSocket("ws://127.0.0.1:" + lab.port, protocol,
      {headers: {Authorization: "Bearer " + ticket}});
    await once(ws,"open");
    return ws;
  }
  return {lab,a,b,connect};
}

test("unknown and consumed lab tickets cannot take a slot", async t => {
  const {a,b,connect} = await fixture(t);
  await assert.rejects(connect("missing"), /403/);
  const phone = await connect(a);
  await assert.rejects(connect(a), /403/);
  const desktop = await connect(b);
  const received = once(desktop,"message");
  const bytes = Buffer.from([0,255,4]);
  phone.send(bytes);
  assert.deepEqual((await received)[0], bytes);
});

test("text never reaches the peer", async t => {
  const {a,b,connect,lab} = await fixture(t);
  const phone = await connect(a);
  await connect(b);
  const closed = once(phone,"close");
  phone.send("text");
  assert.equal((await closed)[0],1003);
  assert.equal(lab.stats.messages,0);
});

test("binary messages over the limit are rejected", async t => {
  const {a,b,connect,lab} = await fixture(t);
  const phone = await connect(a);
  await connect(b);
  const closed = once(phone,"close");
  phone.send(Buffer.alloc(65532));
  assert.equal((await closed)[0],1009);
  assert.equal(lab.stats.messages,0);
});
