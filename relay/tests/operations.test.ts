import assert from "node:assert/strict";
import test from "node:test";
import { hex, protocol } from "../src/admission.ts";
import { newIdentity } from "../../tools/local/fixture-issuer.ts";
import { fixture } from "../../tools/phone/fixture-phone.ts";
import loopback from "../../tools/local/worker-loopback.ts";
import type { Bindings } from "../src/worker.ts";

test("only fixed counters leave the local adapter on success, refusal and room failure", async (t) => {
  const output: unknown[][] = [];
  for (const method of ["log", "warn", "error", "info", "debug"] as const)
    t.mock.method(console, method, (...args: unknown[]) => {
      output.push(args);
    });
  const issuer = await newIdentity();
  const origin = "wss://relay.invalid";
  const { pass } = await fixture(issuer.privateKey, origin, Math.floor(Date.now() / 1000));
  const env: Bindings = {
    RELAY_MODE: "open",
    SESSION_EPOCH: 1,
    RELAY_ORIGIN: origin,
    ISSUER_PUBLIC_KEY: hex(new Uint8Array(await crypto.subtle.exportKey("raw", issuer.publicKey))),
    WITHDRAWN: [],
    ROOMS: {
      getByName() {
        return {
          async fetch() {
            return new Response(null, { status: 204 });
          },
        };
      },
    },
  };
  const request = () =>
    new Request("http://127.0.0.1/", {
      headers: {
        Authorization: "Bearer " + pass.token,
        Upgrade: "websocket",
        "Sec-WebSocket-Protocol": protocol,
        Cookie: "synthetic-private-content",
        "X-Relay-Mode": "open",
      },
    });
  const accepted = await loopback.fetch(request(), env);
  assert.equal(accepted.status, 204);
  const refused = await loopback.fetch(request(), { ...env, WITHDRAWN: [pass.id] });
  assert.equal(refused.status, 403);
  const failed = await loopback.fetch(request(), {
    ...env,
    ROOMS: {
      getByName() {
        throw new Error("synthetic-private-content");
      },
    },
  });
  assert.equal(failed.status, 503);
  const paused = await loopback.fetch(request(), { ...env, RELAY_MODE: "drain" });
  assert.equal(paused.status, 503);
  for (const response of [accepted, refused, failed, paused]) assert.ok((await response.text()) === "");
  // Never include captured values in an assertion diagnostic.
  assert.ok(
    JSON.stringify(output) ===
      JSON.stringify([["count accepted"], ["count refused"], ["count unavailable"], ["count unavailable"]]),
    "unexpected adapter diagnostics",
  );
});
