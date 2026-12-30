import { readFileSync } from "node:fs";
import { strict as assert } from "node:assert";
import test from "node:test";
import { admitDesktop, parseDesktopPass, proofInput, hex, digest } from "../src/admission.ts";
import { newIdentity } from "../../tools/local/fixture-issuer.ts";

test("desktop v1 layout matches the shared example but unsigned examples cannot enter", async () => {
  const lines = readFileSync(new URL("../../fixtures/desktop-v1.txt", import.meta.url), "utf8")
    .trim()
    .split("\n");
  const f = Object.fromEntries(lines.map((line) => line.split("=")));
  const token = f.body + "00".repeat(64);
  const parsed = parseDesktopPass("Bearer " + token);
  assert.ok(parsed);
  assert.equal(hex(parsed.body), f.body);
  assert.equal(parsed.passId, f.id);
  assert.equal(hex(parsed.raw), f.public);
  assert.equal(parsed.issued, BigInt(f.issued));
  assert.equal(parsed.expires, BigInt(f.expires));
  assert.equal(hex(parsed.body.slice(66)), hex(await digest(new TextEncoder().encode(f.origin))));
  assert.equal(hex(proofInput(parsed.body, Buffer.from(f.challenge, "hex"))), f.proof_input);
  for (const bad of [
    token.slice(0, -1),
    token.toUpperCase(),
    token.slice(0, -1) + "z",
    "02" + token.slice(2),
    "0102" + token.slice(4),
  ])
    assert.equal(parseDesktopPass("Bearer " + bad), null);
  for (const n of [31, 33]) assert.throws(() => proofInput(parsed.body, new Uint8Array(n)), RangeError);
  const issuer = await newIdentity();
  assert.equal(
    await admitDesktop(
      {
        origin: f.origin,
        issuer: issuer.publicKey,
        now: () => Number(f.issued) * 1000,
        withdrawn: () => false,
      },
      "Bearer " + token,
    ),
    null,
  );
});
