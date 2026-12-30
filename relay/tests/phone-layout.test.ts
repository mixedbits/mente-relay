import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";

function lines(file: string) {
  return readFileSync(new URL("../../fixtures/" + file, import.meta.url), "utf8")
    .trim()
    .split("\n");
}
const desktop = Object.fromEntries(lines("desktop-v1.txt").map((line) => line.split("=")));
const sample = Object.fromEntries(lines("phone-v1.txt").map((line) => line.split("=")));
const parent = Buffer.from(desktop.body, "hex");
const hash = (bytes: Buffer) => createHash("sha256").update(bytes).digest();

// Unsigned layout only. The expected device comes from the synthetic endpoint.
function matches(body: Buffer, role: number, now: bigint) {
  if (body.length !== 146 || body[0] !== 1 || body[1] !== role || ![2, 3].includes(role)) return false;
  const issued = body.readBigUInt64BE(130);
  const expires = body.readBigUInt64BE(138);
  const binding = role === 2 ? hash(Buffer.from(sample.channel, "hex")) : Buffer.from(sample.phone, "hex");
  return (
    body.subarray(2, 18).equals(parent.subarray(2, 18)) &&
    body.subarray(34, 66).equals(hash(parent.subarray(18, 50))) &&
    body.subarray(66, 98).equals(parent.subarray(66, 98)) &&
    body.subarray(98, 130).equals(binding) &&
    parent.readBigUInt64BE(50) <= issued &&
    issued <= now &&
    now < expires &&
    expires <= parent.readBigUInt64BE(58) &&
    expires - issued <= (role === 2 ? 300n : 2592000n)
  );
}

test("phone v1 unsigned child layouts", () => {
  for (const line of lines("phone-cases.txt")) {
    if (line.startsWith("#")) continue;
    const [name, key, role, now, offset, value, result] = line.split(" ");
    const body = Buffer.from(sample[key], "hex");
    if (offset !== "-") body[Number(offset)] = Number(value);
    assert.equal(matches(body, Number(role), BigInt(now)) ? "accept" : "reject", result, name);
  }
  const invite = Buffer.from(sample.invite, "hex");
  assert.equal(matches(invite.subarray(1), 2, 1800000000n), false);
  assert.equal(matches(Buffer.concat([invite, Buffer.alloc(1)]), 2, 1800000000n), false);
});
