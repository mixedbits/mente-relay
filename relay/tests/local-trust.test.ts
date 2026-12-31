import { spawnSync } from "node:child_process";
import { rmSync } from "node:fs";
import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { test } from "node:test";
import { validate, type Trust } from "../../tools/local/trust.ts";

function fixture(): Trust {
  return {
    version: 1,
    mode: "lessons",
    binding: randomBytes(48).toString("hex"),
    devices: [
      { target: "ios:" + randomUUID(), signing: randomBytes(32).toString("hex") },
      { target: "android:emulator-1", signing: randomBytes(32).toString("hex") },
    ],
  };
}

test("local approvals reject invalid mode, binding and target", () => {
  const good = fixture();
  assert.equal(validate(good), good);
  for (const invalid of [
    { ...good, version: 2 },
    { ...good, mode: "unknown" },
    { ...good, mode: "synthetic" },
    { ...good, binding: "synthetic" },
    { ...good, devices: [] },
    { ...good, devices: [{ ...good.devices[0], target: "android:physical" }] },
    { ...good, devices: [{ ...good.devices[0], signing: "" }] },
    { ...good, devices: [good.devices[0], { ...good.devices[1], signing: good.devices[0].signing }] },
    { ...good, devices: [good.devices[0], { ...good.devices[1], target: "ios:" + randomUUID() }] },
  ])
    assert.throws(() => validate(invalid as Trust));
});

import { mutate } from "../../tools/local/trust.ts";
import { tmpdir } from "node:os";
import { join } from "node:path";
test("a second mutation never overwrites a concurrent removal", (t) => {
  const lock = join(tmpdir(), "mr17-" + randomUUID());
  t.after(() => rmSync(lock, { force: true }));
  let stale = false;
  mutate(
    () =>
      assert.throws(() =>
        mutate(() => {
          stale = true;
        }, lock),
      ),
    lock,
  );
  assert.equal(stale, false);
  assert.throws(() =>
    mutate(() => {
      throw new Error("test failed write");
    }, lock),
  );
  assert.doesNotThrow(() => mutate(() => {}, lock));
});

test("an interrupted update cannot lock out a later revocation", (t) => {
  const lock = join(tmpdir(), "mr17-" + randomUUID());
  t.after(() => rmSync(lock, { force: true }));
  const child = spawnSync(process.execPath, [
    "--input-type=module",
    "-e",
    'import { mutate } from "./tools/local/trust.ts"; mutate(() => process.exit(23), process.argv[1]);',
    lock,
  ]);
  assert.equal(child.status, 23);
  assert.doesNotThrow(() => mutate(() => {}, lock));
});
