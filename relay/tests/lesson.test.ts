import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";

// The noninteractive harness has no learner console. Forbid all output except
// aggregate counters, without echoing any unexpected transcript into test logs.
for (const mode of ["--test-lesson", "--test-retry", "--test-conflict"]) {
  for (const runtime of ["node", "worker"]) {
    test("authenticated receipt recovery with aggregate-only output " + runtime + " " + mode, () => {
      const child = spawnSync(
        process.execPath,
        ["relay/local/admission-demo.ts", mode, ...(runtime === "worker" ? ["--worker"] : [])],
        {
          encoding: "utf8",
          timeout: 30000,
        },
      );
      assert.equal(child.status, 0);
      assert.ok(child.stderr === "", "unexpected diagnostic output");
      const packets = mode === "--test-conflict" ? 5 : 4;
      assert.ok(
        child.stdout ===
          "Desktop grading runs: 1\nRelay totals: 1 scan, 2 returns, " +
            packets +
            " encrypted packets, 0 lab tickets.\n",
        "unexpected output",
      );
    });
  }
}
