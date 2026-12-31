import { test } from "node:test";
import assert from "node:assert/strict";
import { servePreviews } from "../../tools/local/preview-session.ts";

test("learner switch aborts a stalled target and skips all later devices", { timeout: 2000 }, async () => {
  const events: string[] = [];
  let stop!: () => void;
  const closed = new Promise<void>((resolve) => {
    stop = resolve;
  });
  await servePreviews(
    ["first", "stalled", "last"],
    closed,
    async () => {},
    async (target, signal) => {
      events.push(target);
      if (target === "stalled") {
        stop();
        await new Promise<void>((resolve) =>
          signal.addEventListener(
            "abort",
            () => {
              events.push("cancelled");
              resolve();
            },
            { once: true },
          ),
        );
      }
    },
  );
  assert.deepEqual(events, ["first", "stalled", "cancelled"]);
});

test("cancel during startup does not launch any simulator", { timeout: 2000 }, async () => {
  await servePreviews(
    ["unexpected"],
    Promise.resolve(),
    () => new Promise(() => {}),
    async () => assert.fail(),
  );
});
