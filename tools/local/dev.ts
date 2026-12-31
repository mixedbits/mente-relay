import { servePreviews } from "./preview-session.ts";
import { runDemo } from "./admission-demo.ts";
import { rm, writeFile } from "node:fs/promises";
import { spawn, execFileSync } from "node:child_process";
import { once } from "node:events";
import { createInterface } from "node:readline";
import { issue, newIdentity } from "./fixture-issuer.ts";
import { simulator } from "./simulator.ts";

async function preview(
  target: string,
  signal: AbortSignal,
  binding: string,
  issuer: CryptoKey,
  worker: { port: number; origin: string },
) {
  if (!/^(ios:[A-Fa-f0-9-]{36}|android:emulator-[0-9]+)$/.test(target)) throw new Error("Select a simulator");
  const desktop = spawn("target/debug/desktop-check", ["--native", "--worker", target], {
    stdio: ["pipe", "pipe", "inherit"],
    timeout: 45000,
  });
  const cancel = () => {
    desktop.kill();
  };
  signal.addEventListener("abort", cancel, { once: true });
  const done = once(desktop, "exit");
  desktop.stdin.on("error", () => {});
  try {
    const lines = createInterface({ input: desktop.stdout })[Symbol.asyncIterator]();
    const { value } = await lines.next();
    if (!value || !/^[a-f0-9]{64}$/.test(value)) throw new Error("Desktop startup failed");
    const pass = await issue(issuer, Buffer.from(value, "hex"), worker.origin);
    desktop.stdin.end(worker.port + "\n" + pass.token + "\n" + binding + "\n");
    if ((await done)[0] !== 0) throw new Error("Preview failed");
    console.log("Local desktop preview sent to " + target.split(":")[0]);
  } finally {
    signal.removeEventListener("abort", cancel);
    desktop.kill();
  }
}

async function run() {
  const stop = new Promise<void>((resolve) => {
    process.once("SIGINT", () => resolve());
    process.once("SIGTERM", () => resolve());
  });
  const targets = process.argv.slice(2);
  let binding = "synthetic";
  if (targets.length && process.env.OM_LOCAL_CARD !== undefined) {
    binding = execFileSync(
      process.execPath,
      ["../open-mente/packages/gateway/scripts/local-mobile.ts", "--bind"],
      {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "ignore"],
        timeout: 5000,
        maxBuffer: 128,
      },
    );
    if (!/^[0-9a-f]{96}$/.test(binding)) throw new Error("Local learner unavailable");
  }
  const issuer = await newIdentity();
  const server = await simulator(issuer.publicKey, 8787);
  const path = "target/simulator.der";
  const guard =
    binding === "synthetic"
      ? null
      : spawn(process.execPath, ["../open-mente/packages/gateway/scripts/local-mobile.ts", "--watch"], {
          stdio: ["pipe", "pipe", "ignore"],
        });
  const closed = guard && once(guard, "exit");
  try {
    if (guard) {
      guard.stdin.on("error", () => {});
      guard.stdin.write(binding);
      const ready = await Promise.race([once(guard.stdout, "data"), closed]);
      if (ready?.[0]?.toString() !== "ready\n") throw new Error("Desktop unavailable");
    }
    const end = Promise.race([
      stop,
      ...(closed
        ? [closed.then(() => console.log("Desktop selection changed. Closing local preview."))]
        : []),
      server.worker.done.then(() => {
        throw new Error("Worker stopped");
      }),
    ]);
    await writeFile(path, server.der, { mode: 0o600 });
    await servePreviews(
      targets,
      end,
      async () => {
        await runDemo("--test-lesson", true, issuer, server.worker);
        console.log("Local MenteRelay listening on port 8787. Ctrl+C to stop.");
      },
      async (target, signal) => {
        try {
          await preview(target, signal, binding, issuer.privateKey, server.worker);
        } catch {
          if (!signal.aborted)
            console.error("Local pairing failed. Check simulator selection and native builds.");
        }
      },
    );
  } finally {
    guard?.kill();
    await rm(path, { force: true });
    await server.close();
  }
}
run().catch(() => {
  console.error("Local relay stopped unexpectedly. Check OpenSSL 3 and port availability.");
  process.exitCode = 1;
});
