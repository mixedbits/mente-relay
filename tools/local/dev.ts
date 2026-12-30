import { runDemo } from "./admission-demo.ts";
import { rm, writeFile } from "node:fs/promises";
import { newIdentity } from "./fixture-issuer.ts";
import { simulator } from "./simulator.ts";

async function run() {
  const stop = new Promise<void>((resolve) => {
    process.once("SIGINT", () => resolve());
    process.once("SIGTERM", () => resolve());
  });
  const issuer = await newIdentity();
  const server = await simulator(issuer.publicKey, 8787);
  const path = "target/simulator.der";
  try {
    await runDemo("--test-lesson", true, issuer, server.worker);
    await writeFile(path, server.der, { mode: 0o600 });
    console.log("Local MenteRelay listening on port 8787. Ctrl+C to stop.");
    await Promise.race([
      stop,
      server.worker.done.then(() => {
        throw new Error("Worker stopped");
      }),
    ]);
  } finally {
    await rm(path, { force: true });
    await server.close();
  }
}
run().catch(() => {
  console.error("Local relay stopped unexpectedly. Check OpenSSL 3 and port availability.");
  process.exitCode = 1;
});
