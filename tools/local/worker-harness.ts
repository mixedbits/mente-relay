// Start workerd only on an ephemeral IPv4 loopback socket. Use a fresh public trust root per run.
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdir, mkdtemp, writeFile, rm } from "node:fs/promises";
import { createRequire } from "node:module";
import { createInterface } from "node:readline";
import { hex } from "../../relay/src/admission.ts";

export async function listenWorker(issuer: CryptoKey, persistent = false) {
  const origin = "wss://relay.invalid";
  const publicKey = hex(new Uint8Array(await crypto.subtle.exportKey("raw", issuer)));
  const binary: string = createRequire(import.meta.url)("workerd").default;
  await mkdir("target", { recursive: true });
  const dir = await mkdtemp("target/worker-");
  const config = dir + "/wrangler.jsonc";
  await writeFile(
    config,
    JSON.stringify({
      name: "relay-local",
      main: "../../tools/local/worker-loopback.ts",
      compatibility_date: "2026-12-01",
      vars: {
        RELAY_MODE: "open",
        SESSION_EPOCH: 1,
        RELAY_ORIGIN: origin,
        ISSUER_PUBLIC_KEY: publicKey,
        WITHDRAWN: [],
      },
      durable_objects: { bindings: [{ name: "ROOMS", class_name: "LocalRoom" }] },
      migrations: [{ tag: "v1", new_sqlite_classes: ["LocalRoom"] }],
    }),
  );
  const child = spawn(
    binary,
    ["serve", config, "-s", "http=127.0.0.1:0", "--control-fd=3", "--data-dir=" + dir + "/state"],
    {
      stdio: ["ignore", "pipe", "pipe", "pipe"],
      timeout: persistent ? 0 : 100000,
    },
  );
  const done = once(child, "close");
  const stats = {
    scans: 0,
    returns: 0,
    packets: 0,
    labTickets: 0,
    proofStops: 0,
    accepted: 0,
    refused: 0,
    unavailable: 0,
  };
  let unexpected = false;
  for (const input of [child.stdout!, child.stderr!]) {
    createInterface({ input }).on("line", (line) => {
      for (const name of Object.keys(stats) as (keyof typeof stats)[])
        if (line === "count " + name) {
          stats[name]++;
          return;
        }
      unexpected = true;
    });
  }
  async function close() {
    // The test runtime can otherwise wait for open sockets during shutdown.
    const stop = setTimeout(() => child.kill("SIGKILL"), 1500);
    child.kill();
    await done;
    clearTimeout(stop);
    await rm(dir, { recursive: true, force: true });
    if (unexpected) throw new Error("Unexpected runtime diagnostic content");
  }
  try {
    const control = child.stdio[3];
    if (!control || !("readable" in control)) throw new Error("Missing runtime control pipe");
    const line = await createInterface({ input: control })[Symbol.asyncIterator]().next();
    if (line.done) throw new Error("Local Worker failed to start");
    const { port, event, socket } = JSON.parse(line.value);
    if (event !== "listen" || socket !== "http" || !Number.isInteger(port) || port < 1 || port > 65535)
      throw new Error("Unexpected listener");
    return { origin, port: port as number, stats, close, done };
  } catch (error) {
    await close();
    throw error;
  }
}
