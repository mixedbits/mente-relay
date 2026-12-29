import { spawn } from "node:child_process";
import { once } from "node:events";
import { createInterface } from "node:readline";
import { listenLocal } from "./admission-local.ts";
import { newIdentity, issue } from "./fixture-issuer.ts";

const issuer = await newIdentity();
const server = await listenLocal(issuer.publicKey);
try {
  const child = spawn("target/debug/desktop-check", [], {
    stdio: ["pipe", "pipe", "inherit"],
    timeout: 10000,
  });
  const done = once(child, "exit");
  child.stdin.on("error", () => {});
  try {
    const lines = createInterface({ input: child.stdout });
    const { value } = await lines[Symbol.asyncIterator]().next();
    if (!value || !/^[a-f0-9]{64}$/.test(value)) throw new Error("Desktop startup failed");
    const pass = await issue(issuer.privateKey, Buffer.from(value, "hex"), server.origin);
    child.stdin.end(server.port + "\n" + pass.token + "\n");
    if ((await done)[0] !== 0) throw new Error("Desktop admission failed");
    console.log("Desktop admitted. Rust proved ownership of the invited key over a local WebSocket.");
  } finally {
    child.kill();
  }
} finally {
  server.close();
}
