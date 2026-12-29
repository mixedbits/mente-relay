import { spawn } from "node:child_process";
import { once } from "node:events";
import { createInterface } from "node:readline";
import { listenLocal } from "./admission-local.ts";
import { newIdentity, issue } from "./fixture-issuer.ts";

const mode = process.argv[2];
const returning = mode === "--return" || mode === "--test-return";
const pairing = returning || mode === "--pair" || mode === "--test-approve" || mode === "--test-refuse";
const issuer = await newIdentity();
const server = await listenLocal(issuer.publicKey);
try {
  const child = spawn("target/debug/desktop-check", returning ? ["--return"] : pairing ? ["--pair"] : [], {
    stdio: ["pipe", "pipe", "inherit"],
    timeout: pairing ? 40000 : 10000,
  });
  const done = once(child, "exit");
  child.stdin.on("error", () => {});
  try {
    const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
    const { value } = await lines.next();
    if (!value || !/^[a-f0-9]{64}$/.test(value)) throw new Error("Desktop startup failed");
    const pass = await issue(issuer.privateKey, Buffer.from(value, "hex"), server.origin);
    child.stdin.write(server.port + "\n" + pass.token + "\n");
    if (pairing) {
      if ((await lines.next()).value !== "confirm") throw new Error("Phone identity check failed");
      let approve = mode === "--test-approve" || mode === "--test-return";
      if (mode === "--pair" || mode === "--return") {
        const prompt = createInterface({ input: process.stdin, output: process.stdout });
        console.log("Pair this simulated phone with Demo learner? Type approve within 30 seconds.");
        const timer = setTimeout(() => prompt.close(), 30000);
        try {
          approve = (await prompt[Symbol.asyncIterator]().next()).value === "approve";
        } finally {
          clearTimeout(timer);
          prompt.close();
        }
      }
      child.stdin.end(approve ? "approve\n" : "deny\n");
      const result = (await lines.next()).value;
      if (result !== (approve ? (returning ? "returned" : "paired") : "declined") || (await done)[0] !== 0)
        throw new Error("Pairing check failed");
      console.log(
        approve
          ? returning
            ? "Phone reconnected. Desktop confirmed the encrypted session."
            : "Phone paired. Encrypted grant verified."
          : "Pairing declined. No grant issued.",
      );
    } else {
      child.stdin.end();
      if ((await done)[0] !== 0) throw new Error("Desktop admission failed");
      console.log("Desktop admitted. Signed invitation claimed, cancelled and replay denied.");
    }
  } finally {
    child.kill();
  }
} finally {
  server.close();
}
