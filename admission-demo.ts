import { spawn } from "node:child_process";
import { once } from "node:events";
import { createInterface } from "node:readline";
import { listenLocal } from "./admission-local.ts";
import { newIdentity, issue } from "./fixture-issuer.ts";

const mode = process.argv[2];
const handoff = ["--handoff", "--test-handoff", "--test-decline", "--test-cancel"].includes(mode);
const returning = handoff || mode === "--return" || mode === "--test-return";
const pairing = returning || mode === "--pair" || mode === "--test-approve" || mode === "--test-refuse";
const issuer = await newIdentity();
const server = await listenLocal(issuer.publicKey);
try {
  const child = spawn(
    "target/debug/desktop-check",
    handoff ? ["--handoff"] : returning ? ["--return"] : pairing ? ["--pair"] : [],
    {
      stdio: ["pipe", "pipe", "inherit"],
      timeout: handoff ? 90000 : pairing ? 40000 : 10000,
    },
  );
  const done = once(child, "exit");
  child.stdin.on("error", () => {});
  try {
    const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
    const { value } = await lines.next();
    if (!value || !/^[a-f0-9]{64}$/.test(value)) throw new Error("Desktop startup failed");
    const now = Math.floor(Date.now() / 1000);
    const pass = await issue(issuer.privateKey, Buffer.from(value, "hex"), server.origin, now, now + 120);
    child.stdin.write(server.port + "\n" + pass.token + "\n");
    if (pairing) {
      const interactive = !mode.startsWith("--test-");
      const prompt = interactive
        ? createInterface({ input: process.stdin, output: process.stdout })
        : undefined;
      const answers = prompt?.[Symbol.asyncIterator]();
      async function ask(event: string, text: string, word: string, seconds: number, automatic: boolean) {
        if ((await lines.next()).value !== event) throw new Error("Unexpected approval state");
        let yes = automatic;
        if (prompt && answers) {
          console.log(text + " Type " + word + " within " + seconds + " seconds.");
          const timer = setTimeout(() => prompt.close(), seconds * 1000);
          try {
            yes = (await answers.next()).value === word;
          } finally {
            clearTimeout(timer);
          }
        }
        child.stdin.write((yes ? word : "deny") + "\n");
        return yes;
      }
      let expected = "declined";
      try {
        if (
          await ask(
            "confirm",
            "Pair the first simulated phone with Demo learner?",
            "approve",
            30,
            mode !== "--test-refuse",
          )
        ) {
          expected = returning ? "returned" : "paired";
          if (handoff) {
            expected = "declined";
            if (
              await ask(
                "confirm",
                "First phone reconnected. Pair a second phone with Demo learner?",
                "approve",
                30,
                true,
              )
            ) {
              const requested = await ask(
                "request",
                "Second phone: request control of this session?",
                "takeover",
                6,
                mode !== "--test-cancel",
              );
              const accepted =
                requested &&
                (await ask(
                  "switch",
                  "Desktop: move Demo learner to the second phone?",
                  "approve",
                  6,
                  mode !== "--test-decline",
                ));
              expected = accepted ? "switched" : "kept";
            }
          }
        }
      } finally {
        prompt?.close();
        child.stdin.end();
      }
      const outcomes: Record<string, string> = {
        paired: "Phone paired. Encrypted grant verified.",
        returned: "Phone reconnected. Desktop confirmed the encrypted session.",
        declined: "Pairing declined. No grant issued for this phone.",
        switched: "Second phone connected. First phone stepped aside.",
        kept: "Takeover cancelled. First phone is still connected.",
      };
      if ((await lines.next()).value !== expected || (await done)[0] !== 0)
        throw new Error("Session check failed");
      console.log(outcomes[expected]);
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
