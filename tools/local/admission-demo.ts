import { spawn } from "node:child_process";
import { once } from "node:events";
import { createInterface } from "node:readline";
import { listenLocal } from "./admission-local.ts";
import { newIdentity, issue } from "./fixture-issuer.ts";

const mode = process.argv[2];
const worker = process.argv.includes("--worker");
const handoff = ["--handoff", "--test-handoff", "--test-decline", "--test-cancel"].includes(mode);
const conflict = mode === "--test-conflict";
const lesson = conflict || ["--lesson", "--test-lesson", "--test-retry"].includes(mode);
const traffic = mode === "--test-traffic";
const returning = traffic || lesson || handoff || mode === "--return" || mode === "--test-return";
const pairing = returning || mode === "--pair" || mode === "--test-approve" || mode === "--test-refuse";
const issuer = await newIdentity();
const server = worker
  ? await (await import("./worker-harness.ts")).listenWorker(issuer.publicKey)
  : await listenLocal(issuer.publicKey);
async function run() {
  try {
    function clientOptions() {
      if (conflict) return ["--test-conflict"];
      if (traffic) return ["--traffic"];
      if (lesson) return ["--lesson"];
      if (handoff) return ["--handoff"];
      if (returning) return ["--return"];
      return pairing ? ["--pair"] : [];
    }
    const child = spawn(
      "target/debug/desktop-check",
      worker ? [...clientOptions(), "--worker"] : clientOptions(),
      {
        stdio: ["pipe", "pipe", "inherit"],
        timeout: lesson || handoff ? 90000 : pairing ? 40000 : 10000,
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
        async function runLesson() {
          const question = (await lines.next()).value;
          if (question !== "What is 6 x 7?") throw new Error("Expected synthetic question");
          let answer = mode === "--test-retry" ? "40" : "42";
          if (prompt && answers) {
            console.log(question + " Enter a number within 45 seconds, or press Enter for 42.");
            const timer = setTimeout(() => prompt.close(), 45000);
            try {
              const response = await answers.next();
              if (response.done) throw new Error("Lesson cancelled");
              answer = response.value.trim() || "42";
            } finally {
              clearTimeout(timer);
            }
          }
          if (!/^[0-9]{1,3}$/.test(answer)) throw new Error("Use one to three digits");
          child.stdin.end(answer + "\n");
          if ((await lines.next()).value !== "disconnected") throw new Error("Expected disconnect");
          if (interactive) console.log("Connection dropped after grading. Retrying the same answer…");
          const result = (await lines.next()).value;
          const count = (await lines.next()).value;
          if (
            (result !== "correct" && result !== "incorrect") ||
            (!interactive && result !== (mode === "--test-retry" ? "incorrect" : "correct")) ||
            count !== "grades 1" ||
            (await done)[0] !== 0
          )
            throw new Error("Recovery failed");
          // Local runtime counters arrive over a separate process pipe.
          if (worker) {
            const until = Date.now() + 1500;
            while (server.stats.packets < (conflict ? 5 : 4) && Date.now() < until)
              await new Promise((resolve) => setTimeout(resolve, 10));
          }
          const { packets, labTickets, scans, returns } = server.stats;
          if (packets !== (conflict ? 5 : 4) || labTickets !== 0 || scans !== 1 || returns !== 2)
            throw new Error("Unexpected relay path");
          if (interactive)
            console.log(
              result === "correct" ? "Recovered receipt — Correct" : "Recovered receipt — Try again",
            );
          console.log("Desktop grading runs: 1");
          console.log(
            "Relay totals: " +
              scans +
              " scan, " +
              returns +
              " returns, " +
              packets +
              " encrypted packets, " +
              labTickets +
              " lab tickets.",
          );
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
            if (traffic) {
              const result = (await lines.next()).value ?? "";
              const metrics = /^traffic (\d+) (\d+)$/.exec(result);
              if (!metrics || (await done)[0] !== 0) throw new Error("Traffic check failed");
              console.log(
                "512 KiB encrypted figure verified in " +
                  metrics[2] +
                  " µs. Foreground answer graded in " +
                  metrics[1] +
                  " µs.",
              );
              console.log("Stalled phone received four 16 KiB chunks. The fifth closed the channel.");
              return;
            }
            if (lesson) {
              await runLesson();
              return;
            }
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
          if (!child.stdin.writableEnded) child.stdin.end();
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
    await server.close();
  }
}
await run();
