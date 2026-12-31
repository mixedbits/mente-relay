import { loadTrust, saveTrust, forget, platform, targetPattern, type Trust } from "./trust.ts";
import { servePreviews } from "./preview-session.ts";
import { runDemo } from "./admission-demo.ts";
import { rm, writeFile } from "node:fs/promises";
import { spawn, execFileSync } from "node:child_process";
import { once } from "node:events";
import { createInterface } from "node:readline";
import { issue, newIdentity } from "./fixture-issuer.ts";
import { simulator } from "./simulator.ts";

const phonePattern = /^iphone:[A-Fa-f0-9]{8}-[A-Fa-f0-9]{16}$/;
async function preview(
  target: string,
  signal: AbortSignal,
  approval: string,
  binding: string,
  issuer: CryptoKey,
  worker: { port: number; origin: string },
  usb?: { port: number; der: Buffer },
) {
  if (!(usb ? phonePattern : targetPattern).test(target)) throw new Error("Select a simulator");
  const desktop = spawn("target/debug/desktop-check", ["--native", "--worker", target], {
    stdio: ["pipe", "pipe", "inherit"],
    timeout: 45000,
    env: usb
      ? { ...process.env, OM_USB_PORT: String(usb.port), OM_USB_CERT: usb.der.toString("base64") }
      : process.env,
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
    desktop.stdin.end(worker.port + "\n" + pass.token + "\n" + binding + "\n" + approval + "\n");
    const signing = approval === "remember" ? (await lines.next()).value : null;
    if ((await done)[0] !== 0) throw new Error("Preview failed");
    if (approval === "remember" && (!signing || !/^[a-f0-9]{64}$/.test(signing)))
      throw new Error("Approval failed");
    console.log("Local desktop preview sent to " + platform(target));
    return signing as string | null;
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
  const args = process.argv.slice(2);
  const action = args[0]?.startsWith("--") ? args.shift() : "once";
  if (action === "--devices" && !args.length) {
    console.log(
      "Approved platforms: " +
        (loadTrust()
          ?.devices.map((d) => platform(d.target))
          .join(", ") || "none"),
    );
    return;
  }
  if (action === "--forget" && args.length === 1) {
    forget(args[0]);
    console.log("Local approval removed.");
    return;
  }
  if (!action || !["once", "--remember", "--resume"].includes(action)) throw new Error("Invalid mode");
  const remember = action === "--remember",
    resume = action === "--resume";
  const mode = process.env.OM_LOCAL_CARD ?? "synthetic";
  let trusted: Trust | null = resume ? loadTrust() : null;
  if (resume && (!trusted || trusted.mode !== mode || args.length)) {
    console.error("No matching approval. Use --remember with the intended simulator targets.");
    process.exitCode = 1;
    return;
  }
  if (remember && (args.length === 0 || loadTrust())) {
    console.error("Select simulators and remove old approvals before enrolling a new set.");
    process.exitCode = 1;
    return;
  }
  const targets = trusted?.devices.map((d) => d.target) ?? args;
  const usb = action === "once" && targets.length === 1 && phonePattern.test(targets[0]!);
  if (usb && process.env.OM_LOCAL_CARD !== "lessons") throw new Error("USB requires explicit lessons mode");
  if (
    !usb &&
    (targets.some((t) => !targetPattern.test(t)) || new Set(targets.map(platform)).size !== targets.length)
  )
    throw new Error("Select one simulator per platform");
  let binding = trusted?.binding ?? "synthetic";
  if (!resume && targets.length && process.env.OM_LOCAL_CARD !== undefined) {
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
  const persistent = remember || resume;
  const activity = new AbortController();
  let revoke!: () => void;
  const revoked = new Promise<void>((resolve) => {
    revoke = resolve;
  });
  let monitor: ReturnType<typeof setInterval> | undefined;
  const active = new Set<string>();
  const connected = new Set<string>();
  let enabled = false;
  const current = () => {
    try {
      if (trusted && JSON.stringify(loadTrust()) === JSON.stringify(trusted)) return true;
    } catch {}
    revoke();
    return false;
  };
  let heartbeat: ReturnType<typeof setTimeout> | undefined;
  function armWatchdog() {
    clearTimeout(heartbeat);
    heartbeat = setTimeout(() => {
      console.log("Wired session ended.");
      revoke();
    }, 60000);
  }
  const server = await simulator(
    issuer.publicKey,
    usb ? 0 : 8787,
    usb
      ? (os) => {
          if (os !== "ios") return false;
          armWatchdog();
          return true;
        }
      : persistent
        ? (os) => {
            const match = trusted?.devices.find((d) => platform(d.target) === os);
            if (!enabled || !match || !connected.has(os) || active.has(os) || !current()) return false;
            active.add(os);
            void preview(
              match.target,
              activity.signal,
              "wake:" + match.signing,
              binding,
              issuer.privateKey,
              server.worker,
            )
              .catch(() => console.error("Reconnect rejected. Check device approval."))
              .finally(() => active.delete(os));
            return true;
          }
        : undefined,
  );
  const path = "target/simulator.der";
  const guard =
    binding === "synthetic"
      ? null
      : spawn(process.execPath, ["../open-mente/packages/gateway/scripts/local-mobile.ts", "--watch"], {
          stdio: ["pipe", "pipe", "ignore"],
        });
  let closing = false;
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
      revoked,
      ...(closed
        ? [
            closed.then(() => {
              if (!closing) console.log("Desktop selection unavailable. Closing local preview.");
            }),
          ]
        : []),
      server.worker.done.then(() => {
        throw new Error("Worker stopped");
      }),
    ]);
    if (!usb) await writeFile(path, server.der, { mode: 0o600 });
    const approvals: Trust["devices"] = [];
    let completed = 0;
    if (resume) monitor = setInterval(current, 2000);
    await servePreviews(
      targets,
      end,
      async () => {
        await runDemo("--test-lesson", true, issuer, server.worker);
        console.log(
          usb
            ? "Preparing wired iPhone session."
            : "Local MenteRelay listening on port 8787. Ctrl+C to stop.",
        );
      },
      async (target, signal) => {
        try {
          const saved = trusted?.devices.find((d) => d.target === target);
          if (resume && (!saved || !current())) return;
          const approval = saved ? "return:" + saved.signing : remember ? "remember" : "once";
          const signing = await preview(
            target,
            signal,
            approval,
            binding,
            issuer.privateKey,
            server.worker,
            usb ? server : undefined,
          );
          if (signal.aborted) return;
          if (usb) armWatchdog();
          connected.add(platform(target));
          if (signing) approvals.push({ target, signing });
        } catch {
          if (usb) {
            process.exitCode = 1;
            revoke();
          }
          if (!signal.aborted)
            console.error(
              usb
                ? "Check the USB cable, unlocked iPhone and installed debug reader."
                : "Local pairing failed. Check simulator selection, storage and native builds.",
            );
        }
        if (++completed === targets.length && persistent && !signal.aborted) {
          if (!connected.size) {
            console.error("No simulator authenticated. Check the selected workspace and device approval.");
            process.exitCode = 1;
            revoke();
            return;
          }
          if (remember) {
            if (approvals.length !== targets.length) {
              process.exitCode = 1;
              revoke();
              return;
            }
            trusted = { version: 1, mode, binding, devices: approvals };
            saveTrust(trusted);
            monitor = setInterval(current, 2000);
          }
          enabled = true;
          console.log(
            "Authenticated simulators: " + connected.size + ". Reopen an approved app to reconnect.",
          );
        }
      },
    );
  } finally {
    closing = true;
    enabled = false;
    activity.abort();
    clearInterval(monitor);
    clearTimeout(heartbeat);
    guard?.kill();
    if (!usb) await rm(path, { force: true });
    await server.close();
  }
}
run().catch(() => {
  console.error("Local relay stopped unexpectedly. Check OpenSSL 3 and port availability.");
  process.exitCode = 1;
});
