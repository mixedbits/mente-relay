import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { homedir } from "node:os";
import { DatabaseSync } from "node:sqlite";
import { statSync } from "node:fs";

export type Approval = { target: string; signing: string };
export type Trust = { version: 1; binding: string; mode: string; devices: Approval[] };
export const targetPattern = /^(ios:[A-Fa-f0-9-]{36}|android:emulator-[0-9]+)$/;
export const platform = (target: string) => target.split(":")[0];

export function validate(trust: Trust): Trust {
  if (
    trust.version !== 1 ||
    !["lessons", "read-only", "synthetic"].includes(trust.mode) ||
    !(trust.mode === "synthetic" ? trust.binding === "synthetic" : /^[a-f0-9]{96}$/.test(trust.binding)) ||
    !Array.isArray(trust.devices) ||
    !trust.devices.length ||
    trust.devices.length > 2 ||
    trust.devices.some((d) => !targetPattern.test(d.target) || !/^[a-f0-9]{64}$/.test(d.signing)) ||
    new Set(trust.devices.map((d) => platform(d.target))).size !== trust.devices.length ||
    new Set(trust.devices.map((d) => d.signing)).size !== trust.devices.length
  )
    throw new Error("Invalid local approval");
  return trust;
}

function helper(action: string, input?: string) {
  const binary = "target/local-trust";
  if (process.platform !== "darwin") throw new Error("Local trust requires macOS");
  if (
    (statSync(binary, { throwIfNoEntry: false })?.mtimeMs ?? 0) < statSync("tools/local/Trust.swift").mtimeMs
  ) {
    const compiled = spawnSync("xcrun", ["swiftc", "tools/local/Trust.swift", "-o", binary], {
      stdio: "ignore",
      timeout: 60000,
    });
    if (compiled.status !== 0) throw new Error("Keychain helper unavailable");
  }
  const result = spawnSync(binary, [action], { input, encoding: "utf8", timeout: 5000, maxBuffer: 4096 });
  if (action === "read" && result.status === 3) return null;
  if (result.status !== 0) throw new Error("Keychain unavailable");
  return result.stdout;
}

export function loadTrust() {
  const raw = helper("read");
  return raw === null ? null : validate(JSON.parse(raw));
}
// Serialise read-modify-write across launcher processes and checkouts.
// SQLite only holds an OS lock. No approvals go to disk here, and a crash releases the lock.
export function mutate(
  action: () => void,
  lock = join(homedir(), "Library", "Caches", "io.mixedbits.menterelay.local.lockdb"),
) {
  const mutex = new DatabaseSync(lock, { timeout: 0 });
  try {
    mutex.exec("BEGIN EXCLUSIVE");
    action();
  } finally {
    mutex.close();
  }
}

export function saveTrust(value: Trust) {
  mutate(() => {
    if (loadTrust()) throw new Error("Already approved");
    helper("write", JSON.stringify(validate(value)));
  });
}

export function forget(which: string) {
  if (!["ios", "android", "all"].includes(which)) throw new Error("Choose a platform");
  mutate(() => {
    if (which === "all") {
      helper("forget");
      return;
    }
    const trust = loadTrust();
    if (!trust) return;
    trust.devices = trust.devices.filter((d) => platform(d.target) !== which);
    if (trust.devices.length) helper("write", JSON.stringify(validate(trust)));
    else helper("forget");
  });
}
