import { spawn } from "node:child_process";
import { once } from "node:events";
import { startLab } from "./room.ts";

const args = process.argv.slice(2);
if (args.some(a => a !== "--drop-receipt" && !/^--answer=\d{1,3}$/.test(a))) {
  throw new Error("Usage: npm run demo -- [--drop-receipt] [--answer=42]");
}
const lab = await startLab();
try {
  const child = spawn("target/debug/menterelay-lab", args, {
    stdio: ["pipe", "inherit", "inherit"], timeout: 15000,
  });
  child.stdin.on("error", () => {});
  child.stdin.end([lab.port, ...lab.pair(), ...lab.pair()].join("\n"));
  const [code] = await once(child, "exit");
  if (code !== 0) process.exitCode = 1;
  else console.log("Relay forwarded", lab.stats.messages, "binary messages,", lab.stats.bytes, "bytes.");
} finally {
  lab.close();
}
