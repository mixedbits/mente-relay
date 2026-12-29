import { execFileSync } from "node:child_process";

const blocked = /(^|\/)(?:\.env[^/]*|\.dev\.vars[^/]*|\.wrangler|credentials|secrets|id_rsa|id_ed25519|[^/]+\.(?:key|pem|p12|pfx|jks|keystore|mobileprovision|har|pcap\w*|dmp|log))(?:\/|$)/i;
const markers = [
  /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/,
  /\b(?:gh[pousr]_[\w]{30,}|github_pat_[\w]{40,}|AKIA[A-Z0-9]{16}|sk-[\w-]{24,})/,
  /\bBearer\s+[a-zA-Z0-9_.~+\/-]{20,}/i,
  /\b(?:api[_-]?key|password|client[_-]?secret|access[_-]?token|private[_-]?key)\b["']?\s*[:=]\s*["'][^"'\r\n]{12,}["']/i,
];

function git(...args: string[]) {
  return execFileSync("git", args, { encoding: "utf8", maxBuffer: 16 * 1024 * 1024, stdio: ["ignore","pipe","ignore"] });
}

let count = 0;
for (const entry of git("ls-files", "--stage", "-z").split("\0")) {
  if (!entry) continue;
  const tab = entry.indexOf("\t");
  const path = entry.slice(tab + 1);
  const [mode, hash, stage] = entry.slice(0, tab).split(" ");
  if (stage !== "0" || mode === "160000") throw new Error("Resolve index conflicts or review submodules separately.");
  const content = blocked.test(path) ? null : git("cat-file", "blob", hash);
  if (content === null || markers.some(pattern => pattern.test(content))) {
    console.error("Review staged file:", JSON.stringify(path));
    process.exitCode = 1;
  }
  count++;
}
if (!process.exitCode) console.log("Checked", count, "indexed files for common secret patterns.");
