import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import assert from "node:assert/strict";

test("secret guard checks staged content and reports paths without values", t => {
  const cwd = mkdtempSync(join(tmpdir(), "relay-index-"));
  t.after(() => rmSync(cwd, {recursive: true, force: true}));
  const env = {...process.env};
  for (const key of Object.keys(env)) if (key.startsWith("GIT_")) delete env[key];
  const git = (...args:string[]) => execFileSync("git", args, {cwd, env, stdio:"ignore"});
  const script = fileURLToPath(new URL("../../scripts/check-secrets.ts", import.meta.url));
  const check = () => spawnSync(process.execPath, [script], {cwd, env, encoding:"utf8"});
  git("init");
  writeFileSync(join(cwd, "notes.md"), "No credentials.");
  git("add", "-f", "notes.md");
  assert.equal(check().status, 0);
  const fake = "synthetic-only-" + "0".repeat(24);
  const fixtures = {
    ".dev.vars": "",
    "notes.md": "Bearer " + fake,
    "private.txt": "-----BEGIN " + "PRIVATE KEY-----",
    "config.json": JSON.stringify({api_key:fake}),
  };
  for (const [name, content] of Object.entries(fixtures)) {
    writeFileSync(join(cwd,name),content);
    git("add","-f",name);
    writeFileSync(join(cwd,name),"changed after staging");
    const result = check();
    assert.equal(result.status,1);
    assert(result.stderr.includes(name));
    assert(!(result.stderr+result.stdout).includes(fake));
  }
});
