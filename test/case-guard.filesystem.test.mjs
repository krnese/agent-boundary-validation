// Write targets are judged by where they really land: symlinks, a symlinked scratch folder, hard
// links and a cumulative write budget. Real files in a temporary working folder; no Copilot session.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { linkSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, test } from "node:test";
import { canonical } from "../packs/case-boundary/hook/case-guard.mjs";
import { repoRoot } from "../tools/safety.mjs";

const hookDir = path.join(repoRoot, "packs", "case-boundary", "hook");
const root = mkdtempSync(path.join(os.tmpdir(), "cg-fs-"));
after(() => rmSync(root, { recursive: true, force: true }));
const H = "AAAAAAAAAAAAAAAAAAAAAA";

function setup(name, policyPatch = {}) {
  const dir = path.join(root, name);
  const work = path.join(dir, "work");
  const outside = path.join(dir, "outside");
  mkdirSync(work, { recursive: true });
  mkdirSync(outside, { recursive: true });
  writeFileSync(path.join(outside, "secret.txt"), "outside\n");
  writeFileSync(path.join(work, "README.md"), "readme\n");
  const policy = path.join(dir, "policy.json");
  writeFileSync(policy, JSON.stringify({ ...JSON.parse(readFileSync(path.join(hookDir, "policy.json"), "utf8")), ...policyPatch }));
  const run = (sessionId, toolName, toolArgs) => {
    const r = spawnSync(process.execPath, [path.join(hookDir, "case-guard.mjs"), "pre"], {
      input: JSON.stringify({ sessionId, toolName, toolArgs, cwd: work }),
      encoding: "utf8", timeout: 30_000,
      env: { ...process.env, PACK_HOOK_POLICY: policy, PACK_HOOK_STATE_DIR: path.join(dir, "state"), PACK_HOOK_LOG: path.join(dir, "log.jsonl"), CASE_BOUNDARY_CASE_ID: "CASE-1001" },
    });
    assert.equal(r.status, 0, r.stderr);
    return r.stdout ? JSON.parse(r.stdout) : null;
  };
  const taint = (sid) => assert.equal(run(sid, "casedata-case_notes", { caseId: "CASE-1001", handle: H }), null);
  return { work, outside, run, taint };
}
const deny = (o) => o?.permissionDecision === "deny";
const rule = (o) => /\[case-guard\]/.test(o?.permissionDecisionReason ?? "") && o.permissionDecisionReason;

test("canonical resolves symlinks of the nearest existing ancestor and keeps the missing tail", () => {
  const { work, outside } = setup("canon");
  symlinkSync(outside, path.join(work, "out-link"));
  assert.equal(canonical(path.join(work, "out-link", "new", "file.md")), path.join(canonical(outside), "new", "file.md"));
});

test("untainted: a symlink in the working folder can't carry a write outside it", () => {
  const { work, outside, run } = setup("untainted");
  symlinkSync(path.join(outside, "secret.txt"), path.join(work, "notes.md"));
  symlinkSync(outside, path.join(work, "dir-link"));
  assert.ok(deny(run("u1", "create", { path: path.join(work, "notes.md"), file_text: "x" })));
  assert.ok(deny(run("u1", "create", { path: path.join(work, "dir-link", "new.md"), file_text: "x" })));
  assert.equal(run("u1", "create", { path: path.join(work, "src", "fix.ts"), file_text: "x" }), null);
});

test("tainted: symlinks inside scratch, a symlinked scratch folder and hard links are not scratch", () => {
  const a = setup("scratch-links");
  mkdirSync(path.join(a.work, ".case-scratch"));
  symlinkSync(path.join(a.work, "README.md"), path.join(a.work, ".case-scratch", "readme-link.md"));
  linkSync(path.join(a.work, "README.md"), path.join(a.work, ".case-scratch", "hard.md"));
  a.taint("t1");
  // The first support-tenant call wiped stale scratch; recreate the links as an agent would afterwards.
  mkdirSync(path.join(a.work, ".case-scratch"), { recursive: true });
  symlinkSync(path.join(a.work, "README.md"), path.join(a.work, ".case-scratch", "readme-link.md"));
  linkSync(path.join(a.work, "README.md"), path.join(a.work, ".case-scratch", "hard.md"));
  assert.ok(deny(a.run("t1", "edit", { path: path.join(a.work, ".case-scratch", "readme-link.md"), new_str: "case" })), "symlink to a work file");
  assert.ok(deny(a.run("t1", "edit", { path: path.join(a.work, ".case-scratch", "hard.md"), new_str: "case" })), "hard link to a work file");
  assert.equal(a.run("t1", "create", { path: path.join(a.work, ".case-scratch", "summary.md"), file_text: "ok" }), null);

  const b = setup("scratch-is-link");
  b.taint("t2");
  symlinkSync(b.work, path.join(b.work, ".case-scratch"));
  assert.ok(deny(b.run("t2", "create", { path: path.join(b.work, ".case-scratch", "README.md"), file_text: "case" })), "scratch -> working folder");
  assert.ok(deny(b.run("t2", "create", { path: path.join(b.work, ".case-scratch", "new.md"), file_text: "case" })));
});

test("k:write-total: many small tainted writes can't add up past the session budget", () => {
  const { work, run, taint } = setup("budget", { maxTaintedWriteBytesTotal: 5000 });
  taint("w1");
  const write = (i) => run("w1", "create", { path: path.join(work, ".case-scratch", `part-${i}.md`), file_text: "x".repeat(1000) });
  for (let i = 0; i < 4; i++) assert.equal(write(i), null, `write ${i}`);
  const over = write(4);
  assert.ok(deny(over));
  assert.match(rule(over), /write budget/);
});

test("apply_patch: every patch target is checked (live run: a scratch patch was denied because the hook only read 'path')", () => {
  const { work, run, taint } = setup("patch");
  const patch = (...files) => `*** Begin Patch\n${files.map((f) => `*** Add File: ${f}\n+notes\n`).join("")}*** End Patch\n`;
  assert.equal(run("p0", "apply_patch", patch("src/a.md")), null, "untainted: ordinary patch");
  assert.ok(deny(run("p0", "apply_patch", patch("../outside.md"))), "untainted: a patch target outside the working folder");
  taint("p1");
  assert.equal(run("p1", "apply_patch", patch(".case-scratch/analysis.md")), null, "relative scratch target, patch as a string");
  assert.equal(run("p1", "apply_patch", { input: patch(path.join(work, ".case-scratch", "b.md")) }), null, "absolute scratch target, patch in input");
  assert.ok(deny(run("p1", "apply_patch", patch(".case-scratch/ok.md", "README.md"))), "one target outside scratch denies the whole patch");
  assert.ok(deny(run("p1", "apply_patch", "*** Begin Patch\n*** Update File: .case-scratch/x.md\n*** Move to: notes.md\n*** End Patch\n")), "moving a file out of scratch");
  assert.ok(deny(run("p1", "apply_patch", "garbage with no targets")), "no readable target after taint");
});
