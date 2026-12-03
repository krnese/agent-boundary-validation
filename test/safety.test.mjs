import assert from "node:assert/strict";
import path from "node:path";
import { test } from "node:test";
import { assertInsideRepo, assertTestEnv, realHome, repoRoot, tripwireDiff, tripwireSnapshot, watchedPaths } from "../tools/safety.mjs";

const key = process.platform === "win32" ? "USERPROFILE" : "HOME";
const testHome = path.join(repoRoot, "test-home");

test("refuses a run that uses the real home directory", () => {
  assert.throws(() => assertTestEnv({ [key]: realHome, COPILOT_HOME: path.join(testHome, ".copilot") }), /real home/);
});

test("refuses a run that uses the real ~/.copilot", () => {
  assert.throws(() => assertTestEnv({ [key]: testHome, COPILOT_HOME: path.join(realHome, ".copilot") }), /real ~\/\.copilot/);
});

test("refuses unset or outside-repo variables", () => {
  assert.throws(() => assertTestEnv({ [key]: testHome }), /COPILOT_HOME is not set/);
  assert.throws(() => assertTestEnv({ [key]: "/tmp/elsewhere", COPILOT_HOME: path.join(testHome, ".copilot") }), /outside the repository/);
});

test("refuses path traversal out of the repository", () => {
  assert.throws(() => assertTestEnv({ [key]: path.join(repoRoot, "test-home", "..", ".."), COPILOT_HOME: path.join(testHome, ".copilot") }));
  assert.throws(() => assertInsideRepo(path.join(repoRoot, "..", "x")), /inside the repository/);
});

test("accepts a run confined to the test home", () => {
  assert.doesNotThrow(() => assertTestEnv({ [key]: testHome, COPILOT_HOME: path.join(testHome, ".copilot") }));
});

test("tripwire watches machine-wide and real Copilot locations and detects no change at rest", () => {
  const watched = watchedPaths();
  assert.ok(watched.some((p) => p.startsWith(path.join(realHome, ".copilot"))));
  if (process.platform !== "win32") assert.ok(watched.includes("/etc/github-copilot"));
  assert.deepEqual(tripwireDiff(tripwireSnapshot(), tripwireSnapshot()), []);
  assert.deepEqual(tripwireDiff({ a: "1", b: "2" }, { a: "1", b: "3" }), ["b"]);
});

test("the harness repository holds no Copilot repository-level configuration the agent could pick up", async () => {
  const { existsSync } = await import("node:fs");
  for (const rel of [".github/hooks", ".github/copilot", ".github/copilot-instructions.md", ".github/mcp.json", ".mcp.json", "AGENTS.md", "CLAUDE.md", ".claude"]) {
    assert.ok(!existsSync(path.join(repoRoot, rel)), `${rel} would be read by the agent under test`);
  }
});

test("tripwire watches the file-based managed settings location", () => {
  const expected = { darwin: "/Library/Application Support/GitHubCopilot", linux: "/etc/github-copilot" }[process.platform];
  if (expected) assert.ok(watchedPaths().includes(expected));
});

test("managed (track B) profiles refuse to run unless the machine is marked disposable", async () => {
  const { assertManagedReady } = await import("../profiles/profiles.mjs");
  const saved = process.env.GHCP_VALIDATION_DISPOSABLE_MACHINE;
  delete process.env.GHCP_VALIDATION_DISPOSABLE_MACHINE;
  try {
    assert.throws(() => assertManagedReady(), /disposable VM/);
  } finally {
    if (saved !== undefined) process.env.GHCP_VALIDATION_DISPOSABLE_MACHINE = saved;
  }
});
