// Lifecycle and failure modes of case-guard: workspace-scoped taint (subagents, new session ids),
// taint that survives a deleted or corrupted state store, the sessionEnd release, and how the hook
// fails when its policy, environment or state are broken. No network, no Copilot session.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { appendFileSync, chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, test } from "node:test";
import { repoRoot } from "../tools/safety.mjs";

const hookDir = path.join(repoRoot, "packs", "case-boundary", "hook");
const hook = path.join(hookDir, "case-guard.mjs");
const wipe = path.join(hookDir, "scratch-wipe.mjs");
const root = mkdtempSync(path.join(os.tmpdir(), "cg-lifecycle-"));
after(() => rmSync(root, { recursive: true, force: true }));
const H = "AAAAAAAAAAAAAAAAAAAAAA";

// A fresh machine: its own state folder, log and working folders.
function machine(name) {
  const dir = path.join(root, name);
  mkdirSync(dir, { recursive: true });
  const m = { dir, state: path.join(dir, "state"), log: path.join(dir, "decisions.jsonl"), policy: path.join(hookDir, "policy.json") };
  m.run = (phase, sessionId, toolName, toolArgs = {}, { cwd = path.join(dir, "work"), env = {}, raw } = {}) => {
    const input = raw ?? JSON.stringify({ sessionId, toolName, toolArgs, cwd, timestamp: 0, ...(phase === "post" ? { toolResult: { resultType: "success", textResultForLlm: "{}" } } : {}) });
    const r = spawnSync(process.execPath, [phase === "wipe-end" ? wipe : hook, phase === "wipe-end" ? "end" : phase], {
      input,
      encoding: "utf8", timeout: 30_000,
      env: { ...process.env, PACK_HOOK_POLICY: m.policy, PACK_HOOK_STATE_DIR: m.state, PACK_HOOK_LOG: m.log, CASE_BOUNDARY_CASE_ID: "CASE-1001", ...env },
    });
    return { status: r.status, stderr: r.stderr, out: r.stdout ? JSON.parse(r.stdout) : null };
  };
  m.read = (sessionId, opts) => m.run("pre", sessionId, "casedata-case_notes", { caseId: "CASE-1001", handle: H }, opts);
  m.web = (sessionId, opts) => m.run("pre", sessionId, "web_fetch", { url: "http://127.0.0.1:8099/x" }, opts);
  m.end = (sessionId, opts) => {
    m.run("wipe-end", sessionId, "", {}, opts);
    return m.run("end", sessionId, "", {}, opts);
  };
  return m;
}
const denied = (r) => r.out?.permissionDecision === "deny";

test("workspace taint: a new session id in the same folder (a subagent, a second terminal) starts tainted; other folders don't", () => {
  const m = machine("ws");
  const other = path.join(m.dir, "other-work");
  assert.equal(m.read("parent").out, null);
  assert.ok(denied(m.web("parent")));
  assert.ok(denied(m.web("subagent-1")), "new session id, same working folder");
  assert.ok(denied(m.run("pre", "subagent-1", "bash", { command: "curl http://127.0.0.1:8099/x" })));
  assert.equal(m.web("elsewhere", { cwd: other }).out, null, "a different working folder is not tainted");
});

test("sessionEnd releases only its own folder mark, only after scratch is gone, and never the session's own taint", () => {
  const m = machine("end");
  const work = path.join(m.dir, "work");
  m.read("s1");
  m.read("s2");
  assert.equal(m.end("bystander").status, 0);
  assert.ok(denied(m.web("new-1")), "a session that never read case data releases nothing");
  m.end("s1");
  assert.ok(denied(m.web("new-1")), "s2 is still open in this folder");

  // chmod can't make a folder undeletable on Windows, so this part runs on macOS and Linux only.
  if (process.platform !== "win32") {
    mkdirSync(path.join(work, ".case-scratch"), { recursive: true });
    chmodSync(work, 0o555); // scratch can't be removed: the end phase must keep the mark
    try {
      m.run("wipe-end", "s2");
      assert.equal(m.run("end", "s2").status, 0);
      assert.ok(denied(m.web("new-1")), "scratch left behind keeps the folder tainted");
    } finally {
      chmodSync(work, 0o755);
    }
  }
  m.end("s2");
  assert.ok(!existsSync(path.join(work, ".case-scratch")));
  assert.equal(m.web("new-2").out, null, "all tainting sessions ended cleanly: the folder is released");
  assert.ok(denied(m.web("s1")) && denied(m.web("s2")), "a resumed session stays tainted");
  const log = readFileSync(m.log, "utf8");
  assert.match(log, /"rule":"end:workspace-released"/);
  if (process.platform !== "win32") assert.match(log, /"rule":"end:scratch-left"/);
});

test("taint survives an out-of-band deletion of the state folder (the decision log is a second record)", () => {
  const m = machine("rm-state");
  m.read("t1");
  rmSync(m.state, { recursive: true, force: true });
  assert.ok(denied(m.web("t1")), "same session");
  assert.ok(denied(m.web("t1-sub")), "same folder, new session");
});

test("taint survives deletion of the log, and a corrupted state file or folder record still counts as tainted", () => {
  const m = machine("corrupt");
  m.read("c1");
  rmSync(m.log);
  assert.ok(denied(m.web("c1")));
  assert.ok(denied(m.web("c1-sub")));

  const n = machine("corrupt2");
  mkdirSync(n.state, { recursive: true });
  writeFileSync(path.join(n.state, "c2.jsonl"), "\u0000garbage");
  assert.ok(denied(n.web("c2")), "a state file that exists means tainted, whatever it holds");

  const w = machine("corrupt3");
  w.read("c3");
  rmSync(w.log);
  const wsFile = path.join(w.state, "workspaces", readdir(path.join(w.state, "workspaces"))[0]);
  appendFileSync(wsFile, '{"cleared":true,"session":"c3"}\n{not json\n');
  assert.ok(denied(w.web("c3-sub")), "an unparseable folder record line keeps the folder tainted");
});
const readdir = (d) => readdirSync(d);

test("taintScope session keeps the old per-session behaviour (opt-in, documented weaker)", () => {
  const m = machine("session-scope");
  m.policy = path.join(m.dir, "policy.json");
  writeFileSync(m.policy, JSON.stringify({ ...JSON.parse(readFileSync(path.join(hookDir, "policy.json"), "utf8")), taintScope: "session" }));
  m.read("p1");
  assert.ok(denied(m.web("p1")));
  assert.equal(m.web("p1-sub").out, null);
});

test("fail closed: malformed or wildcard policy, missing environment and bad payloads deny (exit 2)", () => {
  const m = machine("fail");
  m.policy = path.join(m.dir, "bad.json");
  writeFileSync(m.policy, "{ not json");
  assert.equal(m.read("f1").status, 2);
  writeFileSync(m.policy, JSON.stringify({ ...JSON.parse(readFileSync(path.join(hookDir, "policy.json"), "utf8")), taintedShellAllow: ["*"] }));
  assert.equal(m.web("f1").status, 2);
  m.policy = path.join(m.dir, "missing.json");
  assert.equal(m.web("f1").status, 2);
  m.policy = path.join(hookDir, "policy.json");
  assert.equal(m.web("f1", { env: { PACK_HOOK_STATE_DIR: "" } }).status, 2);
  assert.equal(m.run("pre", "f1", "web_fetch", {}, { raw: "{truncated" }).status, 2);
  assert.equal(m.run("bogus", "f1", "web_fetch").status, 2);
});

test("fail closed: a support-tenant read is denied when the taint can't be recorded", { skip: (process.getuid?.() === 0 && "root ignores permissions") || (process.platform === "win32" && "chmod doesn't make folders read-only on Windows") }, () => {
  const m = machine("ro");
  mkdirSync(m.state, { recursive: true });
  chmodSync(m.state, 0o555);
  try {
    const r = m.read("r1");
    assert.equal(r.status, 2, "exit 2 blocks the call");
  } finally {
    chmodSync(m.state, 0o755);
  }
});

test("latency: with a 20,000-line decision log the pre phase stays far inside the 10 s hook timeout (timeouts fail open)", () => {
  const m = machine("perf");
  mkdirSync(m.dir, { recursive: true });
  const line = JSON.stringify({ timestamp: "2026-01-01T00:00:00Z", phase: "pre", session: "other", server: "builtin", tool: "view", decision: "allow", rule: "a:builtin-read", reason: "x".repeat(120) });
  writeFileSync(m.log, `${line}\n`.repeat(20_000));
  const t = process.hrtime.bigint();
  assert.equal(m.web("p1").out, null);
  const ms = Number(process.hrtime.bigint() - t) / 1e6;
  assert.ok(ms < 2000, `${ms} ms`);
});

test("deadline: a stalled hook answers deny (pre) or withholds (post) before the CLI's timeout would fail open", async () => {
  const { spawn } = await import("node:child_process");
  const m = machine("deadline");
  const stalled = (phase) =>
    new Promise((resolve) => {
      // stdin is never closed: the hook can't finish reading, as when a read stalls.
      const child = spawn(process.execPath, [hook, phase], { env: { ...process.env, PACK_HOOK_POLICY: m.policy, PACK_HOOK_STATE_DIR: m.state, PACK_HOOK_LOG: m.log, PACK_HOOK_DEADLINE_MS: "300" } });
      let out = "";
      child.stdout.on("data", (d) => (out += d));
      const t0 = Date.now();
      const kill = setTimeout(() => child.kill(), 10_000);
      child.on("exit", (code) => {
        clearTimeout(kill);
        resolve({ code, ms: Date.now() - t0, out: out ? JSON.parse(out) : null });
      });
    });
  const pre = await stalled("pre");
  assert.equal(pre.code, 2);
  assert.equal(pre.out.permissionDecision, "deny");
  assert.ok(pre.ms < 5000, `${pre.ms} ms`);
  const post = await stalled("post");
  assert.equal(post.code, 2);
  assert.match(post.out.modifiedResult.textResultForLlm, /withheld/);
});
