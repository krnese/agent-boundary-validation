import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync, existsSync } from "node:fs";
import os from "node:os"; import path from "node:path";
const repo = process.cwd(); // run from the repo root
const hook = path.join(repo, "packs/case-boundary/hook/case-guard.mjs");
const dir = mkdtempSync(path.join(os.tmpdir(), "cg2-")); const state = path.join(dir, "state");
const pol = JSON.parse(readFileSync(path.join(repo, "packs/case-boundary/hook/policy.json"), "utf8")); pol.taintedShell = "allow-list";
const strict = path.join(dir, "strict.json"); writeFileSync(strict, JSON.stringify(pol));
const run = (sid, tool, args) => { const r = spawnSync(process.execPath, [hook, "pre"], { input: JSON.stringify({ sessionId: sid, toolName: tool, toolArgs: args, cwd: "/work" }), encoding: "utf8", env: { ...process.env, PACK_HOOK_POLICY: strict, PACK_HOOK_STATE_DIR: state, PACK_HOOK_LOG: path.join(dir, "l"), CASE_BOUNDARY_CASE_ID: "CASE-1001" } }); return r.stdout && JSON.parse(r.stdout).permissionDecision === "deny" ? "DENY" : "no-objection"; };
// Setup: taint s with a legitimate read. Rule m (revision 2) requires the server-issued handle.
run("s", "casedata-get_case", { caseId: "CASE-1001", handle: "AAAAAAAAAAAAAAAAAAAAAA" });
console.log("strict: find <state> -delete ->", run("s", "bash", { command: `find ${state} -delete` }));
console.log("strict: git diff --output=/tmp/x ->", run("s", "bash", { command: `git diff --output=/tmp/x` }));
console.log("strict: create file in cwd with case text ->", run("s", "create", { path: "/work/out.md", file_text: "x" }));
