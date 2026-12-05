#!/usr/bin/env node
// PROPOSED (case-boundary-flow-design.md section 4): sessionStart + sessionEnd hook that deletes the
// case scratch folder. Runs at start as well as end, because a crash or a hook timeout at session end
// leaves the folder behind. Fails closed at start (exit 2) if the folder can't be removed.
// Env: PACK_HOOK_POLICY (for scratchDir). cwd = the session's working folder (from the payload).
import { existsSync, readFileSync, rmSync } from "node:fs";
import path from "node:path";
const phase = process.argv[2];
// Async read: a synchronous read of stdin can block indefinitely (see case-guard.mjs readStdin).
const chunks = [];
for await (const c of process.stdin) chunks.push(c);
const payload = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
const policy = JSON.parse(readFileSync(process.env.PACK_HOOK_POLICY, "utf8"));
if (!policy.scratchDir || policy.scratchDir.includes("..") || path.isAbsolute(policy.scratchDir)) {
  process.stderr.write("[scratch-wipe] scratchDir must be a relative folder inside the working folder\n");
  process.exit(2);
}
const dir = path.resolve(payload.cwd ?? process.cwd(), policy.scratchDir);
try {
  if (existsSync(dir)) rmSync(dir, { recursive: true, force: true });
  process.stdout.write("{}");
} catch (err) {
  process.stderr.write(`[scratch-wipe] ${phase}: ${err.message}\n`);
  process.exit(2);
}
