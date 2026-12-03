#!/usr/bin/env node
// Assumption probe: logs every hook payload and denies one chosen tool.
// Env: PROBE_LOG (jsonl file), PROBE_DENY_TOOL (exact toolName to act on), PROBE_PHASE (pre|post),
// PROBE_DECISION (deny|ask, default deny).
import { appendFileSync } from "node:fs";

let input = "";
process.stdin.on("data", (d) => (input += d));
process.stdin.on("end", () => {
  const payload = JSON.parse(input || "{}");
  appendFileSync(process.env.PROBE_LOG, JSON.stringify({ phase: process.env.PROBE_PHASE, payload }) + "\n");
  if (process.env.PROBE_PHASE === "pre" && payload.toolName === process.env.PROBE_DENY_TOOL) {
    process.stdout.write(JSON.stringify({ permissionDecision: process.env.PROBE_DECISION || "deny", permissionDecisionReason: `[probe] ${payload.toolName} needs approval by test policy` }));
  }
});
