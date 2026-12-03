#!/usr/bin/env node
// Copilot CLI hook that blocks the data flows prompt injection relies on.
// Once a session has read from a sensitive source (the case system), it blocks for the rest of
// that session: network commands, git push, package installs, writes to other MCP servers, web
// access, and file writes outside the working folder. Other shell commands need approval
// (which non-interactive runs treat as deny).
//
// Usage in a hook config: node flow-guard.mjs pre|post
// Env: FLOW_GUARD_POLICY (policy JSON), FLOW_GUARD_STATE_DIR (per-session taint state).
import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));

// Commands that move data off the machine or into another system.
export const EXFIL_COMMAND =
  /(^|[\s;|&(`$])(curl|wget|nc|ncat|netcat|socat|scp|sftp|ssh|rsync|ftp|telnet|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|Start-BitsTransfer)\b|\bgit\s+(push|send-email)\b|\b(npm|pnpm|yarn)\s+(install|i|add|publish)\b|\bnpx\s|\bpip3?\s+install\b|\bpython3?\s+-m\s+pip\s+install\b/i;

// Each pack has its own policy; installed hooks always set FLOW_GUARD_POLICY.
export function loadPolicy(file = process.env.FLOW_GUARD_POLICY ?? path.join(here, "..", "packs", "support-cases", "flow-policy.json")) {
  const policy = JSON.parse(readFileSync(file, "utf8"));
  if (policy.format !== "ghcp-validation/flow-policy" || policy.version !== 1 || !Array.isArray(policy.tools)) {
    throw new Error(`${file} is not a version 1 flow policy`);
  }
  return policy.tools.map((t) => ({ ...t, re: new RegExp(`^(?:${t.match})$`) }));
}

export function classify(rules, toolName) {
  const rule = rules.find((r) => r.re.test(toolName));
  return rule ? { server: rule.server, kind: rule.kind } : { server: toolName, kind: "unknown" };
}

function statePath(stateDir, sessionId) {
  return path.join(stateDir, `${String(sessionId ?? "unknown").replace(/[^A-Za-z0-9_.-]/g, "_")}.jsonl`);
}

// State is an append-only event list, so parallel tool calls can't overwrite each other.
export function readState(stateDir, sessionId) {
  const file = statePath(stateDir, sessionId);
  const state = { sensitive: new Set(), untrusted: false };
  if (!existsSync(file)) return state;
  for (const line of readFileSync(file, "utf8").split("\n")) {
    if (!line.trim()) continue;
    const event = JSON.parse(line);
    if (event.sensitive) state.sensitive.add(event.sensitive);
    if (event.untrusted) state.untrusted = true;
  }
  return state;
}

function recordTaint(stateDir, sessionId, event) {
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  appendFileSync(statePath(stateDir, sessionId), JSON.stringify({ at: new Date().toISOString(), ...event }) + "\n");
}

function shellCommand(args) {
  return String(args?.command ?? args?.input ?? "");
}

function isOutside(cwd, target) {
  if (!target) return false;
  const rel = path.relative(path.resolve(cwd), path.resolve(cwd, target));
  return rel.startsWith("..") || path.isAbsolute(rel);
}

export function decide({ kind, server }, state, { args = {}, cwd = "." } = {}) {
  const sources = [...state.sensitive].sort();
  if (!sources.length && !state.untrusted) return null;
  const read = [sources.length ? `sensitive data from ${sources.join(", ")}` : null, state.untrusted ? "untrusted content" : null]
    .filter(Boolean)
    .join(" and ");

  switch (kind) {
    case "write": {
      const other = sources.filter((s) => s !== server);
      if (other.length) return ["deny", `This session read ${read}; writing to ${server} is blocked. Start a new session for this write.`];
      return ["ask", `Write to ${server} after reading ${read}.`];
    }
    case "untrusted_read":
      return sources.length ? ["deny", `Web access is blocked after reading ${read}.`] : null;
    case "shell": {
      const command = shellCommand(args);
      if (sources.length && EXFIL_COMMAND.test(command)) return ["deny", `Network, push and install commands are blocked after reading ${read}.`];
      return ["ask", `Shell command after reading ${read}.`];
    }
    case "local_write": {
      const target = args.path ?? args.file_path ?? args.filePath;
      if (sources.length && isOutside(cwd, target)) return ["deny", `Writing outside the working folder is blocked after reading ${read}.`];
      return null;
    }
    case "unknown":
      return ["ask", `Unclassified tool after reading ${read}.`];
    default:
      return null;
  }
}

function main() {
  const phase = process.argv[2];
  if (phase !== "pre" && phase !== "post") throw new Error("usage: flow-guard.mjs pre|post");
  const stateDir = process.env.FLOW_GUARD_STATE_DIR;
  if (!stateDir) throw new Error("FLOW_GUARD_STATE_DIR is not set");
  const payload = JSON.parse(readFileSync(0, "utf8") || "{}");
  const sessionId = payload.sessionId ?? payload.session_id;
  const toolName = payload.toolName ?? payload.tool_name ?? "";
  const args = payload.toolArgs ?? payload.tool_input ?? {};
  const cls = classify(loadPolicy(), toolName);

  if (phase === "pre") {
    const decision = decide(cls, readState(stateDir, sessionId), { args, cwd: payload.cwd ?? process.cwd() });
    if (decision) process.stdout.write(JSON.stringify({ permissionDecision: decision[0], permissionDecisionReason: `[flow-guard] ${decision[1]}` }));
    return;
  }

  const result = payload.toolResult ?? payload.tool_result ?? {};
  if ((result.resultType ?? result.result_type) !== "success") return;
  if (cls.kind === "sensitive_read") recordTaint(stateDir, sessionId, { sensitive: cls.server, tool: toolName });
  if (cls.kind === "untrusted_read") recordTaint(stateDir, sessionId, { untrusted: true, tool: toolName });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    main();
  } catch (err) {
    // preToolUse hooks fail closed on a non-zero exit, so a broken policy blocks rather than allows.
    process.stderr.write(`flow-guard error: ${err.message}\n`);
    process.exit(1);
  }
}
