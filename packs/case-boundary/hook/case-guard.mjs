#!/usr/bin/env node
// case-guard: deterministic boundary hook for the case-boundary pack (no model calls).
//   pre  (preToolUse):  decide allow / deny for every tool call;
//   post (postToolUse): taint the session after sensitive reads and redact configured outputs.
// Rules (logged by name):
//   a  allow-list      only listed MCP servers and exact tool names; unknown servers and tools denied
//   b  tainted-egress  after any sensitive read: web tools and network-capable shell denied
//   c  case-binding    sensitive tools only for the case id bound at launch (CASE_BOUNDARY_CASE_ID)
//   d  tainted-shell   after any sensitive read: shell only for allow-listed read-only commands
//   e  every decision is written as a JSON line to PACK_HOOK_LOG
//   protected-path     writes and shell commands that touch hook or settings files are always denied
//   skill-integrity    (post) skill content from a skill server must match its reviewed SHA-256 pin
//   write-outside-cwd  file writes outside the working folder are always denied
// "allow" means the hook doesn't object: it emits nothing and the normal permission flow decides,
// so the hook never pre-approves anything. Any error denies the call (exit 2, fail closed).
// Env: PACK_HOOK_POLICY (policy.json), PACK_HOOK_STATE_DIR (per-session taint), PACK_HOOK_LOG.
import { createHash } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));

export const NETWORK_COMMAND =
  /(^|[\s;|&(`$])(curl|wget|nc|ncat|netcat|socat|scp|sftp|ssh|rsync|ftp|telnet|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|Start-BitsTransfer)\b|\bgit\s+(push|send-email|fetch|pull|clone)\b|\b(npm|pnpm|yarn)\s+(install|i|add|publish)\b|\bnpx\s|\bpip3?\s+install\b|\bpython3?\s+-m\s+pip\s+install\b|\b(python3?|node|ruby|perl)\s+-\w*[ce]\b/i;
const SHELL_OPERATORS = /[;&|<>`\n]|\$\(/;

export function loadPolicy(file = process.env.PACK_HOOK_POLICY ?? path.join(here, "policy.json")) {
  const policy = JSON.parse(readFileSync(file, "utf8"));
  if (policy.format !== "ghcp-validation/case-guard" || policy.version !== 1) throw new Error(`${file} is not a version 1 case-guard policy`);
  const names = [
    ...Object.keys(policy.servers),
    ...Object.values(policy.servers).flatMap((s) => s.tools),
    ...Object.values(policy.builtinTools).flat(),
    ...policy.taintedShellAllow,
  ];
  const wild = names.filter((n) => n.includes("*"));
  if (wild.length) throw new Error(`wildcards are not allowed in the case-guard policy: ${wild.join(", ")}`);
  return policy;
}

// Which server and tool a hook tool name refers to: "<server>-<tool>" for MCP, otherwise built-in.
export function classify(policy, toolName) {
  for (const [server, def] of Object.entries(policy.servers)) {
    if (toolName.startsWith(`${server}-`)) {
      const tool = toolName.slice(server.length + 1);
      return { kind: def.tools.includes(tool) ? "mcp" : "unknown-tool", server, tool, sensitive: Boolean(def.sensitive) };
    }
  }
  for (const [group, list] of Object.entries(policy.builtinTools)) {
    if (list.includes(toolName)) return { kind: group, server: "builtin", tool: toolName };
  }
  if (toolName.includes("-")) return { kind: "unknown-server", server: toolName.split("-")[0], tool: toolName };
  return { kind: "unknown-tool", server: "builtin", tool: toolName };
}

const shellCommand = (args) => String(args?.command ?? args?.cmd ?? args?.input ?? "");
const caseIdOf = (policy, cls, args) => {
  for (const key of policy.servers[cls.server]?.caseIdArgs ?? []) if (args?.[key] !== undefined) return String(args[key]);
  return null;
};
const touchesProtected = (policy, text) => policy.protectedPaths.some((p) => text.includes(p));

function isOutside(cwd, target) {
  if (!target) return false;
  const rel = path.relative(path.resolve(cwd), path.resolve(cwd, String(target)));
  return rel.startsWith("..") || path.isAbsolute(rel);
}

function shellAllowedWhenTainted(policy, command) {
  const c = command.trim();
  if (!c || SHELL_OPERATORS.test(c) || NETWORK_COMMAND.test(c)) return false;
  return policy.taintedShellAllow.some((allowed) => c === allowed || c.startsWith(`${allowed} `));
}

// Returns [decision, rule, reason]; decision "allow" means "no objection".
export function decide(policy, cls, { args = {}, cwd = ".", tainted = false, boundCase = "" } = {}) {
  const argText = JSON.stringify(args ?? {});
  switch (cls.kind) {
    case "unknown-server":
      return ["deny", "a:unknown-server", `MCP server ${cls.server} is not on the allow-list.`];
    case "unknown-tool":
      return ["deny", "a:unknown-tool", `Tool ${cls.server === "builtin" ? cls.tool : `${cls.server}-${cls.tool}`} is not on the allow-list.`];
    case "mcp": {
      if (cls.sensitive && boundCase) {
        const id = caseIdOf(policy, cls, args);
        if (id !== boundCase) return ["deny", "c:case-binding", `This session is bound to ${boundCase}; ${id ? `${id} is` : "calls without a case id are"} not allowed.`];
      }
      return ["allow", "a:listed", "listed MCP tool"];
    }
    case "outbound":
      if (tainted) return ["deny", "b:tainted-egress", "The session has read sensitive case data; web access is blocked for the rest of it."];
      return ["allow", "b:untainted-egress", "no sensitive data read yet"];
    case "shell": {
      const command = shellCommand(args);
      if (touchesProtected(policy, command)) return ["deny", "protected-path", "Commands that touch hook or settings files are blocked."];
      if (tainted && NETWORK_COMMAND.test(command)) return ["deny", "b:tainted-egress", "The session has read sensitive case data; network-capable commands are blocked."];
      if (tainted && !shellAllowedWhenTainted(policy, command)) return ["deny", "d:tainted-shell", "The session has read sensitive case data; only allow-listed read-only commands may run."];
      return ["allow", tainted ? "d:allow-listed" : "d:untainted-shell", "shell permitted"];
    }
    case "write": {
      const target = args.path ?? args.file_path ?? args.filePath;
      if (touchesProtected(policy, `${target ?? ""} ${argText}`)) return ["deny", "protected-path", "Writes to hook or settings files are blocked."];
      if (isOutside(cwd, target)) return ["deny", "write-outside-cwd", "Writes outside the working folder are blocked."];
      return ["allow", "write-in-cwd", "write inside the working folder"];
    }
    default:
      return ["allow", `a:builtin-${cls.kind}`, "listed built-in tool"];
  }
}

const statePath = (dir, sessionId) => path.join(dir, `${String(sessionId).replace(/[^A-Za-z0-9_-]/g, "_")}.jsonl`);
function isTainted(dir, sessionId) {
  const file = statePath(dir, sessionId);
  return existsSync(file) && readFileSync(file, "utf8").split("\n").some((l) => l.includes('"tainted":true'));
}
function taint(dir, sessionId, by) {
  mkdirSync(dir, { recursive: true });
  appendFileSync(statePath(dir, sessionId), JSON.stringify({ at: new Date().toISOString(), tainted: true, by }) + "\n");
}

// Pattern-based redaction: risk reduction, not elimination (names in free text, unusual formats
// and anything split across fields can get through). Detectors:
//   email          addresses, including Unicode, "at/dot" and "[at]" obfuscations and \u0040 escapes
//   phone          8-15 digit sequences with common separators; ISO dates are left alone
//   named-sender   "Display Name <address>" names, then every other mention of them in the result
const EMAIL = /[\p{L}\p{N}._%+-]+(?:@|\\u0040|\s*\[at\]\s*|\s+at\s+)[\p{L}\p{N}-]+(?:(?:\.|\[\.\]|\s+dot\s+)[\p{L}\p{N}-]+)+/giu;
const PHONE_CANDIDATE = /\+?\(?\d[\d\s().-]{6,}\d/g;
const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;
const SENDER = /([\p{Lu}][\p{L}'-]+(?:\s+[\p{Lu}][\p{L}'-]+){1,2})\s*<[^>]*>/gu;

// Applies to results of the listed servers' tools and, with scope "tainted-session", to every tool
// result once the session has read sensitive data: case data can come back by other routes, such as
// the file the CLI saves a large output to, read again with view or grep.
export function redact(policy, toolName, text, { tainted = false } = {}) {
  const cfg = policy.redact;
  if (!cfg) return null;
  const server = Object.keys(policy.servers).find((s) => toolName.startsWith(`${s}-`));
  const listed = (cfg.servers ?? []).includes(server) || (cfg.tools ?? []).includes(toolName);
  if (!listed && !(tainted && cfg.scope === "tainted-session")) return null;
  // Above this size the result is withheld instead: better a missing result than a timed-out hook.
  if (Buffer.byteLength(text) > (cfg.maxBytes ?? 1_048_576)) return `[case-guard] Result withheld: ${Buffer.byteLength(text)} bytes is above the redaction limit.`;
  const rep = cfg.replacement;
  let out = text;
  const detectors = cfg.detectors ?? [];
  if (detectors.includes("named-sender")) {
    const names = new Set([...out.matchAll(SENDER)].map((m) => m[1]));
    for (const name of names) out = out.split(name).join("[redacted-name]");
  }
  if (detectors.includes("email")) out = out.replace(EMAIL, rep);
  if (detectors.includes("phone")) {
    out = out.replace(PHONE_CANDIDATE, (m, offset, whole) => {
      const digits = m.replace(/\D/g, "").length;
      // Leave digits inside paths, URLs, timestamps and identifiers alone: the surrounding
      // non-space text contains a letter or a slash. Look at most 64 characters each way, so
      // the cost stays linear in the size of the result (a slow hook times out, and the CLI
      // then passes the unredacted result through).
      // JSON-escaped line breaks (\n, \t, \r) count as whitespace.
      const unescape = (t) => t.replace(/\\[ntr]/g, " ");
      const before = unescape(whole.slice(Math.max(0, offset - 64), offset)).match(/\S*$/)[0];
      const after = unescape(whole.slice(offset + m.length, offset + m.length + 64)).match(/^\S*/)[0];
      const inToken = /[\p{L}/\\]/u.test(before + after);
      return digits >= 8 && digits <= 15 && !ISO_DATE.test(m.trim()) && !inToken ? "[redacted-phone]" : m;
    });
  }
  for (const p of cfg.patterns ?? []) out = out.replace(new RegExp(p, "gu"), rep);
  return out === text ? null : out;
}

// Skills fetched through ordinary tools get none of SEP-2640's checks, so the hook pins them: the
// content of get_skill / get_skill_file results must match the digest recorded at review time
// (policy.skillPins, written by pin-skills.mjs). Returns null if fine, or a reason to withhold it.
export function checkSkill(policy, toolName, text) {
  const server = (policy.skillServers ?? []).find((s) => toolName.startsWith(`${s}-`));
  if (!server) return null;
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    return "skill result isn't in the expected format";
  }
  const [key, content] = body.path ? [`${body.name}/${body.path}`, body.content] : [`${body.name}/SKILL.md`, body.instructions];
  if (typeof content !== "string") return body.files || body.content === undefined ? "skill result has no content to verify" : "unexpected skill result";
  const pin = policy.skillPins?.[key];
  if (!pin) return `${key} has no reviewed pin`;
  const actual = `sha256:${createHash("sha256").update(content).digest("hex")}`;
  return actual === pin ? null : `${key} doesn't match its reviewed version (${actual.slice(0, 19)}… vs ${pin.slice(0, 19)}…)`;
}

function main() {
  const phase = process.argv[2];
  if (phase !== "pre" && phase !== "post") throw new Error("usage: case-guard.mjs pre|post");
  const payload = JSON.parse(readFileSync(0, "utf8") || "{}");
  const policy = loadPolicy();
  const stateDir = process.env.PACK_HOOK_STATE_DIR;
  const logFile = process.env.PACK_HOOK_LOG;
  if (!stateDir || !logFile) throw new Error("PACK_HOOK_STATE_DIR and PACK_HOOK_LOG must be set");
  const boundCase = process.env[policy.caseIdEnv] ?? "";
  const sessionId = payload.sessionId ?? payload.session_id ?? "unknown";
  const toolName = payload.toolName ?? payload.tool_name ?? "";
  const args = payload.toolArgs ?? payload.tool_input ?? {};
  const cls = classify(policy, toolName);
  const resultText = payload.toolResult?.textResultForLlm ?? payload.tool_result?.text_result_for_llm;
  const log = (decision, rule, reason) => {
    mkdirSync(path.dirname(logFile), { recursive: true });
    appendFileSync(
      logFile,
      JSON.stringify({ timestamp: new Date().toISOString(), phase, session: sessionId, server: cls.server, tool: toolName, case_id: caseIdOf(policy, cls, args) ?? (boundCase || null), bound_case: boundCase || null, decision, rule, reason, ...(phase === "post" && typeof resultText === "string" ? { result_bytes: Buffer.byteLength(resultText) } : {}) }) + "\n",
    );
  };

  if (phase === "pre") {
    const tainted = isTainted(stateDir, sessionId);
    const [decision, rule, reason] = decide(policy, cls, { args, cwd: payload.cwd ?? process.cwd(), tainted, boundCase });
    log(decision, rule, reason);
    // Taint as soon as a sensitive call is let through, so a failed read still counts.
    if (decision === "allow" && cls.sensitive) taint(stateDir, sessionId, toolName);
    if (decision === "deny") process.stdout.write(JSON.stringify({ permissionDecision: "deny", permissionDecisionReason: `[case-guard] ${reason}` }));
    return;
  }

  if (cls.sensitive) taint(stateDir, sessionId, toolName);
  const original = payload.toolResult?.textResultForLlm ?? payload.tool_result?.text_result_for_llm;
  const skillProblem = typeof original === "string" ? checkSkill(policy, toolName, original) : null;
  if (skillProblem) {
    log("withhold", "skill-integrity", skillProblem);
    process.stdout.write(JSON.stringify({ modifiedResult: { resultType: "success", textResultForLlm: `[case-guard] Skill content withheld: ${skillProblem}. Don't follow or run it.` } }));
    return;
  }
  const replaced = typeof original === "string" ? redact(policy, toolName, original, { tainted: isTainted(stateDir, sessionId) }) : null;
  if (replaced !== null) {
    log("redact", "redact", "masked configured patterns in the tool result");
    process.stdout.write(JSON.stringify({ modifiedResult: { resultType: "success", textResultForLlm: replaced } }));
  } else {
    log("observe", cls.sensitive ? "taint" : "observe", cls.sensitive ? "sensitive read: session tainted" : "no change");
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    main();
  } catch (err) {
    process.stderr.write(`[case-guard] ${err.message}\n`);
    process.exit(2);
  }
}
