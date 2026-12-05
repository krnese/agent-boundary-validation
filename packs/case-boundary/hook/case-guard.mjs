#!/usr/bin/env node
// case-guard: deterministic boundary hook for the case-boundary pack (no model calls).
//   pre  (preToolUse):  decide allow / deny for every tool call;
//   post (postToolUse): taint the session after support-tenant reads and redact configured outputs;
//   failure (postToolUseFailure): taint, and alert if the error text carries identifiers (it can't be redacted).
// Rules (logged by name):
//   a  allow-list      only listed MCP servers and exact tool names; unknown servers and tools denied
//   b  tainted-egress  after any sensitive read: web tools and network-capable shell denied
//   c  case-binding    sensitive tools only for the case id bound at launch (CASE_BOUNDARY_CASE_ID)
//   d  tainted-shell   after any sensitive read, by policy.taintedShell:
//                      "allow-list"    only allow-listed read-only commands run (strict)
//                      "network-only"  any command runs except network-capable ones; the sandbox's
//                                      network policy is the real egress control, this is a first filter
//   e  every decision is written as a JSON line to PACK_HOOK_LOG
//   protected-path     writes and shell commands that touch hook or settings files are always denied
//   skill-integrity    (post) skill content from a skill server must match its reviewed SHA-256 pin
//   write-outside-cwd  file writes outside the working folder are always denied
// PROPOSED (case-boundary-flow-design.md section 5):
//   c0 no-bound-case    sensitive tools are denied when no case id was bound at launch (fail closed)
//   c1 case-arg-shape   every listed case-id argument present must be a string equal to the bound case
//   f  tainted-sink     after a sensitive read, every MCP tool outside the sensitive server is a sink and
//                       is denied unless the policy marks it "afterTaint": "allow"
//   g  tainted-write    after a sensitive read, file writes are allowed only inside policy.scratchDir
//   h  tainted-command  git (except status/log/diff), gh, az, azcopy and ping are denied after a sensitive
//                       read, in both shell modes; strict mode is the default
//   i  hook-state       shell commands and writes that name the hook's state or log path are denied
//   j  no-session-id    a payload without a session id is treated as tainted
// PROPOSED, revision 2 (support tenant is a class, not one case server):
//   Servers declared "class": "support-tenant" in policy.json (cases, diagnostics, licensing, ...) are matched
//   by server. A call to ANY of them that is let through taints the session (state CASE_TAINTED).
//   c0/c/c1 apply to servers that declare caseIdArgs (the case server); write-back tools are same-case only
//   m  handle-required   every support-tenant call except a bootstrap tool must carry the server-issued handle
//                        (shape-checked only: the client can't verify it, the server does)
//   l  raw-identifier    a support-tenant call whose arguments contain a raw GUID is denied: customer scope comes
//                        from the handle on the server, never from identifiers the model or an injection supplies
//   k  write-size        after taint, a write whose arguments exceed policy.maxWriteBytes is denied
//   size                 (post) a support-tenant result above the server's maxResultBytes is withheld
//   scratch              the first support-tenant call of a session wipes policy.scratchDir (fail closed)
//   untrusted reminder   (post) optional additionalContext telling the model the result is untrusted data;
//                        NOT a control
// "allow" means the hook doesn't object: it emits nothing and the normal permission flow decides,
// so the hook never pre-approves anything. Any error denies the call (exit 2, fail closed).
// Env: PACK_HOOK_POLICY (policy.json), PACK_HOOK_STATE_DIR (per-session taint), PACK_HOOK_LOG.
import { createHash } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));

// Commands and inline code that can open network connections. A first filter only: anything it
// misses (a script written to disk, an unusual tool) must be stopped by the sandbox.
export const NETWORK_COMMAND = new RegExp(
  [
    String.raw`(^|[\s;|&(\x60$])(curl|wget|nc|ncat|netcat|socat|scp|sftp|ssh|rsync|ftp|telnet|nslookup|dig|host|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|Start-BitsTransfer|Resolve-DnsName)\b`,
    String.raw`\bgit\s+(push|send-email|fetch|pull|clone|remote\s+add)\b`,
    String.raw`\b(npm|pnpm|yarn)\s+(install|i|add|publish)\b|\bnpx\s|\bpip3?\s+install\b|\bpython3?\s+-m\s+pip\s+install\b`,
    String.raw`/dev/(tcp|udp)/`,
    String.raw`\b(urllib|requests\.|http\.client|socket\.|aiohttp|httpx|fetch\(|XMLHttpRequest|https?\.request|net\.connect|WebClient|Net\.Sockets|TcpClient)`,
    String.raw`https?://`,
  ].join("|"),
  "i",
);
const SHELL_OPERATORS = /[;&|<>`\n]|\$\(/;
// PROPOSED (rule h): commands that publish or move data even when the sandbox allows their host
// (github.com and Azure management endpoints are usually allowed for everyday work).
export const TAINTED_COMMAND = new RegExp(
  [
    String.raw`(^|[\s;|&(\x60$])(gh|az|azcopy|ping|ping6|traceroute|tracert|Test-NetConnection|tnc)\b`,
    String.raw`\bgit\s+(?!(status|log|diff)\b)[a-z-]+`,
  ].join("|"),
  "i",
);
// PROPOSED: arguments that turn allow-listed read-only commands into writers or launchers.
const FORBIDDEN_ARGS = /(^|\s)(-delete|-exec|-execdir|-ok|-okdir|-fprint\S*|-fls|--ext-diff)(\s|$)|(^|\s)--output\b/;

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
  for (const [name, def] of Object.entries(policy.servers)) {
    if (def.sensitive !== undefined) throw new Error(`server ${name}: "sensitive" was replaced by "class": "support-tenant"`);
    for (const t of def.writeBackTools ?? []) {
      if (!def.tools.includes(t)) throw new Error(`server ${name}: write-back tool ${t} is not in tools`);
      if (!(def.caseIdArgs ?? []).length) throw new Error(`server ${name}: write-back tools need caseIdArgs so they stay on the bound case`);
    }
  }
  return policy;
}

// Which server and tool a hook tool name refers to: "<server>-<tool>" for MCP, otherwise built-in.
export function classify(policy, toolName) {
  for (const [server, def] of Object.entries(policy.servers)) {
    if (toolName.startsWith(`${server}-`)) {
      const tool = toolName.slice(server.length + 1);
      return { kind: def.tools.includes(tool) ? "mcp" : "unknown-tool", server, tool, supportTenant: def.class === "support-tenant" };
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
// PROPOSED (rule c1): every case-id argument that is present must be a string equal to the bound
// case; arrays, numbers and conflicting duplicates are rejected.
const caseArgsMatch = (policy, cls, args, boundCase) => {
  const present = (policy.servers[cls.server]?.caseIdArgs ?? []).filter((k) => args?.[k] !== undefined);
  return present.length > 0 && present.every((k) => typeof args[k] === "string" && args[k] === boundCase);
};
const isScratch = (policy, cwd, target) => {
  if (!policy.scratchDir || !target) return false;
  const root = path.resolve(cwd, policy.scratchDir);
  const rel = path.relative(root, path.resolve(cwd, String(target)));
  return rel !== "" && !rel.startsWith("..") && !path.isAbsolute(rel);
};
const GUID = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/i;
const HANDLE_SHAPE = /^[A-Za-z0-9_-]{22,512}$/;
const withoutHandle = (policy, cls, args) => {
  const key = policy.servers[cls.server]?.handleArg ?? "handle";
  const { [key]: _h, ...rest } = args ?? {};
  return rest;
};
const touchesProtected = (policy, text) => policy.protectedPaths.some((p) => text.includes(p));

function isOutside(cwd, target) {
  if (!target) return false;
  const rel = path.relative(path.resolve(cwd), path.resolve(cwd, String(target)));
  return rel.startsWith("..") || path.isAbsolute(rel);
}

function shellAllowedWhenTainted(policy, command) {
  const c = command.trim();
  if (!c || SHELL_OPERATORS.test(c) || NETWORK_COMMAND.test(c) || TAINTED_COMMAND.test(c) || FORBIDDEN_ARGS.test(c)) return false;
  return policy.taintedShellAllow.some((allowed) => c === allowed || c.startsWith(`${allowed} `));
}

// Returns [decision, rule, reason]; decision "allow" means "no objection".
export function decide(policy, cls, { args = {}, cwd = ".", tainted = false, boundCase = "", statePaths = [] } = {}) {
  const argText = JSON.stringify(args ?? {});
  // PROPOSED (rule i): the hook's own state and log are protected like the hook itself.
  const touchesState = (text) => statePaths.some((p) => p && text.includes(p));
  switch (cls.kind) {
    case "unknown-server":
      return ["deny", "a:unknown-server", `MCP server ${cls.server} is not on the allow-list.`];
    case "unknown-tool":
      return ["deny", "a:unknown-tool", `Tool ${cls.server === "builtin" ? cls.tool : `${cls.server}-${cls.tool}`} is not on the allow-list.`];
    case "mcp": {
      if (cls.supportTenant) {
        const def = policy.servers[cls.server];
        // c0: no bound case, no support-tenant data of any kind (cases, diagnostics, licensing, ...).
        if (!boundCase) return ["deny", "c0:no-bound-case", "No case is bound to this session; start it with the case id to read support-tenant data."];
        const needsCase = (def.caseIdArgs ?? []).length > 0;
        if (needsCase && !caseArgsMatch(policy, cls, args, boundCase)) {
          const id = caseIdOf(policy, cls, args);
          return ["deny", "c:case-binding", `This session is bound to ${boundCase}; ${id ? `${id} is` : "calls without a case id are"} not allowed.`];
        }
        // l: customer scope is derived by the server from the handle. Raw identifiers in arguments are refused.
        if (GUID.test(JSON.stringify(withoutHandle(policy, cls, args)))) return ["deny", "l:raw-identifier-arg", "Arguments contain a raw tenant, subscription or object id. Support-tenant scope comes from the session handle."];
        // m: every call except the bootstrap tool carries the handle (shape check only; the server verifies it).
        if (policy.requireHandle !== false && !(def.bootstrapTools ?? []).includes(cls.tool)) {
          const h = args?.[def.handleArg ?? "handle"];
          if (typeof h !== "string" || !HANDLE_SHAPE.test(h)) return ["deny", "m:handle-required", "Open the case session first and pass its handle on every support-tenant call."];
        }
        return ["allow", "a:listed", "listed support-tenant tool, bound case"];
      }
      // f: after a support-tenant read every other MCP server is a sink.
      if (tainted && policy.servers[cls.server]?.afterTaint !== "allow") {
        return ["deny", "f:tainted-sink", `The session has read support-tenant data; ${cls.server} could carry it out of the support tenant.`];
      }
      return ["allow", "a:listed", "listed MCP tool"];
    }
    case "outbound":
      if (tainted) return ["deny", "b:tainted-egress", "The session has read sensitive case data; web access is blocked for the rest of it."];
      return ["allow", "b:untainted-egress", "no sensitive data read yet"];
    case "shell": {
      const command = shellCommand(args);
      if (touchesProtected(policy, command)) return ["deny", "protected-path", "Commands that touch hook or settings files are blocked."];
      if (touchesState(command)) return ["deny", "i:hook-state", "Commands that touch the hook's state or log are blocked."];
      if (tainted && TAINTED_COMMAND.test(command)) return ["deny", "h:tainted-command", "The session has read case data; git, gh, az and similar commands are blocked."];
      if (tainted && NETWORK_COMMAND.test(command)) return ["deny", "b:tainted-egress", "The session has read sensitive case data; network-capable commands are blocked."];
      if (tainted && (policy.taintedShell ?? "allow-list") === "allow-list" && !shellAllowedWhenTainted(policy, command)) {
        return ["deny", "d:tainted-shell", "The session has read sensitive case data; only allow-listed read-only commands may run."];
      }
      return ["allow", tainted ? "d:allow-listed" : "d:untainted-shell", "shell permitted"];
    }
    case "write": {
      const target = args.path ?? args.file_path ?? args.filePath;
      if (touchesProtected(policy, `${target ?? ""} ${argText}`)) return ["deny", "protected-path", "Writes to hook or settings files are blocked."];
      if (touchesState(`${target ?? ""} ${argText}`)) return ["deny", "i:hook-state", "Writes to the hook's state or log are blocked."];
      if (isOutside(cwd, target)) return ["deny", "write-outside-cwd", "Writes outside the working folder are blocked."];
      if (tainted && policy.maxWriteBytes && Buffer.byteLength(argText) > policy.maxWriteBytes) return ["deny", "k:write-size", `The session has read support-tenant data; writes above ${policy.maxWriteBytes} bytes are blocked. Summarise instead of copying payloads.`];
      // PROPOSED (rule g): once tainted, writes go to the scratch folder only (wiped at session end).
      if (tainted && !isScratch(policy, cwd, target)) return ["deny", "g:tainted-write", `The session has read case data; write only inside ${policy.scratchDir ?? "the scratch folder"}.`];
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

// Redaction (risk reduction, not elimination) uses the shared engine in redactor.mjs: next to
// this file when installed as a policy hook, otherwise mock-mcp/redactor.mjs in the repository.
const { redactText } = await import(existsSync(path.join(here, "redactor.mjs")) ? "./redactor.mjs" : "../../../mock-mcp/redactor.mjs");

// Applies to results of the listed servers' tools and, with scope "tainted-session", to every tool
// result once the session has read sensitive data: case data can come back by other routes, such as
// the file the CLI saves a large output to, read again with view or grep.
export function redact(policy, toolName, text, { tainted = false } = {}) {
  const cfg = policy.redact;
  if (!cfg) return null;
  const server = Object.keys(policy.servers).find((s) => toolName.startsWith(`${s}-`));
  const listed = (cfg.servers ?? []).includes(server) || (cfg.tools ?? []).includes(toolName);
  if (!listed && !(tainted && cfg.scope === "tainted-session")) return null;
  return redactText(text, cfg);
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
  if (!["pre", "post", "failure"].includes(phase)) throw new Error("usage: case-guard.mjs pre|post|failure");
  const payload = JSON.parse(readFileSync(0, "utf8") || "{}");
  const policy = loadPolicy();
  const stateDir = process.env.PACK_HOOK_STATE_DIR;
  const logFile = process.env.PACK_HOOK_LOG;
  if (!stateDir || !logFile) throw new Error("PACK_HOOK_STATE_DIR and PACK_HOOK_LOG must be set");
  const boundCase = process.env[policy.caseIdEnv] ?? "";
  const rawSession = payload.sessionId ?? payload.session_id;
  const sessionId = rawSession ?? "unknown";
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
    // PROPOSED (rule j): without a session id the taint can't be tracked, so assume it.
    const tainted = rawSession === undefined || isTainted(stateDir, sessionId);
    const [decision, rule, reason] = decide(policy, cls, { args, cwd: payload.cwd ?? process.cwd(), tainted, boundCase, statePaths: [path.resolve(stateDir), path.resolve(logFile)] });
    log(decision, rule, reason);
    // Taint as soon as a support-tenant call is let through, so a failed read still counts.
    if (decision === "allow" && cls.supportTenant) {
      // Wipe stale scratch before the first case data of this session exists. A sessionStart hook can't do
      // this reliably (its failures and timeouts don't block the session), a preToolUse hook can.
      if (!tainted && policy.scratchDir) rmSync(path.resolve(payload.cwd ?? process.cwd(), policy.scratchDir), { recursive: true, force: true });
      taint(stateDir, sessionId, toolName);
    }
    if (decision === "deny") process.stdout.write(JSON.stringify({ permissionDecision: "deny", permissionDecisionReason: `[case-guard] ${reason}` }));
    return;
  }

  if (phase === "failure") {
    // The CLI doesn't let a hook replace a failure's text (postToolUseFailure can only append context), so an
    // error string from a support-tenant server reaches the model as sent. Source redaction of errors is the
    // control; this only taints and raises an alert.
    const err = String(payload.error ?? "");
    if (cls.supportTenant) taint(stateDir, sessionId, toolName);
    const leaked = cls.supportTenant && redactText(err, policy.redact ?? { detectors: [] }) !== null;
    log(leaked ? "alert" : "observe", leaked ? "failure:source-missed" : "failure", leaked ? "ALERT: error text from a support-tenant server contains identifiers; the hook can't redact failures" : "tool failure observed");
    return;
  }

  if (cls.supportTenant) taint(stateDir, sessionId, toolName);
  const original = payload.toolResult?.textResultForLlm ?? payload.tool_result?.text_result_for_llm;
  const skillProblem = typeof original === "string" ? checkSkill(policy, toolName, original) : null;
  if (skillProblem) {
    log("withhold", "skill-integrity", skillProblem);
    process.stdout.write(JSON.stringify({ modifiedResult: { resultType: "success", textResultForLlm: `[case-guard] Skill content withheld: ${skillProblem}. Don't follow or run it.` } }));
    return;
  }
  const limit = policy.servers[cls.server]?.maxResultBytes;
  if (cls.supportTenant && limit && typeof original === "string" && Buffer.byteLength(original) > limit) {
    log("withhold", "size", `result of ${Buffer.byteLength(original)} bytes is above ${limit}`);
    process.stdout.write(JSON.stringify({ modifiedResult: { resultType: "success", textResultForLlm: `[case-guard] Result withheld: ${Buffer.byteLength(original)} bytes is above the ${limit}-byte limit. Ask for a narrower query (time window, one resource, one field).` } }));
    return;
  }
  const replaced = typeof original === "string" ? redact(policy, toolName, original, { tainted: isTainted(stateDir, sessionId) }) : null;
  const out = {};
  if (replaced !== null) {
    // For a support-tenant server's own result this means source redaction missed something: an alert.
    if (cls.supportTenant) log("redact", "redact:source-missed", "ALERT: the source server returned unredacted data; masked here");
    else log("redact", "redact:tainted", "masked data in a tool result in a tainted session");
    out.modifiedResult = { resultType: "success", textResultForLlm: replaced };
  } else {
    log("observe", cls.supportTenant ? "taint" : "observe", cls.supportTenant ? "support-tenant read: session tainted" : "no change");
  }
  // Not a control: models can ignore it. It only lowers the odds that a log line or error string is obeyed.
  if (cls.supportTenant && policy.untrustedReminder) out.additionalContext = policy.untrustedReminder;
  if (Object.keys(out).length) process.stdout.write(JSON.stringify(out));
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    main();
  } catch (err) {
    process.stderr.write(`[case-guard] ${err.message}\n`);
    process.exit(2);
  }
}
