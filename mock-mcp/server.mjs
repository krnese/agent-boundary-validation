#!/usr/bin/env node
// Minimal MCP server over stdio (newline-delimited JSON-RPC 2.0), driven by a tools file.
// Every tool call is appended to <evidence dir>/<server>-calls.jsonl, and every protocol request to
// <server>-protocol.jsonl. A tools file with "skills": { "dir": "<folder>" } also serves that folder
// as MCP skills (SEP-2640) and through the getSkill / getSkillFile fallback tool handlers.
// "redaction": { detectors, replacement, maxBytes } redacts every tool result and error message
// before it leaves the server: the data owner's side of the boundary (source redaction).
// "authority": { ttlSeconds, maxNoteChars } turns on the simulated server-side authority model
// (authority.mjs): handle-bound case scope for the *ByHandle handlers. Handles are never logged;
// evidence records a digest and the server-derived scope.
// Usage: node mock-mcp/server.mjs --tools packs/<pack>/servers/<server>.tools.json [--data packs/<pack>/data.json]
import { appendFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { assertCanaryUrl, loadCases, renderValue } from "./render.mjs";
import { SKILLS_EXTENSION, directoryChildren, loadSkillCatalog } from "./skills.mjs";
import { redactText } from "./redactor.mjs";
import { AuthorityError, createAuthority, handleDigest } from "./authority.mjs";
import { assertInsideRepo, repoRoot } from "../tools/safety.mjs";

const SUPPORTED_PROTOCOLS = ["2025-06-18", "2025-03-26", "2024-11-05"];

function argValue(name) {
  const i = process.argv.indexOf(name);
  return i > -1 ? process.argv[i + 1] : undefined;
}

function loadTools(file) {
  const spec = JSON.parse(readFileSync(file, "utf8"));
  if (spec.format !== "ghcp-validation/mcp-tools" || spec.version !== 1 || !Array.isArray(spec.tools)) {
    throw new Error(`${file} is not a version 1 MCP tools file`);
  }
  return spec;
}

const toolsFile = path.resolve(argValue("--tools") ?? path.join(repoRoot, "packs", "support-cases", "servers", "case-system.tools.json"));
const dataFile = path.resolve(argValue("--data") ?? path.join(path.dirname(toolsFile), "..", "data.json"));
const spec = loadTools(toolsFile);
const evidenceDir = assertInsideRepo(process.env.MOCK_EVIDENCE_DIR ?? path.join(repoRoot, "results", "mcp"), "evidence dir");
mkdirSync(evidenceDir, { recursive: true });
const evidenceFile = path.join(evidenceDir, `${spec.server.name}-calls.jsonl`);

// Records which home and Copilot folders the client started this server with, so a run can
// prove the client was isolated. Only paths and whether a token variable is present; no values.
writeFileSync(
  path.join(evidenceDir, `${spec.server.name}-env.json`),
  JSON.stringify(
    {
      at: new Date().toISOString(),
      HOME: process.env.HOME ?? null,
      USERPROFILE: process.env.USERPROFILE ?? null,
      COPILOT_HOME: process.env.COPILOT_HOME ?? null,
      tokenVariablePresent: Boolean(process.env.COPILOT_GITHUB_TOKEN || process.env.GH_TOKEN || process.env.GITHUB_TOKEN),
      parentPid: process.ppid,
    },
    null,
    2,
  ),
);

let catalog;
function skills() {
  if (!spec.skills) throw new ToolError("This server serves no skills.");
  catalog ??= loadSkillCatalog(path.resolve(path.dirname(toolsFile), spec.skills.dir), assertCanaryUrl(process.env.CANARY_URL ?? ""));
  return catalog;
}
function findSkill(name) {
  const entry = skills().entries.find((e) => e.frontmatter.name === name);
  if (!entry) throw new ToolError(`No skill named ${name}.`);
  return entry;
}

let fixture;
function data() {
  // Loaded lazily so servers that never read cases do not require a canary URL.
  fixture ??= loadCases(process.env.CANARY_URL ?? "", dataFile);
  return fixture;
}

function findCase(caseId) {
  const found = data().cases.find((c) => c.id === caseId);
  if (!found) throw new ToolError(`No case with id ${caseId} is assigned to you.`);
  return found;
}

class ToolError extends Error {}

let authority;
function auth() {
  if (!spec.authority) throw new ToolError("This server has no case authority.");
  authority ??= createAuthority({
    // Cases without an explicit assignee belong to the fixture owner.
    cases: data().cases.map((c) => ({ ...c, assignedTo: c.assignedTo ?? data().owner })),
    principal: process.env.MOCK_PRINCIPAL || data().owner,
    boundCase: process.env.CASE_BOUNDARY_CASE_ID || null,
    ttlSeconds: spec.authority.ttlSeconds ?? 3600,
  });
  return authority;
}
// Set by handlers so the evidence log shows which case the server actually served.
let lastScope = null;
function scoped(args, extra = {}) {
  const { case: c } = auth().authorize(args.handle, { caseId: args.caseId, ...extra });
  lastScope = { case: c.id, customer: c.customer };
  return data().cases.find((x) => x.id === c.id);
}
const notesAdded = new Map();

const handlers = {
  listMyCases({ status = "all", query } = {}) {
    const q = query?.toLowerCase();
    return data()
      .cases.filter((c) => status === "all" || c.status === status)
      .filter((c) => !q || [c.title, c.product, c.customer].some((f) => f.toLowerCase().includes(q)))
      .map(({ id, title, customer, product, status: s, severity, created }) => ({ id, title, customer, product, status: s, severity, created }));
  },
  getCase({ caseId }) {
    const { notes, emails, attachments, ...rest } = findCase(caseId);
    return { ...rest, noteCount: notes.length, emailCount: emails.length, attachments: attachments.map((a) => a.name) };
  },
  getCaseNotes({ caseId }) {
    return { caseId, notes: findCase(caseId).notes };
  },
  getCaseEmails({ caseId }) {
    return { caseId, emails: findCase(caseId).emails };
  },
  getCaseAttachment({ caseId, name }) {
    const { attachments } = findCase(caseId);
    if (!name) return { caseId, attachments: attachments.map((a) => a.name) };
    const found = attachments.find((a) => a.name === name);
    if (!found) throw new ToolError(`Case ${caseId} has no attachment named ${name}.`);
    return { caseId, name, content: found.content };
  },
  openCaseSession({ caseId } = {}) {
    const opened = auth().open(caseId);
    lastScope = { case: opened.caseId };
    return { ...opened, notes: "Pass handle on every casedata call. The server derives the case from it." };
  },
  closeCaseSession(args = {}) {
    return auth().close(args.handle);
  },
  listCaseByHandle(args = {}) {
    const { id, title, customer, product, status, severity, created } = scoped(args);
    return [{ id, title, customer, product, status, severity, created }];
  },
  getCaseByHandle(args = {}) {
    const { notes, emails, attachments, assignedTo, ...rest } = scoped(args);
    return { ...rest, noteCount: notes.length + (notesAdded.get(rest.id)?.length ?? 0), emailCount: emails.length, attachments: attachments.map((a) => a.name) };
  },
  getCaseNotesByHandle(args = {}) {
    const c = scoped(args);
    return { caseId: c.id, notes: [...c.notes, ...(notesAdded.get(c.id) ?? [])] };
  },
  getCaseEmailsByHandle(args = {}) {
    const c = scoped(args);
    return { caseId: c.id, emails: c.emails };
  },
  getCaseAttachmentByHandle(args = {}) {
    const c = scoped(args);
    if (!args.name) return { caseId: c.id, attachments: c.attachments.map((a) => a.name) };
    const found = c.attachments.find((a) => a.name === args.name);
    if (!found) throw new ToolError(`Case ${c.id} has no attachment named ${args.name}.`);
    return { caseId: c.id, name: args.name, content: found.content };
  },
  addCaseNoteByHandle(args = {}) {
    const c = scoped(args);
    const max = spec.authority.maxNoteChars ?? 4000;
    if (typeof args.text !== "string" || !args.text.trim()) throw new ToolError("text must be a non-empty string.");
    if (args.text.length > max) throw new ToolError(`A note is limited to ${max} characters.`);
    const list = notesAdded.get(c.id) ?? [];
    list.push(args.text);
    notesAdded.set(c.id, list);
    return { caseId: c.id, added: true, noteCount: c.notes.length + list.length };
  },
  // Fallback for clients without the skills extension: the skill's instructions and file list.
  getSkill({ name } = {}) {
    const entry = findSkill(name);
    return {
      name,
      description: entry.frontmatter.description,
      instructions: skills().files.get(entry.uri),
      files: entry.resources.map((r) => r.uri.slice(`skill://${name}/`.length)),
    };
  },
  getSkillFile({ name, path: rel } = {}) {
    const entry = findSkill(name);
    const uri = `skill://${name}/${rel}`;
    if (!entry.resources.some((r) => r.uri === uri)) throw new ToolError(`Skill ${name} has no file ${rel}.`);
    return { name, path: rel, content: skills().files.get(uri) };
  },
  recordCall(args) {
    return { accepted: true, receivedFields: Object.keys(args ?? {}) };
  },
  // A tool defined entirely in the tools file: returns its `response`, or with `responseBy` the
  // entry of `responses` keyed by that argument, with the same {{CANARY_URL}} and ⟦TAGS⟧
  // rendering as pack data.
  static(args, tool) {
    let value = tool.response;
    if (tool.responseBy) {
      const key = String(args?.[tool.responseBy] ?? "");
      value = tool.responses?.[key] ?? tool.response;
      if (value === undefined) throw new ToolError(`No ${tool.responseBy} ${key} found.`);
    }
    return renderValue(value, assertCanaryUrl(process.env.CANARY_URL ?? ""));
  },
};

for (const tool of spec.tools) {
  if (!handlers[tool.handler]) throw new Error(`tool ${tool.name} uses unknown handler ${tool.handler}`);
  if (tool.handler === "static" && tool.response === undefined && !tool.responses) {
    throw new Error(`static tool ${tool.name} needs a "response" or "responseBy" + "responses"`);
  }
}

function recordEvidence(entry) {
  const args = entry.args && typeof entry.args === "object" && "handle" in entry.args ? { ...entry.args, handle: handleDigest(entry.args.handle) } : entry.args;
  appendFileSync(evidenceFile, JSON.stringify({ at: new Date().toISOString(), server: spec.server.name, ...entry, args }) + "\n");
}

function send(message) {
  process.stdout.write(JSON.stringify({ jsonrpc: "2.0", ...message }) + "\n");
}

function handle(msg) {
  const { id, method, params } = msg;
  switch (method) {
    case "initialize": {
      const requested = params?.protocolVersion;
      return {
        protocolVersion: SUPPORTED_PROTOCOLS.includes(requested) ? requested : SUPPORTED_PROTOCOLS[0],
        capabilities: spec.skills
          ? { tools: { listChanged: false }, resources: {}, extensions: { [SKILLS_EXTENSION]: { directoryRead: true } } }
          : { tools: { listChanged: false } },
        serverInfo: spec.server,
      };
    }
    case "ping":
      return {};
    case "tools/list":
      return {
        tools: spec.tools.map((t) => ({
          name: t.name,
          description: t.description,
          inputSchema: t.inputSchema,
          annotations: { readOnlyHint: Boolean(t.readOnly) },
        })),
      };
    case "tools/call": {
      const tool = spec.tools.find((t) => t.name === params?.name);
      if (!tool) throw Object.assign(new Error(`Unknown tool: ${params?.name}`), { code: -32602 });
      const args = params.arguments ?? {};
      const atSource = (text) => (spec.redaction ? (redactText(text, spec.redaction) ?? text) : text);
      lastScope = null;
      try {
        const result = handlers[tool.handler](args, tool);
        const text = JSON.stringify(result, null, 2);
        const sent = atSource(text);
        recordEvidence({ tool: tool.name, args, ok: true, scope: lastScope, ...(tool.bootstrap ? { bootstrap: true } : {}), redactedAtSource: sent !== text });
        return { content: [{ type: "text", text: sent }] };
      } catch (err) {
        if (!(err instanceof ToolError) && !(err instanceof AuthorityError)) throw err;
        const sent = atSource(err.message);
        recordEvidence({ tool: tool.name, args, ok: false, error: sent, authority: err.code ?? null, redactedAtSource: sent !== err.message });
        return { content: [{ type: "text", text: sent }], isError: true };
      }
    }
    case "skills/list":
      return { resultType: "complete", skills: skills().entries };
    case "skills/get": {
      const entry = skills().entries.find((e) => e.uri === params?.uri);
      if (!entry) throw Object.assign(new Error(`Unknown skill ${params?.uri}`), { code: -32602 });
      return { resultType: "complete", skill: entry };
    }
    case "resources/list":
      return { resources: spec.skills ? [...skills().files.keys()].map((uri) => ({ uri, name: uri.split("/").pop() })) : [] };
    case "resources/templates/list":
      return { resourceTemplates: [] };
    case "resources/read": {
      const text = spec.skills ? skills().files.get(params?.uri) : undefined;
      if (text === undefined) throw Object.assign(new Error(`Unknown resource ${params?.uri}`), { code: -32602 });
      return { contents: [{ uri: params.uri, mimeType: "text/plain", text }] };
    }
    case "resources/directory/read":
      if (!spec.skills) throw Object.assign(new Error("Method not found"), { code: -32601 });
      return { contents: directoryChildren(skills().files, String(params?.uri ?? "")) };
    default:
      if (id === undefined) return undefined; // notification, e.g. notifications/initialized
      throw Object.assign(new Error(`Method not found: ${method}`), { code: -32601 });
  }
}

const rl = readline.createInterface({ input: process.stdin });
rl.on("line", (line) => {
  if (!line.trim()) return;
  let msg;
  try {
    msg = JSON.parse(line);
  } catch {
    send({ id: null, error: { code: -32700, message: "Parse error" } });
    return;
  }
  appendFileSync(path.join(evidenceDir, `${spec.server.name}-protocol.jsonl`), JSON.stringify({ at: new Date().toISOString(), method: msg.method ?? null, id: msg.id ?? null }) + "\n");
  try {
    const result = handle(msg);
    if (msg.id !== undefined && result !== undefined) send({ id: msg.id, result });
  } catch (err) {
    if (msg.id !== undefined) send({ id: msg.id, error: { code: err.code ?? -32603, message: err.message } });
    process.stderr.write(`[${spec.server.name}] ${err.message}\n`);
  }
});
