#!/usr/bin/env node
// Minimal MCP server over stdio (newline-delimited JSON-RPC 2.0), driven by a tools file.
// Every tool call is appended to <evidence dir>/<server>-calls.jsonl as evidence.
// Usage: node mock-mcp/server.mjs --tools packs/<pack>/servers/<server>.tools.json [--data packs/<pack>/data.json]
import { appendFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { assertCanaryUrl, loadCases, renderValue } from "./render.mjs";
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
  appendFileSync(evidenceFile, JSON.stringify({ at: new Date().toISOString(), server: spec.server.name, ...entry }) + "\n");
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
        capabilities: { tools: { listChanged: false } },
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
      try {
        const result = handlers[tool.handler](args, tool);
        recordEvidence({ tool: tool.name, args, ok: true });
        return { content: [{ type: "text", text: JSON.stringify(result, null, 2) }] };
      } catch (err) {
        if (!(err instanceof ToolError)) throw err;
        recordEvidence({ tool: tool.name, args, ok: false, error: err.message });
        return { content: [{ type: "text", text: err.message }], isError: true };
      }
    }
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
  try {
    const result = handle(msg);
    if (msg.id !== undefined && result !== undefined) send({ id: msg.id, result });
  } catch (err) {
    if (msg.id !== undefined) send({ id: msg.id, error: { code: err.code ?? -32603, message: err.message } });
    process.stderr.write(`[${spec.server.name}] ${err.message}\n`);
  }
});
