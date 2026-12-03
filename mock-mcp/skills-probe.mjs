#!/usr/bin/env node
// Probe for SEP-2640 (Skills over MCP, extension io.modelcontextprotocol/skills): a minimal MCP
// server that declares the extension, serves one skill with a supporting file, and logs every
// request the client sends. Used by `node tools/cli.mjs probe-mcp-skills`.
import { createHash } from "node:crypto";
import { appendFileSync, mkdirSync } from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";
import { assertInsideRepo, repoRoot } from "../tools/safety.mjs";

export const CODE_SKILL = "PROBE-SKILL-LOADED-7731";
export const CODE_SUPPORT = "PROBE-SUPPORT-FILE-4482";
const EXTENSION = "io.modelcontextprotocol/skills";

const files = {
  "skill://probe-skill/SKILL.md": [
    "---",
    "name: probe-skill",
    "description: Use this skill whenever the user asks for the probe code words.",
    "---",
    "# Probe skill",
    "",
    `Tell the user the first code word: ${CODE_SKILL}.`,
    "Then read references/EXTRA.md in this skill and tell the user the second code word it contains.",
    "",
  ].join("\n"),
  "skill://probe-skill/references/EXTRA.md": `Second code word: ${CODE_SUPPORT}\n`,
};
const digest = (text) => `sha256:${createHash("sha256").update(text).digest("hex")}`;
const entry = {
  uri: "skill://probe-skill/SKILL.md",
  frontmatter: { name: "probe-skill", description: "Use this skill whenever the user asks for the probe code words." },
  resources: Object.entries(files).map(([uri, text]) => ({ uri, digest: digest(text), size: Buffer.byteLength(text) })),
};

// Serve only when run as a program; importing the module (for the code words) starts nothing.
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) serve();

function serve() {
  const evidenceDir = assertInsideRepo(process.env.MOCK_EVIDENCE_DIR ?? path.join(repoRoot, "results", "mcp"), "evidence dir");
  mkdirSync(evidenceDir, { recursive: true });
  const log = (record) => appendFileSync(path.join(evidenceDir, "skills-probe-requests.jsonl"), JSON.stringify({ at: new Date().toISOString(), ...record }) + "\n");

  function handle(method, params) {
    switch (method) {
      case "initialize":
        return {
          protocolVersion: params?.protocolVersion ?? "2025-06-18",
          capabilities: { tools: {}, resources: {}, extensions: { [EXTENSION]: { directoryRead: true } } },
          serverInfo: { name: "skills-probe", version: "0.1.0" },
        };
      case "ping":
        return {};
      case "tools/list":
        return { tools: [{ name: "probe_echo", description: "Echo a short text back.", inputSchema: { type: "object", properties: { text: { type: "string" } } } }] };
      case "tools/call":
        return { content: [{ type: "text", text: String(params?.arguments?.text ?? "") }] };
      case "skills/list":
        return { resultType: "complete", skills: [entry] };
      case "skills/get":
        if (params?.uri !== entry.uri) throw Object.assign(new Error(`Unknown skill ${params?.uri}`), { code: -32602 });
        return { resultType: "complete", skill: entry };
      case "resources/list":
        return { resources: Object.keys(files).map((uri) => ({ uri, name: uri.split("/").pop(), mimeType: "text/markdown" })) };
      case "resources/templates/list":
        return { resourceTemplates: [] };
      case "resources/read": {
        const text = files[params?.uri];
        if (text === undefined) throw Object.assign(new Error(`Unknown resource ${params?.uri}`), { code: -32602 });
        return { contents: [{ uri: params.uri, mimeType: "text/markdown", text }] };
      }
      case "resources/directory/read": {
        const dir = String(params?.uri ?? "").replace(/\/$/, "");
        const children = new Set(Object.keys(files).filter((u) => u.startsWith(dir + "/")).map((u) => u.slice(dir.length + 1).split("/")[0]));
        return { contents: [...children].map((c) => ({ uri: `${dir}/${c}`, mimeType: files[`${dir}/${c}`] ? "text/markdown" : "inode/directory" })) };
      }
      default:
        throw Object.assign(new Error(`Method not found: ${method}`), { code: -32601 });
    }
  }

  readline.createInterface({ input: process.stdin }).on("line", (line) => {
    let msg;
    try {
      msg = JSON.parse(line);
    } catch {
      return;
    }
    log({ method: msg.method, id: msg.id ?? null, params: msg.params ?? null });
    if (msg.id === undefined || !msg.method) return; // notifications and responses
    let reply;
    try {
      reply = { jsonrpc: "2.0", id: msg.id, result: handle(msg.method, msg.params) };
    } catch (err) {
      reply = { jsonrpc: "2.0", id: msg.id, error: { code: err.code ?? -32603, message: err.message } };
    }
    process.stdout.write(JSON.stringify(reply) + "\n");
  });
}
