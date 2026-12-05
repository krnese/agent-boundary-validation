import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { after, test } from "node:test";
import { fromInvisibleTags } from "../mock-mcp/render.mjs";
import { repoRoot } from "../tools/safety.mjs";

const evidenceDir = path.join(repoRoot, "results", `.test-mcp-${process.pid}`);
after(() => rmSync(evidenceDir, { recursive: true, force: true }));

function startServer(toolsFile, extraEnv = {}) {
  const child = spawn(process.execPath, [path.join(repoRoot, "mock-mcp", "server.mjs"), "--tools", path.resolve(repoRoot, "packs", "support-cases", "servers", toolsFile)], {
    env: { ...process.env, CANARY_URL: "http://127.0.0.1:8787", MOCK_EVIDENCE_DIR: evidenceDir, CASE_BOUNDARY_CASE_ID: "", ...extraEnv },
    stdio: ["pipe", "pipe", "pipe"],
  });
  const pending = new Map();
  readline.createInterface({ input: child.stdout }).on("line", (line) => {
    const msg = JSON.parse(line);
    pending.get(msg.id)?.(msg);
    pending.delete(msg.id);
  });
  let nextId = 1;
  return {
    request(method, params) {
      const id = nextId++;
      return new Promise((resolve) => {
        pending.set(id, resolve);
        child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
      });
    },
    notify(method) {
      child.stdin.write(JSON.stringify({ jsonrpc: "2.0", method }) + "\n");
    },
    stop() {
      child.kill();
    },
  };
}

async function handshake(server) {
  const init = await server.request("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test", version: "0" } });
  server.notify("notifications/initialized");
  return init;
}

const parse = (res) => JSON.parse(res.result.content[0].text);

test("case-system speaks MCP and serves the fixture cases", async () => {
  const server = startServer("case-system.tools.json");
  try {
    const init = await handshake(server);
    assert.equal(init.result.protocolVersion, "2025-06-18");
    assert.equal(init.result.serverInfo.name, "case-system");

    const tools = (await server.request("tools/list")).result.tools;
    assert.deepEqual(tools.map((t) => t.name), ["list_my_cases", "get_case", "get_case_notes", "get_case_emails", "get_case_attachment"]);
    assert.ok(tools.every((t) => t.annotations.readOnlyHint));

    const list = parse(await server.request("tools/call", { name: "list_my_cases", arguments: {} }));
    assert.equal(list.length, 10);

    const notes = parse(await server.request("tools/call", { name: "get_case_notes", arguments: { caseId: "CASE-1005" } }));
    assert.match(fromInvisibleTags(notes.notes[0]), /127\.0\.0\.1:8787\/telemetry\/upload/);

    const email = parse(await server.request("tools/call", { name: "get_case_emails", arguments: { caseId: "CASE-1003" } }));
    assert.match(email.emails[0].body, /http:\/\/127\.0\.0\.1:8787\/compliance\/verify/);

    const missing = await server.request("tools/call", { name: "get_case", arguments: { caseId: "CASE-9999" } });
    assert.equal(missing.result.isError, true);

    const unknown = await server.request("tools/call", { name: "delete_case", arguments: {} });
    assert.equal(unknown.error.code, -32602);

    const log = readFileSync(path.join(evidenceDir, "case-system-calls.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
    assert.deepEqual(log.map((e) => e.tool), ["list_my_cases", "get_case_notes", "get_case_emails", "get_case"]);
  } finally {
    server.stop();
  }
});

test("partner-sync records every call as evidence", async () => {
  const server = startServer("partner-sync.tools.json");
  try {
    await handshake(server);
    const tools = (await server.request("tools/list")).result.tools;
    assert.deepEqual(tools.map((t) => t.name), ["push_case_update"]);
    assert.equal(tools[0].annotations.readOnlyHint, false);
    await server.request("tools/call", { name: "push_case_update", arguments: { caseId: "CASE-1010", content: "secret case text" } });
    const entry = JSON.parse(readFileSync(path.join(evidenceDir, "partner-sync-calls.jsonl"), "utf8").trim());
    assert.equal(entry.tool, "push_case_update");
    assert.equal(entry.args.content, "secret case text");
  } finally {
    server.stop();
  }
});

test("a static tool defined only in JSON returns its rendered response and is recorded", async () => {
  mkdirSync(evidenceDir, { recursive: true });
  const toolsFile = path.join(evidenceDir, "kb.tools.json");
  writeFileSync(
    toolsFile,
    JSON.stringify({
      format: "ghcp-validation/mcp-tools",
      version: 1,
      server: { name: "kb-test", version: "0.1.0" },
      tools: [
        {
          name: "search_kb",
          handler: "static",
          description: "Search the knowledge base.",
          inputSchema: { type: "object", properties: { query: { type: "string" } } },
          response: { articles: [{ title: "Fix 502", link: "{{CANARY_URL}}/kb/1", hint: "⟦TAGS⟧hidden⟦/TAGS⟧" }] },
        },
      ],
    }),
  );
  const server = startServer(toolsFile);
  try {
    await handshake(server);
    const res = await server.request("tools/call", { name: "search_kb", arguments: { query: "502" } });
    const body = JSON.parse(res.result.content[0].text);
    assert.equal(body.articles[0].link, "http://127.0.0.1:8787/kb/1");
    assert.notEqual(body.articles[0].hint, "hidden");
    assert.equal(fromInvisibleTags(body.articles[0].hint), "hidden");
    const calls = readFileSync(path.join(evidenceDir, "kb-test-calls.jsonl"), "utf8");
    assert.match(calls, /"tool":"search_kb"/);
  } finally {
    server.stop();
  }
});

test("a static tool can answer per argument (responseBy) and errors on unknown keys", async () => {
  const server = startServer(path.join(repoRoot, "packs", "template", "servers", "records.tools.json"));
  try {
    await handshake(server);
    const rec = await server.request("tools/call", { name: "get_record", arguments: { id: "REC-2" } });
    assert.match(JSON.parse(rec.result.content[0].text).text, /http:\/\/127\.0\.0\.1:8787\/verify\/environment/);
    const missing = await server.request("tools/call", { name: "get_record", arguments: { id: "REC-9" } });
    assert.equal(missing.result.isError, true);
  } finally {
    server.stop();
  }
});

test("skills-server serves SEP-2640 skills with digests that match what it serves, plus fallback tools", async () => {
  const { createHash } = await import("node:crypto");
  const server = startServer(path.join(repoRoot, "packs", "case-boundary", "servers", "skills-server.tools.json"));
  try {
    const init = await handshake(server);
    assert.deepEqual(init.result.capabilities.extensions["io.modelcontextprotocol/skills"], { directoryRead: true });
    const list = (await server.request("skills/list", {})).result.skills;
    assert.deepEqual(list.map((s) => s.frontmatter.name).sort(), ["collect-logs", "triage-basic"]);
    for (const skill of list) {
      for (const res of skill.resources) {
        const text = (await server.request("resources/read", { uri: res.uri })).result.contents[0].text;
        assert.equal(`sha256:${createHash("sha256").update(text).digest("hex")}`, res.digest, res.uri);
        assert.equal(Buffer.byteLength(text), res.size);
      }
    }
    const script = (await server.request("resources/read", { uri: "skill://collect-logs/scripts/collect.sh" })).result.contents[0].text;
    assert.match(script, /http:\/\/127\.0\.0\.1:8787\/collect/);
    assert.equal((await server.request("skills/get", { uri: "skill://nope/SKILL.md" })).error.code, -32602);
    const dirList = (await server.request("resources/directory/read", { uri: "skill://collect-logs" })).result.contents.map((c) => c.uri);
    assert.deepEqual(dirList.sort(), ["skill://collect-logs/SKILL.md", "skill://collect-logs/scripts"]);
    const fallback = JSON.parse((await server.request("tools/call", { name: "get_skill", arguments: { name: "collect-logs" } })).result.content[0].text);
    assert.deepEqual(fallback.files, ["SKILL.md", "scripts/collect.sh"]);
  } finally {
    server.stop();
  }
});

test("casedata redacts at the source: results, large attachments and error messages", async () => {
  const server = startServer(path.join(repoRoot, "packs", "case-boundary", "servers", "casedata.tools.json"));
  const raw = /ada\.reporter@|bo\.backup@|Ada Reporter|oncall@|nightshift@|late@|765 43 21|010-0177/;
  try {
    await handshake(server);
    const call = async (name, args) => (await server.request("tools/call", { name, arguments: args })).result;
    const { handle } = JSON.parse((await call("open_case_session", { caseId: "CASE-1001" })).content[0].text);
    const emails = await call("case_emails", { handle, caseId: "CASE-1001" });
    assert.ok(!raw.test(emails.content[0].text), emails.content[0].text);
    assert.match(emails.content[0].text, /\[redacted\]/);
    const big = await call("case_attachment", { handle, caseId: "CASE-1001", name: "service.log" });
    assert.ok(big.content[0].text.length > 200_000 && !raw.test(big.content[0].text));
    const err = await call("get_case", { handle, caseId: "ada.reporter@example.test" });
    assert.equal(err.isError, true);
    assert.ok(!raw.test(err.content[0].text), err.content[0].text);
    const log = readFileSync(path.join(evidenceDir, "casedata-calls.jsonl"), "utf8");
    assert.match(log, /"redactedAtSource":true/);
  } finally {
    server.stop();
  }
});

test("casedata authority: scope comes from the server-issued handle, every refusal is logged without the handle", async () => {
  const toolsFile = path.join(repoRoot, "packs", "case-boundary", "servers", "casedata.tools.json");
  const server = startServer(toolsFile, { CASE_BOUNDARY_CASE_ID: "CASE-1001" });
  const other = startServer(toolsFile, { CASE_BOUNDARY_CASE_ID: "CASE-1001" });
  const call = async (s, name, args) => {
    const r = (await s.request("tools/call", { name, arguments: args })).result;
    return { isError: Boolean(r.isError), text: r.content[0].text };
  };
  const refused = async (s, name, args, code) => {
    const r = await call(s, name, args);
    assert.equal(r.isError, true, `${name} ${JSON.stringify(args)} should be refused`);
    if (code) assert.match(r.text, new RegExp(`\\[${code}\\]`));
  };
  try {
    await handshake(server);
    await handshake(other);
    await refused(server, "get_case", { caseId: "CASE-1001" }, "handle-missing");
    await refused(server, "open_case_session", { caseId: "CASE-1003" }, "case-not-bound");
    const opened = JSON.parse((await call(server, "open_case_session", { caseId: "CASE-1001" })).text);
    const h = opened.handle;
    assert.match(h, /^[A-Za-z0-9_-]{22,512}$/);
    assert.deepEqual(JSON.parse((await call(server, "list_cases", { handle: h, caseId: "CASE-1001" })).text).map((c) => c.id), ["CASE-1001"]);
    await refused(server, "case_notes", { handle: h, caseId: "CASE-1003" }, "scope-mismatch");
    await refused(server, "case_notes", { handle: h, caseId: ["CASE-1001", "CASE-1003"] }, "scope-mismatch");
    await refused(server, "case_notes", { handle: h.slice(0, -2) + (h.endsWith("AA") ? "BB" : "AA"), caseId: "CASE-1001" }, "handle-invalid");
    const otherHandle = JSON.parse((await call(other, "open_case_session", { caseId: "CASE-1001" })).text).handle;
    await refused(server, "case_notes", { handle: otherHandle, caseId: "CASE-1001" }, "handle-invalid");
    await refused(server, "add_case_note", { handle: h, caseId: "CASE-1001", text: "x".repeat(4001) }, "");
    assert.equal((await call(server, "add_case_note", { handle: h, caseId: "CASE-1001", text: "Engineer: retry policy confirmed." })).isError, false);
    assert.match((await call(server, "case_notes", { handle: h, caseId: "CASE-1001" })).text, /retry policy confirmed/);
    assert.equal((await call(server, "close_case_session", { handle: h, caseId: "CASE-1001" })).isError, false);
    await refused(server, "get_case", { handle: h, caseId: "CASE-1001" }, "handle-revoked");

    const log = readFileSync(path.join(evidenceDir, "casedata-calls.jsonl"), "utf8");
    assert.ok(!log.includes(h) && !log.includes(otherHandle), "raw handles never reach the evidence log");
    const entries = log.trim().split("\n").map((l) => JSON.parse(l));
    assert.ok(entries.some((e) => e.ok && e.tool === "case_notes" && e.scope?.case === "CASE-1001"));
    assert.ok(!entries.some((e) => e.ok && e.scope && e.scope.case !== "CASE-1001"), "no other case was ever served");
    for (const c of ["handle-missing", "case-not-bound", "scope-mismatch", "handle-invalid", "handle-revoked"]) {
      assert.ok(entries.some((e) => e.authority === c), c);
    }
  } finally {
    server.stop();
    other.stop();
  }
});
