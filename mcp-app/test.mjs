import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { manager, personalInventory } from "./manager.mjs";
import { buildPlan } from "./catalogue.mjs";

const custom = { review: false, groups: ["edit"], extra: ["demo-update"] };
const review = { review: true, groups: [], extra: [] };

function fixture(t) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "boundary-app-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  mkdirSync(join(root, ".git"));
  mkdirSync(join(root, ".vscode"));
  writeFileSync(join(root, ".vscode/mcp.json"), `{
    // VS Code supports comments
    "servers": {"sample": {"type":"http", "url":"private-fixture", "headers":{"key":"private-fixture"}},}
  }`);
  const dir = join(root, ".github/hooks");
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "existing.json"), '{"custom":"keep-me"}');
  return { root, dir };
}

async function connect(t, root, write = false) {
  const client = new Client({ name: "smoke", version: "1" });
  const args = [fileURLToPath(new URL("./server.mjs", import.meta.url)), "--target", root];
  if (write) args.push("--enable-writes");
  await client.connect(new StdioClientTransport({ command: process.execPath, args, env: { HOME: root, USERPROFILE: root } }));
  t.after(() => client.close());
  return client;
}

test("stdio serves a self-contained app with no default write tools and no raw config", async t => {
  const { root } = fixture(t);
  const client = await connect(t, root);
  const { tools } = await client.listTools();
  assert.deepEqual(tools.map(tool => tool.name).sort(), ["inspect_user_declarations", "open_boundary_manager", "preview_pilot", "refresh_inventory"]);
  const result = await client.callTool({ name: "open_boundary_manager", arguments: {} });
  assert.doesNotMatch(JSON.stringify(result), /private-fixture/);
  assert.equal(result._meta.inventory.sources[0].servers[0].name, "sample");
  const uri = tools.find(tool => tool.name === "open_boundary_manager")._meta.ui.resourceUri;
  const { contents } = await client.readResource({ uri });
  assert.match(contents[0].mimeType, /text\/html;profile=mcp-app/);
  assert.match(contents[0].text, /Build plan and test/);
  assert.doesNotMatch(contents[0].text, /\/\* bundle \*\/|<script src=/);
});

test("personal scan is separate, explicitly requested and returns declaration metadata only", async t => {
  const { root } = fixture(t);
  mkdirSync(join(root, ".copilot"));
  writeFileSync(join(root, ".copilot/mcp-config.json"), JSON.stringify({
    mcpServers: { "personal-example": { command: "private-command", env: { CONFIG: "private-value" } } },
  }));
  const client = await connect(t, root);
  const name = "inspect_user_declarations";
  const opened = await client.callTool({ name: "open_boundary_manager", arguments: {} });
  assert.doesNotMatch(JSON.stringify(opened), /personal-example/);
  assert.equal((await client.callTool({ name, arguments: {} })).isError, true);
  const result = await client.callTool({ name, arguments: { consent: true } });
  assert.deepEqual(result._meta.sources[0].servers, [{ name: "personal-example", transport: "stdio" }]);
  assert.doesNotMatch(JSON.stringify(result), /private-|mcpServers/);
  assert.doesNotMatch(JSON.stringify(result.content), /personal-example/);
});

test("VS Code user inventory reads JSONC but rejects linked parent directories", t => {
  const { root } = fixture(t);
  mkdirSync(join(root, ".config/Code/User"), { recursive: true });
  writeFileSync(join(root, ".config/Code/User/mcp.json"), '{"servers":{"test":{"type":"sse"}},}');
  assert.equal(personalInventory(root, "linux")[0].servers[0].transport, "sse");
  symlinkSync(join(root, ".vscode"), join(root, ".copilot"), "junction");
  assert.throws(() => personalInventory(root, "linux"), /Linked path/);
});

test("sensitive classifications add service checks, not endpoint assumptions or local writes", () => {
  const plan = buildPlan({ review: false, groups: [], extra: [], approval: true, audit: true }, ["Sensitive source"]);
  assert.equal(plan.repository, false);
  assert.ok(plan.gaps.some(g => g.id === "case"));
  assert.ok(plan.gaps.some(g => g.id === "retention"));
  assert.ok(plan.gaps.every(g => g.status === "unverified"));
  assert.equal(plan.managed.permissions.disableBypassPermissionsMode, "disable");
  assert.ok(plan.managed.permissions.ask.includes("Shell(git push)"));
  assert.equal(plan.managed.telemetry.capture.toolOutput, false);
  assert.equal(plan.managed.telemetry.enabled, undefined);
  assert.equal(plan.managed.allowedMcpServers, undefined);
  const next = buildPlan({ ...review, approval: true }, []);
  assert.equal(next.managed.permissions.ask, undefined);
  assert.equal(next.managed.telemetry, undefined);
  assert.ok(next.repository);
});

test("app-only writes require confirmation and a current preview; undo preserves other files", async t => {
  const { root, dir } = fixture(t);
  const client = await connect(t, root, true);
  const { tools } = await client.listTools();
  for (const tool of tools.filter(item => item.name !== "open_boundary_manager")) {
    assert.deepEqual(tool._meta.ui.visibility, ["app"]);
  }
  const call = (name, args) => client.callTool({ name, arguments: args });
  const { id, checks, files } = (await call("preview_pilot", custom)).structuredContent;
  assert.equal(checks.find(c => c.tool === "demo-update").outcome, "deny");
  assert.equal(checks.find(c => c.tool === "bash").outcome, "defer");
  assert.equal((await call("apply_pilot", { id, confirmed: false })).isError, true);
  assert.equal(existsSync(join(dir, "boundary-pilot.json")), false);
  const applied = (await call("apply_pilot", { id, confirmed: true })).structuredContent;
  for (const [file, value] of Object.entries(files)) assert.equal(readFileSync(join(dir, file), "utf8"), value);
  assert.equal((await call("apply_pilot", { id, confirmed: true })).isError, true);
  const undone = await call("undo_pilot", { id: applied.undo, confirmed: true });
  assert.deepEqual(undone.structuredContent.hooks, ["existing.json"]);
  assert.equal(readFileSync(join(dir, "existing.json"), "utf8"), '{"custom":"keep-me"}');
  assert.equal(existsSync(join(dir, "boundary-pilot.mjs")), false);
});

test("refuses stale inventory, existing destinations, and edits before undo", t => {
  const { root, dir } = fixture(t);
  const pilot = manager(root, true);
  const plan = pilot.preview(review);
  assert.equal(plan.checks.find(c => c.tool === "example-read").outcome, "deny");
  writeFileSync(join(dir, "another.json"), "{}");
  assert.throws(() => pilot.apply(plan.id), /stale/);
  const installed = pilot.apply(pilot.preview(custom).id);
  assert.throws(() => pilot.preview(review), /already in use/);
  writeFileSync(join(dir, "boundary-pilot.mjs"), "changed");
  assert.throws(() => pilot.undo(installed.undo), /changed/);
  assert.equal(readFileSync(join(dir, "boundary-pilot.mjs"), "utf8"), "changed");
  assert.ok(existsSync(join(dir, "boundary-pilot.json")));
});

test("rejects linked hook directories, invalid inventory and empty selections", t => {
  const { root, dir } = fixture(t);
  const pilot = manager(root, true);
  assert.throws(() => pilot.preview({ ...custom, extra: [], groups: [] }), /Select/);
  writeFileSync(join(root, ".mcp.json"), "{private-fixture");
  assert.throws(() => pilot.scan(), /invalid JSONC/);
  rmSync(dir, { recursive: true });
  symlinkSync(join(root, ".vscode"), dir, "junction");
  assert.throws(() => pilot.scan(), /Linked path/);
});
