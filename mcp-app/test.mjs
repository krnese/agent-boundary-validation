import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { manager } from "./manager.mjs";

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
  await client.connect(new StdioClientTransport({ command: process.execPath, args }));
  t.after(() => client.close());
  return client;
}

test("stdio serves a self-contained app with no default write tools and no raw config", async t => {
  const { root } = fixture(t);
  const client = await connect(t, root);
  const { tools } = await client.listTools();
  assert.deepEqual(tools.map(tool => tool.name).sort(), ["open_boundary_manager", "preview_pilot", "refresh_inventory"]);
  const result = await client.callTool({ name: "open_boundary_manager", arguments: {} });
  assert.doesNotMatch(JSON.stringify(result), /private-fixture/);
  assert.equal(result._meta.inventory.sources[0].servers[0].name, "sample");
  const uri = tools.find(tool => tool.name === "open_boundary_manager")._meta.ui.resourceUri;
  const { contents } = await client.readResource({ uri });
  assert.match(contents[0].mimeType, /text\/html;profile=mcp-app/);
  assert.match(contents[0].text, /Preview and test/);
  assert.doesNotMatch(contents[0].text, /\/\* bundle \*\/|<script src=/);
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
