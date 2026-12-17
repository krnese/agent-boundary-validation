import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { manager, personalInventory } from "./manager.mjs";
import { buildPlan, defaultsFor } from "./catalogue.mjs";
import { cliSettings, managedRules, resourceRule, withResources } from "./resources.mjs";
import { compose, design } from "./policy.mjs";
import { hookMap, policy } from "./schema.mjs";
import { settingsManager } from "./settings.mjs";
import { archive, comparePolicy, deploymentFiles, teamSlug } from "./deployment.mjs";
import { unzipSync, strFromU8 } from "fflate";

const custom = { review: false, groups: ["edit"], extra: ["demo-update"] };
const review = { review: true, groups: [], extra: [] };

test("fragments preserve nested restrictions, intersect grants and reject conflicts", () => {
  const preset = buildPlan(defaultsFor("support"), []).managed;
  const restrictions = managedRules([
    resourceRule("file", "**/*.env", "read", "deny"),
    resourceRule("directory", "reports", "write", "approval"),
    resourceRule("tool", "demo", "execute", "conditional"),
  ]);
  const result = compose(preset, restrictions, {
    permissions: { allow: ["Read(/public/**)"], deny: ["Shell(deploy)"] },
    sandbox: { userPolicy: { filesystem: { deniedPaths: ["private"] } } },
  }, { permissions: { allow: ["Read(/other)"] } });
  assert.deepEqual(result.permissions.deny, ["Read(/**/*.env)", "Shell(deploy)"]);
  assert.deepEqual(result.permissions.ask, ["Edit(/reports/**)"]);
  assert.deepEqual(result.permissions.allow, []);
  assert.equal(result.sandbox.userPolicy.network.allowLocalNetwork, false);
  assert.deepEqual(result.sandbox.userPolicy.filesystem.deniedPaths, ["private"]);
  assert.throws(() => compose(preset, { sandbox: { allowBypass: true } }), /Conflicting/);
  assert.throws(() => compose({ sandbox: { typo: true } }), /sandbox/);
});

test("overlapping teams combine before enterprise restrictions and overridable defaults", () => {
  const common = "Shell(git push *)";
  const result = design({}, {
    enterprise: { permissions: { ask: ["Shell(publish)"], allow: ["Read(/one)", "Read(/two)"] }, model: { overridable: "auto" } },
    teams: {
      first: { permissions: { ask: [common, "Shell(test)"], allow: ["Read(/one)"] }, model: "fusion" },
      second: { permissions: { ask: [common], allow: ["Read(/two)", "Read(/three)"] } },
    },
  });
  assert.deepEqual(result.preview.effective.permissions.ask, ["Shell(publish)", common]);
  assert.deepEqual(result.preview.effective.permissions.allow, ["Read(/one)", "Read(/two)"]);
  assert.equal(result.preview.effective.model, "fusion");
  assert.ok(result.preview.trace.some(item => item.source.includes("overridden")));
  assert.ok(result.preview.warnings.some(w => w.includes("overlap")));
  assert.throws(() => design({}, { teams: { pilot: { telemetry: { enabled: true } } } }), /team/);
});

test("device settings and unsupported client combinations stay separate and unverified", () => {
  const result = design({ features: { computerUse: false } }, {
    device: { allowManagedHooksOnly: true, sandbox: { userPolicy: { network: { blockedHosts: ["example.invalid"] } } } },
  }, "", "VS Code");
  assert.equal(result.preview.effective.features, undefined);
  assert.ok(result.preview.warnings.some(w => w.includes("unsupported")));
  assert.ok(result.preview.warnings.some(w => w.includes("hook")));
  assert.throws(() => policy(result.device), /fragment/);
  assert.throws(() => policy({ remoteControl: { mode: "requireSSO" } }), /SSO/);
  assert.throws(() => policy({ allowedMcpServers: [{ serverName: "one", serverCommand: ["two"] }] }), /allowedMcpServers/);
  assert.throws(() => policy({ telemetry: { headers: { Authorization: "not-a-placeholder" } } }), /headers/);
  assert.throws(() => policy({ permissions: { defaultMode: "invalid" } }), /defaultMode/);
});

test("package routes pilot, additional team, device and ordered lifecycle designs separately", () => {
  const hooks = { sessionStart: [{ type: "prompt", prompt: "Review the plan" }, { exec: "example-check" }],
    postToolUse: [{ type: "http", url: "https://example.invalid/hook" }] };
  const composition = design(buildPlan(defaultsFor("support"), []).managed, {
    hooks, device: { allowManagedMcpServersOnly: true }, teams: { ops: { permissions: { deny: ["Shell(deploy)"] } } },
    enterprise: { model: "simulation-only" },
  }, "pilot");
  const files = deploymentFiles({ composition, team: "pilot", resources: [], report: { gaps: [] } });
  assert.deepEqual(JSON.parse(files["review-only/hook-design.json"]).hooks, hooks);
  assert.ok(!Object.keys(files).some(path => path.startsWith("repository/")));
  assert.deepEqual(JSON.parse(files["administrator/copilot/team-mappings.json"]), {
    "boundary-pilot.json": ["pilot"], "team-ops.json": ["ops"],
  });
  assert.ok(JSON.parse(files["administrator/managed-settings.json"]).telemetry);
  assert.equal(JSON.parse(files["administrator/copilot/teams/boundary-pilot.json"]).telemetry, undefined);
  assert.deepEqual(JSON.parse(files["administrator/device-review.json"]), { allowManagedMcpServersOnly: true });
  assert.doesNotMatch(JSON.stringify(files), /simulation-only/);
  assert.throws(() => hookMap({ preToolUse: [hooks.sessionStart[0]] }), /preToolUse/);
  assert.throws(() => hookMap({ sessionEnd: [{ exec: "check", bash: "other" }] }), /sessionEnd/);
  assert.throws(() => hookMap({ madeUp: [] }), /Hook design/);
});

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

async function connect(t, root, write = false, others = [], userSettings = false) {
  const client = new Client({ name: "smoke", version: "1" });
  const args = [fileURLToPath(new URL("./server.mjs", import.meta.url)), "--target", root];
  for (const path of others) args.push("--target", path);
  if (write) args.push("--enable-writes");
  if (userSettings) args.push("--enable-user-settings");
  await client.connect(new StdioClientTransport({ command: process.execPath, args, env: { HOME: root, USERPROFILE: root } }));
  t.after(() => client.close());
  return client;
}

test("stdio serves a self-contained app with no default write tools and no raw config", async t => {
  const { root } = fixture(t);
  const client = await connect(t, root);
  const { tools } = await client.listTools();
  assert.deepEqual(tools.map(tool => tool.name).sort(), ["browse_checkout", "check_boundary_status", "inspect_user_declarations", "open_boundary_manager", "preview_pilot", "preview_settings", "refresh_inventory"]);
  const result = await client.callTool({ name: "open_boundary_manager", arguments: {} });
  assert.doesNotMatch(JSON.stringify(result), /private-fixture/);
  assert.equal(result._meta.inventory.sources[0].servers[0].name, "sample");
  const uri = tools.find(tool => tool.name === "open_boundary_manager")._meta.ui.resourceUri;
  const { contents } = await client.readResource({ uri });
  assert.match(contents[0].mimeType, /text\/html;profile=mcp-app/);
  assert.match(contents[0].text, /Review and validate/);
  assert.doesNotMatch(contents[0].text, /\/\* bundle \*\/|<script src=/);
});

test("chat prepares a read-only review; only confirmed restrictive settings can be installed", async t => {
  const { root } = fixture(t);
  const client = await connect(t, root, true);
  const call = (name, args) => client.callTool({ name, arguments: args });
  const rules = [
    { kind: "server", target: "sample", action: "access", decision: "deny" },
    { kind: "endpoint", target: "https://example.invalid/", action: "connect", decision: "deny" },
    { kind: "server", target: "other", action: "read", decision: "deny" },
  ];
  const opened = await call("open_boundary_manager", { workload: "support", reviewNow: true, rules });
  assert.equal(opened._meta.reviewNow, true);
  const settings = cliSettings(opened._meta.resources);
  assert.deepEqual(settings, { disabledMcpServers: ["sample"], deniedUrls: ["https://example.invalid"] });
  assert.doesNotMatch(JSON.stringify(opened.content), /example\.invalid/);
  const scope = "repository";
  assert.ok((await call("preview_settings", { scope: "user", settings })).isError);
  assert.ok((await call("preview_settings", { scope, settings: { ...settings, disableAllHooks: true } })).isError);
  const { path, id } = (await call("preview_settings", { scope, settings })).structuredContent;
  assert.equal(path, join(root, ".github/copilot/settings.json"));
  const approval = { id, scope, confirmed: true, userConsent: false };
  assert.ok((await call("apply_settings", { ...approval, confirmed: false })).isError);
  assert.equal(existsSync(path), false);
  const installed = (await call("apply_settings", approval)).structuredContent;
  assert.deepEqual(JSON.parse(readFileSync(path, "utf8")), settings);
  assert.ok((await call("apply_settings", approval)).isError);
  await call("undo_settings", { ...approval, id: installed.undo });
  assert.equal(existsSync(path), false);
});

test("user settings require their own authorization and preserve edits", async t => {
  const { root } = fixture(t);
  const client = await connect(t, root, true, [], true);
  const call = (name, args) => client.callTool({ name, arguments: args });
  const scope = "user";
  const { path, id } = (await call("preview_settings", { scope, settings: { disabledMcpServers: ["example"] } })).structuredContent;
  assert.equal(path, join(root, ".copilot/settings.json"));
  const approval = { id, scope, confirmed: true, userConsent: true };
  assert.ok((await call("apply_settings", { ...approval, userConsent: false })).isError);
  assert.equal(existsSync(path), false);
  const installed = (await call("apply_settings", approval)).structuredContent;
  writeFileSync(path, '{"other":true}');
  assert.ok((await call("undo_settings", { ...approval, id: installed.undo })).isError);
  assert.equal(readFileSync(path, "utf8"), '{"other":true}');
});

test("settings refuse stale targets, preexisting content and directory links", t => {
  const { root } = fixture(t);
  const dir = join(root, ".github/copilot");
  const settings = settingsManager(root, "repository", true);
  const input = { deniedUrls: ["https://example.invalid"] };
  const pending = settings.preview(input);
  mkdirSync(dir);
  writeFileSync(pending.path, '{"existing":true}');
  assert.throws(() => settings.apply(pending.id), /occupied/);
  assert.equal(settings.preview(input).disposition, "blocked");
  assert.equal(readFileSync(pending.path, "utf8"), '{"existing":true}');
  rmSync(dir, { recursive: true });
  symlinkSync(join(root, ".vscode"), dir, "junction");
  assert.throws(() => settings.preview(input), /regular directories/);
});

test("deployment package preserves tested bytes and separates team, validation, rollback and evidence", t => {
  const { root } = fixture(t);
  const plan = manager(root, false).preview(custom);
  const proposal = buildPlan(custom, []);
  const report = { gaps: proposal.gaps, managedProposal: proposal.managed, proposalSha256: plan.digest,
    applied: false, installation: "preview", rollback: "Review additions" };
  const args = { report, plan, resources: [], team: "example-review" };
  const zip = unzipSync(Buffer.from(archive(deploymentFiles(args)), "base64"));
  const read = name => JSON.parse(strFromU8(zip[name]));
  for (const [name, text] of Object.entries(plan.files)) {
    assert.equal(strFromU8(zip[`repository/.github/hooks/${name}`]), text);
  }
  assert.deepEqual(read("administrator/copilot/team-mappings.json"), { "boundary-pilot.json": ["example-review"] });
  assert.deepEqual(read("administrator/copilot/teams/boundary-pilot.json"), proposal.managed);
  assert.deepEqual(read("validation-plan.json").syntheticDecisions, plan.checks);
  assert.equal(read("evidence.json").proposalSha256, plan.digest);
  assert.deepEqual(read("rollback.json").additions, []);
  const handoff = deploymentFiles({ ...args, team: "", plan: undefined, report: { ...report, proposalSha256: null } });
  assert.ok(!Object.keys(handoff).some(name => name.includes("copilot/") || name.startsWith("repository/")));
  assert.deepEqual(JSON.parse(handoff["administrator/managed-settings.json"]), proposal.managed);
  assert.throws(() => teamSlug("../team"), /slug/);
});

test("policy comparison flags conflicts without merging or disclosing supplied values", () => {
  const candidate = { sandbox: { enabled: true, allowBypass: false }, permissions: { ask: ["Shell(git push)"] } };
  const result = comparePolicy(candidate, '{"sandbox":{"enabled":true},"permissions":{"ask":["private-fixture"]}}');
  assert.deepEqual(result, { matching: ["sandbox.enabled"], missing: ["sandbox.allowBypass"], conflicts: ["permissions.ask"] });
  assert.equal(comparePolicy(candidate, ""), null);
  assert.throws(() => comparePolicy(candidate, "{"), /Invalid comparison/);
  assert.throws(() => comparePolicy(candidate, "[]"), /policy object/);
});

test("comparison distinguishes identical and partial hook pairs without authorizing replacement or undo", t => {
  const { root, dir } = fixture(t);
  const pilot = manager(root, true);
  const initial = pilot.preview(custom);
  assert.equal(initial.disposition, "create");
  pilot.apply(initial.id);
  const fresh = manager(root, true);
  const existing = fresh.preview(custom, true);
  assert.equal(existing.disposition, "identical");
  assert.equal(existing.id, undefined);
  assert.equal(fresh.scan().undo, undefined);
  assert.equal(fresh.preview(review, true).disposition, "blocked");
  rmSync(join(dir, "boundary-pilot.json"));
  const partial = fresh.preview(custom, true);
  assert.equal(partial.disposition, "blocked");
  assert.throws(() => fresh.apply(initial.id), /stale/);
  assert.equal(readFileSync(join(dir, "boundary-pilot.mjs"), "utf8"), initial.files["boundary-pilot.mjs"]);
});

test("checkout picker requires consent, excludes links and git, and lists names only", async t => {
  const { root } = fixture(t);
  symlinkSync(join(root, ".vscode"), join(root, "linked"), "junction");
  writeFileSync(join(root, ".mcp.json"), JSON.stringify({ mcpServers: {
    demo: { tools: ["*", "demo.read", { key: "private-fixture" }], command: "private-fixture" },
  } }));
  const client = await connect(t, root);
  const opened = await client.callTool({ name: "open_boundary_manager", arguments: {} });
  assert.deepEqual(opened._meta.inventory.sources[0].servers[0].tools, ["demo.read"]);
  assert.doesNotMatch(JSON.stringify(opened), /private-fixture/);
  const browse = (folder, consent = true) => client.callTool({ name: "browse_checkout", arguments: { folder, consent } });
  assert.ok((await browse("", false)).isError);
  const result = await browse("");
  assert.ok(result._meta.entries.some(e => e.name === ".vscode" && e.directory));
  assert.doesNotMatch(JSON.stringify(result._meta.entries.map(e => e.name)), /"(\.git|linked)"/);
  const nested = await browse(".vscode");
  assert.deepEqual(nested._meta.entries, [{ name: "mcp.json", directory: false }]);
  assert.doesNotMatch(JSON.stringify(nested.content), /mcp\.json/);
  assert.doesNotMatch(JSON.stringify(nested), /private-fixture/);
  for (const invalid of ["../", ".git", "linked", ".vscode/..", "/tmp", "C:\\temp"]) {
    assert.ok((await browse(invalid)).isError);
  }
});

test("only exact denials reach the hook; other requests never grant or silently change access", t => {
  const { root } = fixture(t);
  const rules = [
    resourceRule("server", "demo", "read", "conditional"),
    resourceRule("directory", "records/", "access", "deny"),
    resourceRule("file", "**/*.env", "read", "deny"),
    resourceRule("endpoint", "https://example.org", "connect", "approval"),
    resourceRule("command", "git push", "execute", "approval"),
    resourceRule("tool", "demo.send", "execute", "approval"),
  ];
  assert.equal(rules[1].target, "records/**");
  assert.ok(rules.every(r => r.status === "unverified"));
  assert.throws(() => withResources(review, rules), /conflicts/);
  const base = defaultsFor("custom");
  const proposal = buildPlan(withResources(base, rules), []);
  assert.ok(proposal.managed.permissions.ask.includes("Shell(git push)"));
  assert.equal(proposal.repository, false);
  rules.push(resourceRule("tool", "demo.write", "execute", "deny"));
  const { groups, extra } = withResources(base, rules);
  const preview = manager(root, false).preview({ groups, extra, review: false });
  assert.ok(preview.checks.some(c => c.tool === "demo.write" && c.outcome === "deny"));
  assert.doesNotMatch(JSON.stringify(preview.files), /demo\.send|records|example\.org/);
  assert.throws(() => resourceRule("file", "../private", "read", "deny"), /relative/);
  assert.throws(() => resourceRule("tool", "*", "execute", "deny"), /exact/);
  assert.throws(() => resourceRule("endpoint", "https://example.org/?id=1", "connect", "deny"), /origin/);
});

test("installer encodes only selected roots and leaves writes off by default", t => {
  const { root } = fixture(t);
  const other = join(root, "sample & demo");
  mkdirSync(join(other, ".git"), { recursive: true });
  const installer = fileURLToPath(new URL("./setup.mjs", import.meta.url));
  function link(...args) {
    const output = execFileSync(process.execPath, [installer, "--print", ...args], { cwd: root, encoding: "utf8" });
    return JSON.parse(decodeURIComponent(new URL(output.trim()).search.slice(1)));
  }
  assert.deepEqual(link().args.slice(1), ["--target", root]);
  assert.deepEqual(link("--target", ".", "--target", other, "--enable-writes").args.slice(1),
    ["--target", root, "--target", other, "--enable-writes"]);
});

test("workload suggestion stays read-only and preview approval is bound to one configured workspace", async t => {
  const first = fixture(t);
  const second = fixture(t);
  const client = await connect(t, first.root, true, [second.root]);
  const call = (name, args) => client.callTool({ name, arguments: args });
  const opened = await call("open_boundary_manager", { workload: "support" });
  assert.equal(opened._meta.workload, "support");
  assert.match(opened.content[0].text, /Application owner/);
  assert.equal((await call("refresh_inventory", { workspace: 2 })).isError, true);
  const chosen = await call("refresh_inventory", { workspace: 1 });
  assert.equal(chosen.structuredContent.root, second.root);
  const result = await call("preview_pilot", { ...custom, workspace: 1 });
  const approval = { id: result.structuredContent.id, confirmed: true };
  assert.equal((await call("apply_pilot", { ...approval, workspace: 0 })).isError, true);
  assert.equal((await call("apply_pilot", { ...approval, workspace: 1 })).structuredContent.occupied, true);
  assert.equal(existsSync(join(first.dir, "boundary-pilot.json")), false);
  assert.ok(existsSync(join(second.dir, "boundary-pilot.json")));
});

test("presets select different local restrictions and owner checks without changing other presets", () => {
  const support = defaultsFor("support");
  assert.ok(support.groups.includes("shell"));
  assert.ok(buildPlan(support, []).gaps.some(g => g.id === "retention"));
  assert.ok(buildPlan(defaultsFor("development"), []).managed.permissions.ask);
  assert.ok(buildPlan(defaultsFor("infrastructure"), []).managed.telemetry);
  support.groups.length = 0;
  assert.ok(buildPlan(defaultsFor("support"), []).repository);
  assert.equal(buildPlan(defaultsFor("custom"), []).repository, false);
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
  for (const tool of tools.filter(item => !["open_boundary_manager", "check_boundary_status"].includes(item.name))) {
    assert.deepEqual(tool._meta.ui.visibility, ["app"]);
  }
  const call = (name, args) => client.callTool({ name, arguments: args });
  const { id, checks, files } = (await call("preview_pilot", custom)).structuredContent;
  assert.equal(checks.find(c => c.tool === "demo-update").outcome, "deny");
  assert.equal(checks.find(c => c.tool === "bash").outcome, "defer");
  assert.equal((await call("apply_pilot", { id, confirmed: false })).isError, true);
  assert.equal(existsSync(join(dir, "boundary-pilot.json")), false);
  const applied = (await call("apply_pilot", { id, confirmed: true })).structuredContent;
  assert.equal(applied.verifiedChecks, checks.length);
  const status = await call("check_boundary_status", {});
  assert.match(status.content[0].text, /matches approved files/);
  assert.doesNotMatch(JSON.stringify(status), /private-fixture|demo-update|boundary-app-/);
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
  assert.deepEqual(pilot.verify(), { status: "changed or missing" });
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
