import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { fileURLToPath } from "node:url";
import { registerAppResource, registerAppTool, RESOURCE_MIME_TYPE } from "@modelcontextprotocol/ext-apps/server";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { build } from "esbuild";
import { z } from "zod";
import { manager, options, personalInventory } from "./manager.mjs";
import { launchOptions } from "./targets.mjs";
import { buildPlan, defaultsFor, workloads } from "./catalogue.mjs";
import { resourceRule, withResources } from "./resources.mjs";
import { settingsManager, settingsSchema } from "./settings.mjs";

const { roots, writable, userSettings } = launchOptions(process.argv.slice(2));
if (userSettings && process.env.COPILOT_HOME) throw new Error("Custom COPILOT_HOME: omit --enable-user-settings and review user settings separately.");
const repoSettings = roots.map(root => settingsManager(root, "repository", writable));
const personalSettings = userSettings ? settingsManager(homedir(), "user", true) : undefined;
const pilots = roots.map(target => manager(target, writable));
const workspace = z.number().int().min(0).max(roots.length - 1).default(0);
function inventory(index, state = pilots[index].scan()) {
  return { ...state, roots, workspace: index, userSettings,
    settingsUndo: { repository: repoSettings[index].undoId, user: personalSettings?.undoId } };
}
const server = new McpServer({ name: "agent-boundary-manager", version: "0.8.0" });
const resourceUri = "ui://agent-boundary/composition.html";
const bundle = await build({
  entryPoints: [fileURLToPath(new URL("./view.mjs", import.meta.url))],
  bundle: true, write: false, minify: true, platform: "browser", format: "iife",
});
const html = readFileSync(new URL("./view.html", import.meta.url), "utf8")
  .replace("/* bundle */", () => bundle.outputFiles[0].text.replaceAll("</script", "<\\/script"));
registerAppResource(server, "Boundary Manager", resourceUri, {}, async () => ({
  contents: [{ uri: resourceUri, mimeType: RESOURCE_MIME_TYPE, text: html }],
}));

registerAppTool(server, "open_boundary_manager", {
  description: "Configure Copilot in this session. For a configuration request set reviewNow=true with a workload and optional explicitly requested rules. This prepares a validated proposal for human approval in the app, never writes. Omit reviewNow for guided discovery. Never infer resource names or bypass the approval screen.",
  inputSchema: {
    workload: z.enum(Object.keys(workloads)).optional(), reviewNow: z.boolean().optional(),
    rules: z.array(z.object({
      kind: z.enum(["tool", "server", "endpoint", "command", "file", "directory"]),
      target: z.string().max(256), action: z.enum(["access", "read", "write", "execute", "connect"]),
      decision: z.enum(["deny", "approval", "conditional"]),
    }).strict()).max(32).optional(),
  }, annotations: { readOnlyHint: true, openWorldHint: false },
  _meta: { ui: { resourceUri } },
}, async ({ workload, reviewNow, rules = [] }) => {
  const resources = rules.map(r => resourceRule(r.kind, r.target, r.action, r.decision));
  if (new Set(resources.map(r => JSON.stringify([r.kind, r.target, r.action]))).size !== resources.length) {
    throw new Error("Supply one decision per target and action.");
  }
  workload ??= (reviewNow || resources.length) ? "custom" : undefined;
  const state = inventory(0);
  const count = state.sources.reduce((n, source) => n + source.servers.length, 0);
  const summary = workload ? buildPlan(withResources(defaultsFor(workload), resources), []).gaps.map(g => `${g.owner}: ${g.purpose}`).join("\n") : "";
  return {
    content: [{ type: "text", text: `Boundary Manager: ${count} project MCP declarations, ${state.hooks.length} hook files, ${resources.length} requested rules. ${writable ? "Confirm changes in the app." : "Preview only: restart with --enable-writes to apply."} Enforcement unverified. No changes made.\n${summary}`.trim() }],
    _meta: { inventory: state, workload, resources, reviewNow: Boolean(reviewNow) && roots.length === 1 },
  };
});

server.registerTool("check_boundary_status", {
  description: "Recheck Boundary Manager additions from this server session against approved bytes and rerun synthetic hook checks. Returns counts and status only, not live enforcement. Workspace index is zero-based.",
  inputSchema: { workspace }, annotations: { readOnlyHint: true, openWorldHint: false },
}, async ({ workspace }) => {
  const hooks = pilots[workspace].verify();
  const summary = [
    `Checkout ${workspace + 1} of ${roots.length}. Hooks: ${hooks.status}.`,
    `Synthetic checks passed: ${hooks.checks ?? 0}. Repository CLI settings: ${repoSettings[workspace].verify()}.`,
    `User settings: ${personalSettings?.verify() ?? "not enabled"}. Live enforcement unverified.`,
  ];
  return { content: [{ type: "text", text: summary.join(" ") }] };
});

function appTool(name, description, inputSchema, run, readOnly = true) {
  registerAppTool(server, name, {
    description, inputSchema, annotations: { readOnlyHint: readOnly, openWorldHint: false },
    _meta: { ui: { resourceUri, visibility: ["app"] } },
  }, async input => ({
    content: [{ type: "text", text: "Local boundary manager operation completed." }],
    structuredContent: run(input),
  }));
}
appTool("refresh_inventory", "Refresh a configured checkout.", { workspace }, input => inventory(input.workspace));
const settingsTarget = { workspace, scope: userSettings ? z.enum(["repository", "user"]) : z.literal("repository") };
function settingsFor({ workspace, scope }) {
  return scope === "user" ? personalSettings : repoSettings[workspace];
}
appTool("preview_settings", "Review restrictive CLI settings without overwriting existing files.",
  { ...settingsTarget, settings: settingsSchema }, input => settingsFor(input).preview(input.settings));
registerAppTool(server, "browse_checkout", {
  description: "Show one folder's file and directory names in the checkout picker.",
  inputSchema: { workspace, folder: z.string().max(1024), consent: z.literal(true) },
  annotations: { readOnlyHint: true, openWorldHint: false },
  _meta: { ui: { resourceUri, visibility: ["app"] } },
}, async ({ workspace, folder }) => ({
  content: [{ type: "text", text: "Checkout picker refreshed." }],
  _meta: pilots[workspace].browse(folder),
}));
registerAppTool(server, "inspect_user_declarations", {
  description: "Read MCP declaration names and transports from the default user configurations on request.",
  inputSchema: { consent: z.literal(true) },
  annotations: { readOnlyHint: true, openWorldHint: false },
  _meta: { ui: { resourceUri, visibility: ["app"] } },
}, async () => ({
  content: [{ type: "text", text: "User declaration scan complete." }],
  _meta: { sources: personalInventory() },
}));
appTool("preview_pilot", "Compare candidate files and run synthetic checks.", options.extend({ workspace, compareExisting: z.boolean().default(false) }),
  ({ workspace, compareExisting, ...intent }) => pilots[workspace].preview(intent, compareExisting));
if (writable) {
  const confirmation = { workspace, id: z.string().uuid(), confirmed: z.literal(true) };
  for (const action of ["apply", "undo"]) {
    appTool(`${action}_pilot`, `${action} the confirmed repository pilot.`, confirmation,
      ({ workspace, id }) => inventory(workspace, pilots[workspace][action](id)), false);
    appTool(`${action}_settings`, `${action} separately confirmed CLI restrictions.`,
      { ...settingsTarget, ...confirmation, userConsent: z.boolean() }, input => {
        if (input.scope === "user" && !input.userConsent) throw new Error("Separate user-wide consent required.");
        return settingsFor(input)[action](input.id);
      }, false);
  }
}
await server.connect(new StdioServerTransport());
