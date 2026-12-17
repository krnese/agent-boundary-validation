import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { registerAppResource, registerAppTool, RESOURCE_MIME_TYPE } from "@modelcontextprotocol/ext-apps/server";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { build } from "esbuild";
import { z } from "zod";
import { manager, options, personalInventory } from "./manager.mjs";
import { launchOptions } from "./targets.mjs";
import { buildPlan, defaultsFor, workloads } from "./catalogue.mjs";

const { roots, writable } = launchOptions(process.argv.slice(2));
const pilots = roots.map(target => manager(target, writable));
const workspace = z.number().int().min(0).max(roots.length - 1).default(0);
function inventory(index) {
  return { ...pilots[index].scan(), roots, workspace: index };
}
const server = new McpServer({ name: "agent-boundary-manager", version: "0.6.0" });
const resourceUri = "ui://agent-boundary/deployment.html";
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
  description: "Open Boundary Manager for Copilot hardening. Optionally suggest a workload from the user's request: support, development, infrastructure or custom. Only proposes changes; the person chooses the checkout and approves in the app.",
  inputSchema: { workload: z.enum(Object.keys(workloads)).optional() }, annotations: { readOnlyHint: true, openWorldHint: false },
  _meta: { ui: { resourceUri } },
}, async ({ workload }) => {
  const state = inventory(0);
  const count = state.sources.reduce((n, source) => n + source.servers.length, 0);
  const summary = workload ? buildPlan(defaultsFor(workload), []).gaps.map(g => `${g.owner}: ${g.purpose}`).join("\n") : "";
  return {
    content: [{ type: "text", text: `Boundary Manager: ${count} project MCP declarations, ${state.hooks.length} hook files in the initial checkout. Enforcement unverified. No changes made.\n${summary}`.trim() }],
    _meta: { inventory: state, workload },
  };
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
      ({ workspace, id }) => ({ ...pilots[workspace][action](id), workspace, roots }), false);
  }
}
await server.connect(new StdioServerTransport());
