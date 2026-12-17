import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { registerAppResource, registerAppTool, RESOURCE_MIME_TYPE } from "@modelcontextprotocol/ext-apps/server";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { build } from "esbuild";
import { z } from "zod";
import { manager, options, personalInventory } from "./manager.mjs";

const [flag, target, mode, ...rest] = process.argv.slice(2);
if (flag !== "--target" || !target || (mode && mode !== "--enable-writes") || rest.length) {
  throw new Error("Usage: node server.mjs --target ABSOLUTE_REPO_PATH [--enable-writes]");
}
const writable = mode === "--enable-writes";
const pilot = manager(target, writable);
const server = new McpServer({ name: "agent-boundary-manager", version: "0.2.0" });
const resourceUri = "ui://agent-boundary/guided.html";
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
  description: "Open the local review pilot. Inspect configuration and preview repository hook additions. Does not change files.",
  inputSchema: {}, annotations: { readOnlyHint: true, openWorldHint: false },
  _meta: { ui: { resourceUri } },
}, async () => {
  const state = pilot.scan();
  const count = state.sources.reduce((n, source) => n + source.servers.length, 0);
  return {
    content: [{ type: "text", text: `Boundary Manager: ${count} project MCP declarations, ${state.hooks.length} hook files. Effective enforcement unverified. Use an MCP Apps host for the local UI.` }],
    _meta: { inventory: state },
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
appTool("refresh_inventory", "Refresh local configuration metadata.", {}, pilot.scan);
registerAppTool(server, "inspect_user_declarations", {
  description: "Read MCP declaration names and transports from the default user configurations on request.",
  inputSchema: { consent: z.literal(true) },
  annotations: { readOnlyHint: true, openWorldHint: false },
  _meta: { ui: { resourceUri, visibility: ["app"] } },
}, async () => ({
  content: [{ type: "text", text: "User declaration scan complete." }],
  _meta: { sources: personalInventory() },
}));
appTool("preview_pilot", "Preview new files and run synthetic checks.", options, pilot.preview);
if (writable) {
  const confirmation = { id: z.string().uuid(), confirmed: z.literal(true) };
  appTool("apply_pilot", "Create both previewed pilot files after confirmation.", confirmation, ({ id }) => pilot.apply(id), false);
  appTool("undo_pilot", "Remove this session's unchanged pilot files after confirmation.", confirmation, ({ id }) => pilot.undo(id), false);
}
await server.connect(new StdioServerTransport());
