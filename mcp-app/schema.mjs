import { z } from "zod";

const text = z.string().min(1);
const strings = z.array(text);
const bool = z.boolean();
const fields = shape => z.strictObject(shape).partial();
const url = z.url({ protocol: /^https?$/ }).refine(value => {
  const parsed = new URL(value);
  return !parsed.username && !parsed.password;
}, "Use a URL without credentials.");
const name = text.refine(key => !["__proto__", "prototype", "constructor"].includes(key));
const labels = z.record(name, z.string());
const headers = z.record(name, z.string().regex(/^\$\{[A-Z_][A-Z0-9_]*\}$/, "Use placeholders only, never literal header values."));
const matcher = z.union([
  z.strictObject({ serverName: text.regex(/^[a-zA-Z0-9_./-]+$/) }),
  z.strictObject({ serverUrl: url }),
  z.strictObject({ serverCommand: strings.min(1) }),
]);
const ref = { ref: text.optional(), path: text.optional() };
const sources = [
  z.strictObject({ source: z.literal("github"), repo: text.regex(/^[^/ ]+\/[^/ ]+$/), ...ref }),
  z.strictObject({ source: z.literal("git"), url: text, ...ref }),
  z.strictObject({ source: z.literal("directory"), path: text }),
];
const marketplace = z.union([...sources,
  z.strictObject({ source: z.literal("url"), url, headers: headers.optional() }),
  z.strictObject({ source: z.literal("npm"), package: text }),
  ...["file", "hostPattern", "pathPattern"].map(type =>
    z.strictObject({ source: z.literal(type), [type === "file" ? "path" : type]: text })),
]);
const telemetry = fields({
  enabled: bool, endpoint: url, protocol: z.enum(["http/json", "http/protobuf"]),
  capture: fields({ identity: bool, prompts: bool, responses: bool, toolArguments: bool, toolOutput: bool, policyDetail: bool }),
  captureContent: bool, lockCaptureContent: bool, serviceName: text, resourceAttributes: labels, headers,
  headersProvider: z.union([z.literal(false), z.strictObject({
    path: text, args: strings.optional(), refreshIntervalMs: z.number().int().positive().optional(),
  })]),
}).refine(t => !t.headers || t.endpoint, "Telemetry headers require an endpoint.");
const network = {
  allowOutbound: bool, allowLocalNetwork: bool, proxy: z.strictObject({ url }),
  extraCaCertificates: z.array(text.regex(/^(\/|[a-zA-Z]:[\\/]|\\\\)/)),
};
function sandbox(device) {
  return fields({
    enabled: bool, failIfUnavailable: bool, allowBypass: bool, addCurrentWorkingDirectory: bool,
    sandboxMcpServers: bool, sandboxLspServers: bool, auth: fields({ git: bool, gh: bool }),
    allowDevToolAccess: bool, learningMode: device ? z.enum(["allow", "deny"]) : z.literal("deny"),
    userPolicy: fields({
      filesystem: fields({ readwritePaths: strings, readonlyPaths: strings, deniedPaths: strings }),
      network: fields(device ? { ...network, allowedHosts: strings, blockedHosts: strings } : network),
      seatbelt: fields({ keychainAccess: bool }),
    }),
  });
}

export const tiers = {
  autoTier: ["efficiency", "balance", "intelligence", "unmanaged"],
  fusionTier: ["standard", "high", "max", "unmanaged"],
};
const selectors = z.array(text.regex(/^(Shell|Bash|PowerShell|Read|Edit|Write|Domain)\(.+\)$/));
const categories = z.enum(["skills", "agents", "hooks", "mcp", "extensions"]);
// Client columns follow the order of GitHub's client support table.
export const clients = ["CLI", "VS Code", "Copilot app", "Cloud sandbox", "Cloud Actions", "JetBrains"];
const entries = {
  "permissions.disableBypassPermissionsMode": [z.literal("disable"), "111101", true],
  "permissions.deny": [selectors, "111100", true],
  "permissions.ask": [selectors, "111100", true],
  "permissions.allow": [selectors, "111100", true],
  "permissions.disableAssistedPermissionsMode": [bool, "111100"],
  "permissions.defaultMode": [z.enum(["manual", "assisted", "allow-all"]), "111000"],
  "features.computerUse": [bool, "101000"],
  "features.browserUse": [bool, "111001"],
  model: [text, "111110", true],
  fusionTier: [z.enum(tiers.fusionTier), "111001", true],
  autoTier: [z.enum(tiers.autoTier), "110000", true],
  "communication.support.url": [url, "100000"],
  enabledPlugins: [z.record(text.regex(/^[^@\s]+@[^@\s]+$/), bool), "111011"],
  extraKnownMarketplaces: [z.record(name, z.strictObject({ source: z.union(sources), autoUpdate: bool.optional() })), "111011", true],
  strictKnownMarketplaces: [z.array(marketplace), "111011", true],
  strictPluginOnlyCustomization: [z.union([bool, z.array(categories)]), "??????", true],
  telemetry: [telemetry, "111001"],
  remoteControl: [z.strictObject({
    mode: z.enum(["disabled", "requireSSO", "enabled"]), githubDotComOrganizations: strings.optional(),
  }).refine(r => r.mode !== "requireSSO" || r.githubDotComOrganizations?.length, "SSO requires organizations."), "111000"],
  forceRemoteSettingsRefresh: [bool, "111000"],
  allowedMcpServers: [z.array(matcher), "111101", true],
  deniedMcpServers: [z.array(matcher), "111101", true],
  sandbox: [sandbox(false), "111000", true],
};
export const keys = Object.keys(entries);
export const teamKey = key => Boolean(entries[key]?.[2]) || key === "enabledPlugins";
export const support = (key, client) => ({ "0": "unsupported", "1": "supported", "?": "unlisted" })[entries[key][1][clients.indexOf(client)]];

export function get(object, path) {
  return path.split(".").reduce((value, key) => value?.[key], object);
}

export function set(object, path, value) {
  const parts = path.split(".");
  if (parts.some(key => ["__proto__", "prototype", "constructor"].includes(key))) throw new Error("Invalid setting path.");
  const last = parts.pop();
  const parent = parts.reduce((node, key) => node[key] ??= {}, object);
  parent[last] = value;
}

function schema(scope) {
  const tree = {};
  for (const [key, [type, , override]] of Object.entries(entries)) {
    if (scope === "team" && !teamKey(key)) continue;
    set(tree, key, scope === "enterprise" && override ? z.union([type, z.strictObject({ overridable: type })]) : type);
  }
  if (scope === "device") {
    tree.sandbox = sandbox(true);
    tree.allowManagedHooksOnly = bool;
    tree.allowManagedMcpServersOnly = bool;
  }
  function nested(node) {
    return fields(Object.fromEntries(Object.entries(node).map(([k, v]) => [k, v instanceof z.ZodType ? v : nested(v)])));
  }
  return nested(tree);
}
const schemas = Object.fromEntries(["enterprise", "team", "device", "fragment"].map(scope => [scope, schema(scope)]));
export const catalogue = () => z.toJSONSchema(schemas.fragment);
export function validate(schema, input, label) {
  const result = schema.safeParse(input);
  if (result.success) return result.data;
  const issue = result.error.issues[0];
  throw new Error(`${label} · ${issue.path.join(".") || "root"}: ${issue.message}`);
}
export const policy = (input, scope = "fragment") => validate(schemas[scope], input, scope);

export const events = [
  "agentStop", "errorOccurred", "notification", "permissionRequest", "postToolUse", "postToolUseFailure",
  "preCompact", "preToolUse", "sessionEnd", "sessionStart", "subagentStart", "subagentStop",
  "userPromptSubmitted", "userPromptTransformed",
];
const timeout = z.number().positive().optional();
const common = { timeout, timeoutSec: timeout, matcher: z.string().optional() };
const command = z.strictObject({
  ...common, type: z.literal("command").optional(), bash: text.optional(), powershell: text.optional(),
  command: text.optional(), cwd: text.optional(), env: labels.optional(), exec: text.optional(), args: strings.optional(),
}).refine(h => h.exec ? !(h.command || h.bash || h.powershell) : !h.args && (h.command || h.bash || h.powershell));
const http = z.strictObject({
  ...common, type: z.literal("http"), url: url.refine(s => s.startsWith("https://")),
  headers: headers.optional(), allowedEnvVars: strings.optional(),
});
const prompt = z.strictObject({ type: z.literal("prompt"), prompt: text });
const hooks = fields(Object.fromEntries(events.map(event => [
  event, z.array(z.union(event === "sessionStart" ? [command, http, prompt] : [command, http])).min(1),
])));
export const hookMap = input => validate(hooks, input, "Hook design");
