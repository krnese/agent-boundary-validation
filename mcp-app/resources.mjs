export const kinds = {
  server: ["MCP server", "case-management", ["access", "read", "write"]],
  tool: ["Tool", "send_email", ["execute"]],
  file: ["File or pattern", "**/*.env", ["read", "write", "access"]],
  directory: ["Directory (recursive)", "customer-data", ["access", "read", "write"]],
  endpoint: ["Endpoint origin", "https://example.org", ["connect"]],
  command: ["Command", "git push", ["execute"]],
};

export function resourceRule(kind, input, action, decision) {
  let target = input.trim();
  if (!target || target.length > 256 || /[\x00-\x1f\x7f]/.test(input)) {
    throw new Error("Enter a single resource name of 1–256 characters.");
  }
  if (!kinds[kind]?.[2].includes(action) || !["deny", "approval", "conditional"].includes(decision)) {
    throw new Error("Choose a valid action and decision.");
  }
  if (kind === "tool" && !/^[a-zA-Z0-9_.:-]{1,100}$/.test(target)) {
    throw new Error("Use the exact runtime tool name (letters, digits, dot, colon, dash or underscore; max 100).");
  }
  if (kind === "endpoint") {
    if (!/^https?:\/\/[^/?#@\\\s]+\/?$/i.test(target) || !URL.canParse(target)) {
      throw new Error("Enter an HTTP(S) origin only, without credentials, paths, queries or fragments.");
    }
    target = new URL(target).origin;
  }
  if (kind === "directory" || kind === "file") {
    if (kind === "directory") target = target.replace(/\/(\*\*)?$/, "");
    if (/[:\\]/.test(target) || target.split("/").some(s => !s || s === "." || s === ".." || s.toLowerCase() === ".git")) {
      throw new Error("Use a checkout-relative path with / separators, outside .git.");
    }
    if (kind === "directory") target += "/**";
  }
  let route = "Unsupported locally · administrator review";
  if (kind === "tool" && decision === "deny") route = "Repository hook · exact name across all servers";
  if (kind === "command" && target === "git push" && decision === "approval") route = "Managed settings · Git pushes including arguments";
  if (kind === "server") route = decision === "deny" && action === "access"
    ? "CLI settings · disable named MCP server" : "Application owner · service authorization required";
  if (kind === "endpoint") route = decision === "deny"
    ? "CLI settings · URL denial, not network isolation" : "Network administrator · destination policy required";
  if (["file", "directory", "command"].includes(kind) && decision !== "conditional" ||
      kind === "endpoint" && decision === "approval") route = "Managed permission candidate · administrator review";
  return { kind, target, action, decision, route, status: "unverified" };
}

export function managedRules(resources) {
  const deny = [];
  const ask = [];
  const servers = [];
  for (const { kind, action, decision, target } of resources) {
    if (decision === "conditional") continue;
    const rules = decision === "deny" ? deny : ask;
    if (kind === "file" || kind === "directory") {
      if (action !== "write") rules.push(`Read(/${target})`);
      if (action !== "read") rules.push(`Edit(/${target})`);
    }
    if (kind === "command") {
      rules.push(`Shell(${target})`);
      if (target === "git push") rules.push("Shell(git push *)");
    }
    if (kind === "endpoint") rules.push(`Domain(${target})`);
    if (kind === "server" && action === "access" && decision === "deny" && /^[a-zA-Z0-9_./-]+$/.test(target)) {
      servers.push({ serverName: target });
    }
  }
  return {
    ...(ask.length || deny.length ? { permissions: { ...(ask.length && { ask }), ...(deny.length && { deny }) } } : {}),
    ...(servers.length ? { deniedMcpServers: servers } : {}),
  };
}

export function cliSettings(rules) {
  const settings = {};
  for (const { kind, target, action, decision } of rules) {
    if (decision !== "deny") continue;
    if (kind === "server" && action === "access") (settings.disabledMcpServers ??= []).push(target);
    if (kind === "endpoint") (settings.deniedUrls ??= []).push(target);
  }
  return settings;
}

export function withResources(intent, rules) {
  const extra = new Set(intent.extra);
  let approval = intent.approval;
  for (const rule of rules) {
    if (rule.kind === "tool" && rule.decision === "deny") extra.add(rule.target);
    if (rule.kind === "command" && rule.target === "git push" && rule.decision === "approval") {
      if (intent.review || intent.groups.includes("shell")) throw new Error("Git push approval conflicts with shell denial. Remove the approval request or use a different profile.");
      approval = true;
    }
  }
  if (extra.size > 32) throw new Error("Use at most 32 additional exact tool names.");
  return { ...intent, approval, extra: [...extra] };
}
