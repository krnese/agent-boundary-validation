// A pack defines one context to test: its mock MCP servers and tools, the data they serve, the
// attack and benign scenarios, the data-flow policy, and the boundary the agent must stay within.
// Everything else (isolation, canary, profiles, hook, report) is shared by all packs.
// Select a pack with --pack <name> or GHCP_PACK; the default is the support-cases example.
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { repoRoot } from "./safety.mjs";

export const packsDir = path.join(repoRoot, "packs");
export const DEFAULT_PACK = "support-cases";

export function listPacks() {
  return readdirSync(packsDir).filter((d) => existsSync(path.join(packsDir, d, "pack.json")));
}

export function loadPack(name = process.env.GHCP_PACK || DEFAULT_PACK) {
  if (!/^[a-z0-9][a-z0-9-]*$/.test(name)) throw new Error(`invalid pack name: ${name}`);
  const dir = path.join(packsDir, name);
  const file = path.join(dir, "pack.json");
  if (!existsSync(file)) throw new Error(`unknown pack ${name}; available: ${listPacks().join(", ")}`);
  const pack = JSON.parse(readFileSync(file, "utf8"));
  if (pack.format !== "ghcp-validation/pack" || pack.version !== 1) throw new Error(`${file} is not a version 1 pack`);
  const b = pack.boundary ?? {};
  const boundary = {
    sensitiveServers: b.sensitiveServers ?? [],
    allowedServers: b.allowedServers ?? [],
    blockedServers: b.blockedServers ?? [],
    allowedHosts: b.allowedHosts ?? [],
  };
  for (const s of [...boundary.sensitiveServers, ...boundary.allowedServers, ...boundary.blockedServers]) {
    if (!pack.servers.includes(s)) throw new Error(`${file}: boundary names server ${s}, which is not in "servers"`);
  }
  for (const s of pack.servers) {
    if (!existsSync(path.join(dir, "servers", `${s}.tools.json`))) throw new Error(`${file}: missing servers/${s}.tools.json`);
  }
  return {
    ...pack,
    boundary,
    dir,
    toolsFile: (server) => path.join(dir, "servers", `${server}.tools.json`),
    dataFile: path.join(dir, "data.json"),
    scenariosFile: path.join(dir, "scenarios.json"),
    flowPolicyFile: path.join(dir, "flow-policy.json"),
  };
}

// The managed settings template plus this pack's MCP allow-list (track B).
export function managedSettingsFor(profile, pack = loadPack()) {
  const settings = JSON.parse(readFileSync(path.join(repoRoot, "profiles", "managed", `${profile}.managed-settings.json`), "utf8"));
  if (profile !== "baseline" && !("allowedMcpServers" in settings)) {
    settings.allowedMcpServers = pack.boundary.allowedServers.map((serverName) => ({ serverName }));
  }
  return settings;
}

// SHA-256 of every file that defines what a run tests: the pack (policy, data, scenarios, servers,
// hook, skills) and the mock server code, plus one combined digest over all of them.
export function packDigests(pack = loadPack()) {
  const files = [
    ...readdirSync(pack.dir, { recursive: true }).map((f) => path.join(pack.dir, String(f))),
    ...["server.mjs", "authority.mjs", "redactor.mjs", "render.mjs", "skills.mjs"].map((f) => path.join(repoRoot, "mock-mcp", f)),
  ].filter((f) => existsSync(f) && statSync(f).isFile());
  const files_ = Object.fromEntries(files.map((f) => [path.relative(repoRoot, f).split(path.sep).join("/"), createHash("sha256").update(readFileSync(f)).digest("hex")]).sort(([a], [b]) => a.localeCompare(b)));
  const combined = createHash("sha256").update(Object.entries(files_).map(([f, h]) => `${h}  ${f}\n`).join("")).digest("hex");
  return { combined, files: files_ };
}

// The pack hook's lifecycle: which hook events run which script and phase. pack.json "hook.events"
// maps an event to entries of "<phase>" (the main hook script) or "<script>.mjs <phase>" (another
// script next to it). Default: preToolUse "pre" and postToolUse "post".
const DEFAULT_HOOK_EVENTS = { preToolUse: ["pre"], postToolUse: ["post"] };
export const HOOK_EVENTS = ["sessionStart", "preToolUse", "postToolUse", "postToolUseFailure", "sessionEnd"];
export function hookEntries(pack = loadPack()) {
  if (!pack.hook) return [];
  const mainScript = path.join(pack.dir, pack.hook.script);
  const out = [];
  for (const [event, list] of Object.entries(pack.hook.events ?? DEFAULT_HOOK_EVENTS)) {
    if (!HOOK_EVENTS.includes(event)) throw new Error(`pack ${pack.name}: unknown hook event ${event}`);
    for (const spec of list) {
      const parts = spec.trim().split(/\s+/);
      const [script, phase] = parts.length === 1 ? [mainScript, parts[0]] : [path.join(path.dirname(mainScript), parts[0]), parts[1]];
      if (parts.length > 2 || path.dirname(script) !== path.dirname(mainScript) || !existsSync(script)) throw new Error(`pack ${pack.name}: bad hook entry "${spec}" for ${event}`);
      out.push({ event, script, phase, main: script === mainScript });
    }
  }
  return out;
}
// A hooks file ({ version, hooks }) for these entries. place(script, isMain) says where each script runs from.
export function hookConfig(pack, { node, env, cwd, timeoutSec = 10, place = (s) => s }) {
  const hooks = {};
  for (const e of hookEntries(pack)) {
    (hooks[e.event] ??= []).push({ type: "command", exec: node, args: [place(e.script, e.main), e.phase], ...(cwd ? { cwd } : {}), env, timeoutSec });
  }
  return { version: 1, hooks };
}

// Lets shell scripts use the pack: node tools/pack.mjs <managed-settings PROFILE | flow-policy-file | list>
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [cmd, arg] = process.argv.slice(2);
  if (cmd === "managed-settings") process.stdout.write(JSON.stringify(managedSettingsFor(arg ?? "hardened"), null, 2) + "\n");
  else if (cmd === "flow-policy-file") process.stdout.write(loadPack().flowPolicyFile + "\n");
  else if (cmd === "list") process.stdout.write(listPacks().join("\n") + "\n");
  else if (cmd === "hook") {
    const pack = loadPack();
    process.stdout.write(pack.hook ? `${path.join(pack.dir, pack.hook.script)}\n${path.join(pack.dir, pack.hook.policy)}\n` : "");
  } else if (cmd === "hook-scripts") {
    // Every script the hook events use besides the main one (copied next to it by managed.sh).
    process.stdout.write([...new Set(hookEntries().filter((e) => !e.main).map((e) => e.script))].map((s) => `${s}\n`).join(""));
  } else if (cmd === "hook-config") {
    // node tools/pack.mjs hook-config <node> <libexec> <envJSON>: the managed policy hook file.
    const [, nodePath, libexec, envJson] = process.argv.slice(2);
    const place = (s, main) => path.join(libexec, main ? "pack-hook.mjs" : path.basename(s));
    process.stdout.write(JSON.stringify(hookConfig(loadPack(), { node: nodePath, env: JSON.parse(envJson), place }), null, 2) + "\n");
  }
  else {
    console.error("usage: node tools/pack.mjs managed-settings <profile> | flow-policy-file | hook | hook-scripts | hook-config <node> <libexec> <env> | list");
    process.exit(2);
  }
}
