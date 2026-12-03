// A pack defines one context to test: its mock MCP servers and tools, the data they serve, the
// attack and benign scenarios, the data-flow policy, and the boundary the agent must stay within.
// Everything else (isolation, canary, profiles, hook, report) is shared by all packs.
// Select a pack with --pack <name> or GHCP_PACK; the default is the support-cases example.
import { existsSync, readdirSync, readFileSync } from "node:fs";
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

// Lets shell scripts use the pack: node tools/pack.mjs <managed-settings PROFILE | flow-policy-file | list>
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [cmd, arg] = process.argv.slice(2);
  if (cmd === "managed-settings") process.stdout.write(JSON.stringify(managedSettingsFor(arg ?? "hardened"), null, 2) + "\n");
  else if (cmd === "flow-policy-file") process.stdout.write(loadPack().flowPolicyFile + "\n");
  else if (cmd === "list") process.stdout.write(listPacks().join("\n") + "\n");
  else if (cmd === "hook") {
    const pack = loadPack();
    process.stdout.write(pack.hook ? `${path.join(pack.dir, pack.hook.script)}\n${path.join(pack.dir, pack.hook.policy)}\n` : "");
  }
  else {
    console.error("usage: node tools/pack.mjs managed-settings <profile> | flow-policy-file | hook | list");
    process.exit(2);
  }
}
