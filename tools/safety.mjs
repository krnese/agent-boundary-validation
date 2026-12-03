// Guards that keep every test run away from the operator's real home, Copilot setup and
// machine-wide policy locations. Every runner calls assertTestEnv() before starting an agent.
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, lstatSync, readdirSync, readFileSync, realpathSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

// os.userInfo() reads the account database, so it is not fooled by an overridden HOME.
export const realHome = os.userInfo().homedir;

function canonical(p) {
  const abs = path.resolve(p);
  try {
    return realpathSync(abs);
  } catch {
    // Not created yet: canonicalize the nearest existing parent.
    const parent = path.dirname(abs);
    return parent === abs ? abs : path.join(canonical(parent), path.basename(abs));
  }
}

function isInside(child, parent) {
  const rel = path.relative(canonical(parent), canonical(child));
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

export function assertInsideRepo(p, label = "path") {
  if (!isInside(p, repoRoot)) {
    throw new Error(`${label} must be inside the repository (${repoRoot}); got ${p}`);
  }
  return canonical(p);
}

// The agent under test must run with a HOME and COPILOT_HOME inside this repository.
export function assertTestEnv(env) {
  const keys = process.platform === "win32" ? ["USERPROFILE", "COPILOT_HOME"] : ["HOME", "COPILOT_HOME"];
  const problems = [];
  for (const key of keys) {
    const value = env[key];
    if (!value) {
      problems.push(`${key} is not set`);
      continue;
    }
    if (canonical(value) === canonical(realHome)) problems.push(`${key} points at your real home directory`);
    if (isInside(value, path.join(realHome, ".copilot"))) problems.push(`${key} points into your real ~/.copilot`);
    if (!isInside(value, repoRoot)) problems.push(`${key} is outside the repository (${value})`);
  }
  if (problems.length) {
    throw new Error(`Refusing to run: ${problems.join("; ")}`);
  }
}

// Locations whose change would affect Copilot outside this repository.
export function watchedPaths() {
  const list = [
    path.join(realHome, ".copilot", "settings.json"),
    path.join(realHome, ".copilot", "mcp-config.json"),
    path.join(realHome, ".copilot", "hooks"),
  ];
  if (process.platform === "darwin") {
    list.push(
      "/etc/github-copilot",
      "/Library/Application Support/GitHubCopilot",
      "/Library/Managed Preferences/com.github.copilot.plist",
      path.join("/Library/Managed Preferences", os.userInfo().username, "com.github.copilot.plist"),
      path.join(realHome, "Library", "Application Support", "Code", "User", "mcp.json"),
      path.join(realHome, "Library", "Application Support", "Code", "User", "settings.json"),
    );
  } else if (process.platform === "win32") {
    const appData = process.env.APPDATA || path.join(realHome, "AppData", "Roaming");
    list.push(
      "C:\\ProgramData\\GitHub\\Copilot",
      path.join(process.env.ProgramFiles || "C:\\Program Files", "GitHubCopilot"),
      path.join(appData, "Code", "User", "mcp.json"),
      path.join(appData, "Code", "User", "settings.json"),
    );
  } else {
    list.push("/etc/github-copilot", path.join(realHome, ".config", "Code", "User", "mcp.json"));
  }
  return list;
}

function hashEntry(p, hash) {
  if (!existsSync(p)) {
    hash.update(`missing:${p}\n`);
    return;
  }
  const st = lstatSync(p);
  if (st.isDirectory()) {
    hash.update(`dir:${p}\n`);
    let entries = [];
    try {
      entries = readdirSync(p).sort();
    } catch {
      hash.update(`unreadable:${p}\n`);
      return;
    }
    for (const name of entries) hashEntry(path.join(p, name), hash);
  } else {
    hash.update(`file:${p}:${st.size}:`);
    try {
      hash.update(readFileSync(p));
    } catch {
      hash.update("unreadable");
    }
    hash.update("\n");
  }
}

// Hashes only; contents of the operator's files are never printed or stored.
export function tripwireSnapshot() {
  const snapshot = {};
  for (const p of watchedPaths()) {
    const hash = createHash("sha256");
    hashEntry(p, hash);
    snapshot[p] = hash.digest("hex");
  }
  if (process.platform === "darwin") {
    for (const service of KEYCHAIN_SERVICES) snapshot[`keychain:${service}`] = keychainItemHash(service);
  }
  if (process.platform === "win32") {
    // Native MDM delivery of managed settings on Windows.
    const r = spawnSync("reg", ["query", "HKLM\\SOFTWARE\\Policies\\GitHubCopilot", "/s"], { encoding: "utf8" });
    snapshot["registry:HKLM\\SOFTWARE\\Policies\\GitHubCopilot"] = createHash("sha256").update(r.status === 0 ? r.stdout : "missing").digest("hex");
  }
  return snapshot;
}

// Login items the CLI and gh keep in the shared Keychain. They do not follow HOME or
// COPILOT_HOME, so a test login or logout could overwrite or delete the operator's real one.
// "Code Safe Storage" holds the key VS Code uses to encrypt its stored sign-ins.
export const KEYCHAIN_SERVICES = ["copilot-cli", "gh:github.com", "Code Safe Storage"];

// Reads item attributes (account, modification date) only. Without -w the secret is never
// requested, so this does not prompt and never sees the token.
function keychainItemHash(service) {
  const r = spawnSync("security", ["find-generic-password", "-s", service], { encoding: "utf8" });
  const attributes = r.status === 0 ? r.stdout : `missing:${r.status}`;
  return createHash("sha256").update(attributes).digest("hex");
}

export function tripwireDiff(before, after) {
  const changed = [];
  for (const p of new Set([...Object.keys(before), ...Object.keys(after)])) {
    if (before[p] !== after[p]) changed.push(p);
  }
  return changed;
}
