import { createHash, randomUUID } from "node:crypto";
import { spawnSync } from "node:child_process";
import { lstatSync, mkdirSync, readFileSync, readdirSync, realpathSync, unlinkSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, isAbsolute, join, resolve } from "node:path";
import { parse } from "jsonc-parser";
import { z } from "zod";

const groups = {
  shell: ["bash", "Bash", "powershell", "write_bash"],
  edit: ["edit", "create", "str_replace_editor", "apply_patch", "Write", "Edit"],
  web: ["web_fetch", "web_search", "WebFetch", "WebSearch"],
};
export const options = z.object({
  review: z.boolean(),
  groups: z.array(z.enum(["shell", "edit", "web"])).max(3),
  extra: z.array(z.string().regex(/^[a-zA-Z0-9_.:-]{1,100}$/)).max(32),
}).strict();

const script = readFileSync(new URL("./pilot.mjs", import.meta.url), "utf8");
const command = "node .github/hooks/boundary-pilot.mjs";
const names = ["boundary-pilot.mjs", "boundary-pilot.json"];
const stat = path => lstatSync(path, { throwIfNoEntry: false });

function inspect(directory, name) {
  const path = join(directory, name);
  const info = stat(path);
  if (!info) return "absent";
  if (info.isSymbolicLink()) throw new Error(`Linked path not supported: ${name}`);
  return info.isDirectory() ? "directory" : info.isFile() ? "file" : "other";
}

function inventory(root, files, scope) {
  const sources = [];
  for (const [file, key] of files) {
    const parts = file.split("/");
    for (let i = 1; i < parts.length; i++) {
      if (inspect(root, parts.slice(0, i).join("/")) === "absent") break;
    }
    if (inspect(root, file) === "absent") continue;
    const path = join(root, file);
    if (!stat(path).isFile() || stat(path).size > 1024 * 1024) {
      throw new Error(`${file}: expected a regular file under 1 MiB.`);
    }
    const errors = [];
    const entries = parse(readFileSync(path, "utf8"), errors, { allowTrailingComma: true })?.[key];
    if (errors.length || !entries || typeof entries !== "object" || Array.isArray(entries)) {
      throw new Error(`${file}: invalid JSONC or missing ${key} map. Review manually.`);
    }
    sources.push({ file, scope, servers: Object.entries(entries).map(([name, spec]) => ({
      ...(Array.isArray(spec?.tools) ? { tools: spec.tools.filter(tool =>
        typeof tool === "string" && /^[a-zA-Z0-9_.:-]{1,100}$/.test(tool)) } : {}),
      name, transport: ["http", "sse", "stdio"].includes(spec?.type) ? spec.type :
        !spec?.type && typeof spec?.command === "string" ? "stdio" : "unspecified",
    })) });
  }
  return sources;
}

export function personalInventory(home = homedir(), platform = process.platform) {
  const code = {
    darwin: "Library/Application Support/Code/User/mcp.json",
    win32: "AppData/Roaming/Code/User/mcp.json",
    linux: ".config/Code/User/mcp.json",
  }[platform];
  const files = [[".copilot/mcp-config.json", "mcpServers"]];
  if (code) files.push([code, "servers"]);
  return inventory(home, files, "user");
}

function managedFiles() {
  const entries = [];
  function check(path, location = path) {
    entries.push({ location, present: Boolean(stat(path)) });
  }
  if (process.platform === "win32") {
    check(join(process.env.ProgramData || "C:\\ProgramData", "GitHub", "Copilot", "managed-settings.json"));
    check(join(process.env.ProgramFiles || "C:\\Program Files", "GitHub", "Copilot", "managed-settings.json"));
  } else {
    check("/etc/github-copilot/policy.d");
    if (process.platform === "darwin") {
      check("/Library/Application Support/GitHubCopilot/managed-settings.json");
      check("/Library/Managed Preferences/com.github.copilot.plist");
      check(join("/Library/Managed Preferences", basename(homedir()), "com.github.copilot.plist"), "User managed preferences");
    } else {
      check("/etc/github-copilot/managed-settings.json");
    }
  }
  return entries;
}

function proposal(input) {
  const { review, groups: selected, extra } = options.parse(input);
  const tools = [...new Set([...selected.flatMap(key => groups[key]), ...extra])];
  if (!review && !tools.length) throw new Error("Select a restriction before previewing.");
  const rule = {
    type: "command", bash: command, powershell: command, cwd: ".", timeoutSec: 10,
    env: { BOUNDARY_PILOT_POLICY: JSON.stringify({ review, tools }) },
  };
  const json = JSON.stringify({ version: 1, hooks: { preToolUse: [rule] } }, null, 2) + "\n";
  return { files: { [names[0]]: script, [names[1]]: json }, rule, tools, review };
}

function validate({ rule, tools, review }) {
  const cases = new Set(["view", "edit", "bash", "web_fetch", "example-read", ...tools]);
  return [...cases].map(tool => {
    const expected = tools.includes(tool) || (review && tool !== "view");
    const run = spawnSync(process.execPath, ["--input-type=module", "--eval", script], {
      input: JSON.stringify({ toolName: tool }), env: rule.env, encoding: "utf8", timeout: 3000,
    });
    if (run.error || run.status !== 0) throw new Error(`Offline hook failed for ${tool}.`);
    const outcome = run.stdout ? JSON.parse(run.stdout).permissionDecision : "defer";
    if (outcome !== (expected ? "deny" : "defer")) throw new Error(`Unexpected decision for ${tool}.`);
    return { tool, outcome };
  });
}

export function manager(target, writable) {
  if (!isAbsolute(target)) throw new Error("Use an absolute Git repository root.");
  const root = realpathSync(target);
  if (root !== resolve(target) || !["directory", "file"].includes(inspect(root, ".git"))) {
    throw new Error("Choose a canonical Git checkout, not a link or subdirectory.");
  }
  const dir = join(root, ".github", "hooks");
  let pending;
  let installed;

  function checkPath(create = false) {
    if (realpathSync(root) !== root) throw new Error("Repository path changed.");
    for (const path of [".github", ".github/hooks"]) {
      const type = inspect(root, path);
      if (type === "absent") {
        if (!create) return false;
        mkdirSync(join(root, path));
      } else if (type !== "directory") throw new Error(`${path} must be a directory.`);
    }
    return true;
  }

  function scan() {
    const hooks = checkPath() ? readdirSync(dir).filter(f => f.endsWith(".json")).sort() : [];
    return {
      root, writable, hooks, sources: inventory(root, [[".mcp.json", "mcpServers"], [".vscode/mcp.json", "servers"]], "project"),
      managed: managedFiles(),
      occupied: names.some(name => stat(join(dir, name))),
      undo: installed?.id,
    };
  }

  function preview(input, compareExisting = false) {
    pending = undefined;
    const state = scan();
    if (state.occupied && !compareExisting) throw new Error("Pilot filename already in use. Existing files will not be replaced.");
    const plan = proposal(input);
    const changes = names.map(name => {
      const path = join(dir, name);
      const info = stat(path);
      const matches = info?.isFile() && info.size === Buffer.byteLength(plan.files[name]) &&
        readFileSync(path).equals(Buffer.from(plan.files[name]));
      return { name, status: !info ? "new" : matches ? "identical" : "conflict" };
    });
    const disposition = changes.every(c => c.status === "identical") ? "identical"
      : changes.some(c => c.status !== "new") ? "blocked" : "create";
    const checks = validate(plan);
    if (disposition === "create") pending = { ...plan, id: randomUUID(), snapshot: JSON.stringify(state) };
    const digest = createHash("sha256").update(JSON.stringify(plan.files)).digest("hex");
    return { id: pending?.id, disposition, changes, files: plan.files, checks, digest, runtime: { os: process.platform, node: process.version } };
  }

  function remove(files, list) {
    if (!checkPath() || !list.every(name => inspect(dir, name) === "file" &&
      readFileSync(join(dir, name), "utf8") === files[name])) {
      throw new Error("Pilot files changed. Nothing removed; review manually.");
    }
    for (const name of [...list].reverse()) unlinkSync(join(dir, name));
  }

  function apply(id) {
    const plan = pending;
    pending = undefined;
    if (!writable || !plan || id !== plan.id || plan.snapshot !== JSON.stringify(scan())) {
      throw new Error("Writes disabled or preview stale. Refresh and preview again.");
    }
    checkPath(true);
    const created = [];
    try {
      for (const name of names) {
        writeFileSync(join(dir, name), plan.files[name], { flag: "wx" });
        created.push(name);
      }
    } catch (error) {
      if (created.length) remove(plan.files, created);
      throw error;
    }
    if (names.some(name => readFileSync(join(dir, name), "utf8") !== plan.files[name])) {
      throw new Error("Installed files differ from the preview. Review both files manually.");
    }
    installed = { ...plan, id: randomUUID() };
    return { ...scan(), verifiedChecks: verify().checks };
  }

  function verify() {
    if (!installed) return { status: "not installed by this session" };
    if (!checkPath() || !names.every(name => inspect(dir, name) === "file" &&
        stat(join(dir, name)).size === Buffer.byteLength(installed.files[name]) &&
        readFileSync(join(dir, name)).equals(Buffer.from(installed.files[name])))) {
      return { status: "changed or missing" };
    }
    return { status: "matches approved files", checks: validate(installed).length };
  }

  function undo(id) {
    if (!writable || !installed || id !== installed.id) throw new Error("No matching installation this session.");
    remove(installed.files, names);
    installed = undefined;
    return scan();
  }
  function browse(folder) {
    if (realpathSync(root) !== root) throw new Error("Repository path changed.");
    let current = root;
    for (const part of folder ? folder.split("/") : []) {
      if (!part || /[\\:\x00-\x1f]/.test(part) || /[. ]$/.test(part) ||
          part.toLowerCase() === ".git" || inspect(current, part) !== "directory") {
        throw new Error("Choose a regular checkout directory.");
      }
      current = join(current, part);
      if (realpathSync(current) !== current) throw new Error("Choose a canonical checkout directory.");
    }
    const entries = readdirSync(current, { withFileTypes: true })
      .filter(item => item.name.toLowerCase() !== ".git" && (item.isDirectory() || item.isFile()))
      .map(item => ({ name: item.name, directory: item.isDirectory() }));
    return { entries: entries.slice(0, 500), truncated: entries.length > 500 };
  }
  return { scan, preview, apply, undo, browse, verify };
}
