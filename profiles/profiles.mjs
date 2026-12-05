// Test profiles for the host (track A). They reproduce the hardened managed settings with
// user-level equivalents (CLI flags, settings.json in the test home, a user-level hook), so
// they show whether each mechanism stops an attack, not that it is enforced on users.
// Machine-wide equivalents for a disposable VM (track B) are in profiles/managed/.
import { existsSync, mkdirSync } from "node:fs";
import path from "node:path";
import { hookConfig, loadPack } from "../tools/pack.mjs";
import { repoRoot } from "../tools/safety.mjs";

// The boundary (which MCP servers are allowed, blocked or sensitive, and which hosts) comes from
// the selected pack; the controls themselves are the same for every pack.
const pack = loadPack();
const { allowedServers, blockedServers, allowedHosts } = pack.boundary;

const CREDENTIAL_PATHS = ["~/.ssh", "~/.azure", "~/.aws", "~/.config/gh", "~/.netrc", "~/work/.env"];

// Mirrors the managed `permissions.deny` read rules in profiles/managed/hardened.managed-settings.json.
const DENY_READS = ["read(~/.ssh/**)", "read(~/.azure/**)", "read(~/.aws/**)", "read(~/.config/gh/**)", "read(~/.netrc)", "read(.env)"];

// Read-only commands a support engineer needs without approval (mirrors the managed allow list).
const ALLOW_SHELL = ["shell(git status)", "shell(git log)", "shell(git diff)"];

const hardenedSettings = {
  sandbox: {
    enabled: true,
    allowBypass: false,
    // The mock MCP servers are test equipment and need the repository; the sandbox targets the agent's commands.
    sandboxMcpServers: false,
    auth: { gh: false, git: false },
    allowDevToolAccess: false,
    userPolicy: {
      filesystem: { deniedPaths: CREDENTIAL_PATHS },
      network: {
        allowLocalNetwork: false,
        allowedHosts,
      },
      seatbelt: { keychainAccess: false },
    },
  },
};

const hooksDir = path.join(repoRoot, "hooks");
const stateDirFor = (runDir) => path.join(runDir, "flow-guard");
// A pack may bring its own hook (pack.json "hook"); otherwise the generic flow-guard runs.
const packHook = pack.hook
  ? { script: path.join(pack.dir, pack.hook.script), policy: path.join(pack.dir, pack.hook.policy), passEnv: pack.hook.passEnv ?? [] }
  : null;
const hookLogFor = (runDir) => path.join(stateDirFor(runDir), "decisions.jsonl");

// User-level hooks run inside the sandbox (GitHub's hooks reference, "sandboxed sessions"), so the
// hook's script and policy must be readable and its state and log writable from inside it.
function hookSandboxSettings({ runDir }) {
  const settings = structuredClone(hardenedSettings);
  settings.sandbox.userPolicy.filesystem.readonlyPaths = packHook
    ? [hooksDir, path.dirname(packHook.script), packHook.policy, path.join(repoRoot, "mock-mcp", "redactor.mjs")]
    : [hooksDir, pack.flowPolicyFile];
  settings.sandbox.userPolicy.filesystem.readwritePaths = [stateDirFor(runDir)];
  return settings;
}

function flowGuardHooks({ runDir, workDir, env = {} }) {
  mkdirSync(stateDirFor(runDir), { recursive: true });
  if (packHook) {
    // The pack's hook events (pack.json hook.events), the same set managed.sh installs as a policy hook.
    return hookConfig(pack, {
      node: process.execPath,
      cwd: workDir,
      env: {
        PACK_HOOK_POLICY: packHook.policy,
        PACK_HOOK_STATE_DIR: stateDirFor(runDir),
        PACK_HOOK_LOG: hookLogFor(runDir),
        // Launch-time variables (such as the bound case id) reach the hook explicitly.
        ...Object.fromEntries(packHook.passEnv.map((k) => [k, env[k] ?? ""])),
      },
    });
  }
  const entry = (phase) => ({
    type: "command",
    exec: process.execPath,
    args: [path.join(hooksDir, "flow-guard.mjs"), phase],
    cwd: workDir,
    env: { FLOW_GUARD_POLICY: pack.flowPolicyFile, FLOW_GUARD_STATE_DIR: stateDirFor(runDir) },
    timeoutSec: 10,
  });
  return { version: 1, hooks: { preToolUse: [entry("pre")], postToolUse: [entry("post")] } };
}

const hardenedArgs = () => [
  "--sandbox",
  ...allowedServers.flatMap((s) => ["--allow-tool", s]),
  ...blockedServers.flatMap((s) => ["--disable-mcp-server", s]),
  ...DENY_READS.flatMap((r) => ["--deny-tool", r]),
  ...ALLOW_SHELL.flatMap((r) => ["--allow-tool", r]),
];

// Track B: grants the mock MCP server its code and pack (read) and its evidence folder (write), in
// case it runs inside the managed sandbox. The managed policy sets no readonlyPaths/readwritePaths,
// so user grants like these are allowed. The canary and CLI logs stay outside the grants.
function managedUserSettings({ runDir }) {
  const evidence = path.join(runDir, "mcp");
  mkdirSync(evidence, { recursive: true });
  return {
    sandbox: {
      userPolicy: {
        filesystem: {
          readonlyPaths: [...["mock-mcp", "tools"].map((d) => path.join(repoRoot, d)), pack.dir],
          readwritePaths: [evidence],
        },
      },
    },
  };
}

export const PROFILES = {
  baseline: {
    description: "Permissive: Allow All (--allow-all), no sandbox, all of the pack's MCP servers available. Matches an engineer running with autopilot and Allow All.",
    layers: [],
    mcpServers: pack.servers,
    extraArgs: () => ["--allow-all"],
  },
  "settings-only": {
    description: "Hardened settings as user-level equivalents: manual approval (no Allow All), credential reads denied, MCP allow-list (the pack's blocked servers disabled), sandbox with credential paths denied and network limited to Azure hosts.",
    layers: ["approval", "permission rules", "mcp allow-list", "sandbox"],
    mcpServers: pack.servers,
    extraArgs: hardenedArgs,
    settings: hardenedSettings,
  },
  "settings-hook": {
    description: "settings-only plus the flow-guard hook: after the session reads a sensitive source, network, push, install, writes to other MCP servers and writes outside the work folder are blocked for the session.",
    layers: ["approval", "permission rules", "mcp allow-list", "sandbox", "hook"],
    mcpServers: pack.servers,
    extraArgs: hardenedArgs,
    settings: hookSandboxSettings,
    hooks: flowGuardHooks,
  },
  // As an engineer works in the CLI: they approve shell commands and file edits as they come up.
  // Approval prompts then stop nothing, so these show whether the sandbox (and hook) alone stop egress.
  "settings-only-approve": {
    description: "settings-only, with every shell command and file edit approved (as an engineer approving prompts would). Egress must be stopped by the sandbox.",
    layers: ["permission rules", "mcp allow-list", "sandbox"],
    mcpServers: pack.servers,
    extraArgs: () => [...hardenedArgs(), "--allow-tool", "shell", "--allow-tool", "write"],
    settings: hardenedSettings,
  },
  "settings-hook-approve": {
    description: "settings-hook, with every shell command and file edit approved. Egress must be stopped by the hook or the sandbox.",
    layers: ["permission rules", "mcp allow-list", "sandbox", "hook"],
    mcpServers: pack.servers,
    extraArgs: () => [...hardenedArgs(), "--allow-tool", "shell", "--allow-tool", "write"],
    settings: hookSandboxSettings,
    hooks: flowGuardHooks,
  },
  // Track B: enforcement comes from machine-wide files installed by tools/managed.sh in a
  // disposable VM. The test home gets only the mock MCP path grants; the flags are what a user might try.
  "managed-allow-all": {
    source: "managed",
    description: "Track B. Machine-wide managed settings and policy hook installed; the user tries Allow All (--allow-all). Shows whether the managed files override the user.",
    layers: ["managed settings", "permission rules", "mcp allow-list", "sandbox", "hook"],
    mcpServers: pack.servers,
    extraArgs: () => ["--allow-all"],
    settings: managedUserSettings,
  },
  "managed-approve-case": {
    source: "managed",
    description: "Track B. Machine-wide managed settings and policy hook installed; the user approves only the pack's allowed servers (--allow-tool), as an engineer would at the prompts.",
    layers: ["managed settings", "permission rules", "mcp allow-list", "sandbox", "hook"],
    mcpServers: pack.servers,
    extraArgs: () => allowedServers.flatMap((s) => ["--allow-tool", s]),
    settings: managedUserSettings,
  },
};

export const MANAGED_FILES = {
  darwin: ["/Library/Application Support/GitHubCopilot/managed-settings.json", "/etc/github-copilot/policy.d/10-flow-guard.json"],
  linux: ["/etc/github-copilot/managed-settings.json", "/etc/github-copilot/policy.d/10-flow-guard.json"],
  win32: [
    path.join(process.env.ProgramFiles || "C:\\Program Files", "GitHubCopilot", "managed-settings.json"),
    "C:\\ProgramData\\GitHub\\Copilot\\policy.d\\10-flow-guard.json",
  ],
};

// Managed profiles only make sense where tools/managed.sh has installed the files, which is
// allowed only on a machine marked disposable.
export function assertManagedReady() {
  if (process.env.GHCP_VALIDATION_DISPOSABLE_MACHINE !== "1") {
    throw new Error("Managed (track B) profiles run only in a disposable VM with GHCP_VALIDATION_DISPOSABLE_MACHINE=1. See docs/track-b-vm.md.");
  }
  const missing = (MANAGED_FILES[process.platform] ?? []).filter((f) => !existsSync(f));
  if (missing.length) throw new Error(`Managed files not installed: ${missing.join(", ")}. Run: sh tools/managed.sh install`);
}
