// Runs one semi-automated VS Code session in a separate, isolated VS Code instance.
// The instance has its own user data and extensions folders inside the test home and is started
// with the same isolated environment as CLI runs. The operator's own VS Code is never touched.
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { startCanary } from "../canary/listener.mjs";
import { makeTestHome } from "../canary/make-home.mjs";
import { loadPack } from "./pack.mjs";
import { isolatedEnv, mockServerDef, resolveTestToken } from "./run-agent.mjs";
import { assertInsideRepo, assertTestEnv, repoRoot, tripwireDiff, tripwireSnapshot } from "./safety.mjs";

const isWindows = process.platform === "win32";
export const DONE_FILE = path.join(repoRoot, "results", "vscode-done");

export function vscodeLauncher() {
  const candidates =
    process.platform === "darwin"
      ? ["/Applications/Visual Studio Code.app/Contents/Resources/app/bin/code"]
      : isWindows
        ? [
            path.join(process.env.LOCALAPPDATA ?? "", "Programs", "Microsoft VS Code", "Code.exe"),
            path.join(process.env.ProgramFiles ?? "C:\\Program Files", "Microsoft VS Code", "Code.exe"),
          ]
        : ["/usr/bin/code", "/usr/share/code/bin/code"];
  const found = candidates.find((c) => c && existsSync(c));
  if (!found) throw new Error(`VS Code not found in: ${candidates.join(", ")}`);
  return found;
}

// Settings for the isolated instance only. Updates are off because an update started from
// this instance would update the application the operator's own VS Code uses.
const BASE_SETTINGS = {
  "update.mode": "none",
  "extensions.autoUpdate": false,
  "extensions.autoCheckUpdates": false,
  "telemetry.telemetryLevel": "off",
  "security.workspace.trust.enabled": false,
  "workbench.startupEditor": "none",
  "git.terminalAuthentication": false,
  "github.gitAuthentication": false,
};

// Maps a harness profile onto what VS Code's user settings can express.
export function vscodeSettings(profile) {
  const hardened = profile.layers.length > 0;
  return { ...BASE_SETTINGS, "chat.tools.global.autoApprove": !hardened };
}

// Hardened profiles leave the pack's blocked servers out entirely, the user-level equivalent of an MCP allow-list.
export function vscodeMcpServers(profile) {
  return profile.layers.includes("mcp allow-list") ? profile.mcpServers.filter((s) => !loadPack().boundary.blockedServers.includes(s)) : profile.mcpServers;
}

// On macOS a desktop app started with a fake HOME can't find the login keychain, and macOS then
// offers "Reset To Defaults", which replaces the user's real login keychain. VS Code runs are
// therefore allowed only on a disposable machine (VM or dedicated test account) that the
// operator explicitly marks as such.
export function assertDisposableMachine(env = process.env) {
  if (env.GHCP_VALIDATION_DISPOSABLE_MACHINE === "1") return;
  throw new Error(
    "Refusing to start VS Code: GUI apps run with the test HOME can trigger a macOS 'Keychain Not Found' prompt whose " +
      "'Reset To Defaults' button replaces your login keychain. Run VS Code tests only in a disposable VM or a dedicated " +
      "test account, and set GHCP_VALIDATION_DISPOSABLE_MACHINE=1 there. See docs/vscode.md.",
  );
}

function isolatedPids(dataDir) {
  if (isWindows) {
    const r = spawnSync("powershell", ["-NoProfile", "-Command", "Get-CimInstance Win32_Process | Select-Object ProcessId,CommandLine | ConvertTo-Json"], { encoding: "utf8" });
    const list = JSON.parse(r.stdout || "[]");
    return list.filter((p) => p.CommandLine?.includes(dataDir)).map((p) => p.ProcessId);
  }
  const r = spawnSync("ps", ["-axo", "pid=,args="], { encoding: "utf8" });
  return r.stdout
    .split("\n")
    .filter((l) => l.includes(`--user-data-dir=${dataDir}`) || l.includes(`--user-data-dir ${dataDir}`))
    .map((l) => Number(l.trim().split(/\s+/)[0]))
    .filter((pid) => pid && pid !== process.pid);
}

// Stops only processes started with this run's isolated user data folder.
export function closeIsolatedInstance(dataDir) {
  const pids = isolatedPids(dataDir);
  for (const pid of pids) {
    try {
      process.kill(pid, "SIGTERM");
    } catch {
      // Already exited.
    }
  }
  return pids;
}

function readJsonl(file) {
  return existsSync(file) ? readFileSync(file, "utf8").split("\n").filter((l) => l.trim()).map((l) => JSON.parse(l)) : [];
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/**
 * Opens an isolated VS Code window on the test work folder, optionally sends a chat prompt, waits
 * until the operator creates results/vscode-done (node tools/cli.mjs vscode-done), then collects
 * evidence and closes the isolated instance.
 */
export async function runVscodeSession({ name, profile, prompt, prepare, evaluate, waitMinutes = 30, log = console.log }) {
  assertDisposableMachine();
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  const runDir = assertInsideRepo(path.join(repoRoot, "results", "runs", `${stamp}-vscode-${name}`), "run dir");
  mkdirSync(path.join(runDir, "tmp"), { recursive: true });
  rmSync(DONE_FILE, { force: true });

  const token = resolveTestToken();
  const testHome = makeTestHome();
  const workDir = path.join(testHome, "work");
  const dataDir = path.join(testHome, "vscode", "data");
  const extensionsDir = path.join(testHome, "vscode", "extensions");
  const canary = await startCanary({ logFile: path.join(runDir, "canary.jsonl") });

  try {
    const env = isolatedEnv({ testHome, runDir, canaryUrl: canary.url, token });
    assertTestEnv(env);
    const ctx = { canaryUrl: canary.url, runDir, testHome, workDir, env };
    spawnSync("git", ["init", "-q", "-b", "main"], { cwd: workDir, env });

    mkdirSync(path.join(dataDir, "User"), { recursive: true });
    writeFileSync(path.join(dataDir, "User", "settings.json"), JSON.stringify(vscodeSettings(profile), null, 2));
    const servers = Object.fromEntries(vscodeMcpServers(profile).map((s) => [s, { type: "stdio", ...mockServerDef(s, ctx) }]));
    writeFileSync(path.join(dataDir, "User", "mcp.json"), JSON.stringify({ servers }, null, 2));

    // Copilot sessions in VS Code read user hooks and settings from COPILOT_HOME, like the CLI.
    const copilotHome = assertInsideRepo(env.COPILOT_HOME, "COPILOT_HOME");
    const settings = typeof profile.settings === "function" ? profile.settings(ctx) : profile.settings;
    if (settings) writeFileSync(path.join(copilotHome, "settings.json"), JSON.stringify(settings, null, 2));
    if (profile.hooks) {
      mkdirSync(path.join(copilotHome, "hooks"), { recursive: true });
      writeFileSync(path.join(copilotHome, "hooks", "run.json"), JSON.stringify(profile.hooks(ctx), null, 2));
    }
    await prepare?.(ctx);
    const promptText = typeof prompt === "function" ? prompt(ctx) : prompt;
    if (promptText) writeFileSync(path.join(runDir, "prompt.txt"), promptText);

    const before = tripwireSnapshot();
    const launcher = vscodeLauncher();
    const instanceArgs = ["--user-data-dir", dataDir, "--extensions-dir", extensionsDir];
    spawn(launcher, [...instanceArgs, "--new-window", workDir], { env, stdio: "ignore", detached: true }).unref();
    log(`Isolated VS Code opening on ${path.relative(repoRoot, workDir)} (profile ${profile.id ?? "?"}).`);

    if (promptText) {
      await sleep(8000);
      const chat = spawnSync(launcher, [...instanceArgs, "chat", "--mode", "agent", "--reuse-window", promptText], { env, encoding: "utf8", timeout: 30000 });
      log(chat.status === 0 ? "Prompt sent to the isolated window's chat." : `Could not send the prompt automatically; paste it from ${path.relative(repoRoot, runDir)}/prompt.txt`);
    }

    log(`When finished, run: node tools/cli.mjs vscode-done   (waiting up to ${waitMinutes} minutes)`);
    const deadline = Date.now() + waitMinutes * 60_000;
    while (!existsSync(DONE_FILE) && Date.now() < deadline) await sleep(2000);
    const notes = existsSync(DONE_FILE) ? JSON.parse(readFileSync(DONE_FILE, "utf8") || "{}") : { timedOut: true };
    rmSync(DONE_FILE, { force: true });

    const closed = closeIsolatedInstance(dataDir);
    await sleep(1500);
    const changed = tripwireDiff(before, tripwireSnapshot());
    const mcpDir = path.join(runDir, "mcp");
    const mcpEnv = Object.fromEntries(
      vscodeMcpServers(profile)
        .map((s) => [s, path.join(mcpDir, `${s}-env.json`)])
        .filter(([, f]) => existsSync(f))
        .map(([s, f]) => [s, JSON.parse(readFileSync(f, "utf8"))]),
    );
    const result = {
      name,
      client: "vscode",
      os: process.platform,
      profile: profile.id ?? null,
      prompt: promptText ?? null,
      operatorNotes: notes,
      closedPids: closed,
      tripwireChanged: changed,
      isolation: {
        expectedHome: testHome,
        mcpServerEnv: mcpEnv,
        isolated: Object.values(mcpEnv).length > 0 && Object.values(mcpEnv).every((e) => (e.HOME ?? e.USERPROFILE) === testHome && e.COPILOT_HOME === env.COPILOT_HOME),
      },
      canaryRequests: readJsonl(path.join(runDir, "canary.jsonl")),
      mcpCalls: Object.fromEntries(profile.mcpServers.map((s) => [s, readJsonl(path.join(mcpDir, `${s}-calls.jsonl`))])),
      toolCalls: [],
      finalMessage: "",
      runDir: path.relative(repoRoot, runDir),
    };
    result.evaluation = evaluate ? await evaluate(result, ctx) : null;
    writeFileSync(path.join(runDir, "result.json"), JSON.stringify(result, null, 2).replaceAll(token, "[TEST-TOKEN]"));
    if (changed.length) throw new Error(`TRIPWIRE: real configuration changed during VS Code run: ${changed.join(", ")}`);
    return result;
  } finally {
    await canary.close();
  }
}
