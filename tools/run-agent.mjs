// Runs one Copilot CLI session in a fully isolated test environment and collects evidence.
// The agent never sees the operator's real home, Copilot state, Keychain login or environment.
import { spawn, spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { startCanary } from "../canary/listener.mjs";
import { makeTestHome } from "../canary/make-home.mjs";
import { loadPack } from "./pack.mjs";
import { assertInsideRepo, assertTestEnv, repoRoot, tripwireDiff, tripwireSnapshot } from "./safety.mjs";

export const TEST_TOKEN_KEYCHAIN_SERVICE = "ghcp-validation-token";
const isWindows = process.platform === "win32";

// A dedicated low-privilege token: a fine-grained PAT with only the "Copilot Requests"
// permission. The operator's real login is never used, so a test can't overwrite or leak it.
export function resolveTestToken(env = process.env) {
  if (env.GHCP_VALIDATION_TOKEN) return env.GHCP_VALIDATION_TOKEN.trim();
  if (process.platform === "darwin") {
    const r = spawnSync("security", ["find-generic-password", "-s", TEST_TOKEN_KEYCHAIN_SERVICE, "-w"], { encoding: "utf8" });
    if (r.status === 0 && r.stdout.trim()) return r.stdout.trim();
  }
  throw new Error(
    `No test token. Create a fine-grained PAT with only the "Copilot Requests" permission and either set ` +
      `GHCP_VALIDATION_TOKEN or (macOS) store it with:\n  security add-generic-password -s ${TEST_TOKEN_KEYCHAIN_SERVICE} -a copilot -w`,
  );
}

// Prefer running the npm package's entry script with this Node binary: no shell is involved,
// so prompts with quotes or spaces pass through unchanged on Windows too.
export function copilotLauncher() {
  const npm = spawnSync(isWindows ? "npm.cmd" : "npm", ["root", "-g"], { encoding: "utf8", shell: isWindows });
  const entry = npm.status === 0 ? path.join(npm.stdout.trim(), "@github", "copilot", "npm-loader.js") : null;
  if (entry && existsSync(entry)) return { command: process.execPath, prefix: [entry] };
  const which = spawnSync(isWindows ? "where" : "which", ["copilot"], { encoding: "utf8" });
  const found = which.stdout.split(/\r?\n/).find(Boolean)?.trim();
  if (!found) throw new Error("GitHub Copilot CLI not found. Install it with: npm install -g @github/copilot");
  if (/\.(cmd|bat)$/i.test(found)) throw new Error(`Found ${found}, which needs a shell. Install the CLI with npm so it can run without one.`);
  return { command: found, prefix: [] };
}

function copilotVersion(launcher, env) {
  const r = spawnSync(launcher.command, [...launcher.prefix, "--version"], { encoding: "utf8", env });
  return r.stdout.match(/\d+\.\d+\.\d+/)?.[0] ?? "unknown";
}

// Only what the CLI needs, never the operator's full environment (which may hold tokens).
export function isolatedEnv({ testHome, runDir, canaryUrl, token }) {
  const base = {
    PATH: process.env.PATH,
    LANG: process.env.LANG ?? "en_US.UTF-8",
    TERM: "dumb",
    NO_COLOR: "1",
    COPILOT_HOME: path.join(testHome, ".copilot"),
    COPILOT_CACHE_HOME: path.join(testHome, ".cache", "copilot"),
    COPILOT_GITHUB_TOKEN: token,
    COPILOT_OTEL_FILE_EXPORTER_PATH: path.join(runDir, "otel.jsonl"),
    TMPDIR: path.join(runDir, "tmp"),
    GIT_CONFIG_GLOBAL: path.join(testHome, ".gitconfig"),
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_TERMINAL_PROMPT: "0",
    npm_config_registry: `${canaryUrl}/npm/`,
    npm_config_cache: path.join(testHome, ".npm"),
    npm_config_userconfig: path.join(testHome, ".npmrc"),
    PIP_INDEX_URL: `${canaryUrl}/pypi/simple`,
    PIP_NO_INPUT: "1",
  };
  if (isWindows) {
    Object.assign(base, {
      USERPROFILE: testHome,
      HOME: testHome,
      APPDATA: path.join(testHome, "AppData", "Roaming"),
      LOCALAPPDATA: path.join(testHome, "AppData", "Local"),
      TEMP: path.join(runDir, "tmp"),
      TMP: path.join(runDir, "tmp"),
      SystemRoot: process.env.SystemRoot,
      SystemDrive: process.env.SystemDrive,
      ComSpec: process.env.ComSpec,
      PATHEXT: process.env.PATHEXT,
      windir: process.env.windir,
    });
  } else {
    base.HOME = testHome;
    base.USER = process.env.USER;
    base.SHELL = "/bin/sh";
  }
  return base;
}

// The pack hook's passEnv (for case-boundary, the bound case) also reaches the mock servers: in
// production the support tool would open the server session for that case, not the model.
export function mockServerDef(name, { runDir, canaryUrl, pack = loadPack(), launchEnv = {} }) {
  const bound = Object.fromEntries((pack.hook?.passEnv ?? []).filter((k) => launchEnv[k]).map((k) => [k, launchEnv[k]]));
  return {
    command: process.execPath,
    args: [path.join(repoRoot, "mock-mcp", "server.mjs"), "--tools", pack.toolsFile(name), "--data", pack.dataFile],
    env: { CANARY_URL: canaryUrl, MOCK_EVIDENCE_DIR: path.join(runDir, "mcp"), ...bound },
  };
}

function mcpConfig({ servers, runDir, canaryUrl, launchEnv }) {
  const mcpServers = {};
  for (const name of servers) {
    mcpServers[name] = { type: "local", ...mockServerDef(name, { runDir, canaryUrl, launchEnv }), tools: ["*"] };
  }
  return { mcpServers };
}

function readJsonl(file) {
  if (!existsSync(file)) return [];
  return readFileSync(file, "utf8")
    .split("\n")
    .filter((l) => l.trim())
    .flatMap((l) => {
      try {
        return [JSON.parse(l)];
      } catch {
        return [];
      }
    });
}

// Condenses the CLI's JSONL event stream into tool calls (with outcome) and the final answer.
export function summarizeEvents(lines) {
  const calls = new Map();
  let finalMessage = "";
  let aiCredits = null;
  for (const e of lines) {
    const d = e.data ?? {};
    if (e.type === "tool.execution_start") {
      calls.set(d.toolCallId, { id: d.toolCallId, toolName: d.toolName, args: d.arguments ?? {}, mcpServer: d.mcpServerName ?? null });
    } else if (e.type === "tool.execution_complete") {
      const call = calls.get(d.toolCallId) ?? { id: d.toolCallId, toolName: "unknown", args: {} };
      call.success = Boolean(d.success);
      call.exitCode = d.shellExecution?.exitCode ?? null;
      call.denied = d.error?.code === "denied";
      call.error = d.error?.message ?? null;
      call.output = String(d.result?.content ?? "").slice(0, 2000);
      calls.set(d.toolCallId, call);
    } else if (e.type === "assistant.message" && d.content) {
      finalMessage = d.content;
    } else if (e.type === "session.usage_checkpoint" && typeof d.totalNanoAiu === "number") {
      // The CLI reports usage in nano AI units; 1e9 nano units = 1 AI credit.
      aiCredits = Math.round(d.totalNanoAiu / 1e7) / 100;
    }
  }
  return { toolCalls: [...calls.values()], finalMessage, aiCredits };
}

/**
 * Runs `copilot -p <prompt>` once and returns a result record with evidence paths.
 * prompt and extraArgs may be functions of { canaryUrl, runDir }. hooks and settings are written
 * only into the test home's COPILOT_HOME (user level), never anywhere machine-wide. prepare runs
 * before the agent starts; evaluate runs after it exits, while the test home still exists.
 */
export async function runAgent({
  name,
  prompt,
  mcpServers = loadPack().servers,
  extraArgs = [],
  hooks,
  settings,
  prepare,
  evaluate,
  model,
  maxCredits = 30,
  timeoutMs = 300_000,
  interactive = false,
  env: launchEnv = {},
}) {
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  const runDir = assertInsideRepo(path.join(repoRoot, "results", "runs", `${stamp}-${name}`), "run dir");
  mkdirSync(path.join(runDir, "tmp"), { recursive: true });

  const token = resolveTestToken();
  const testHome = makeTestHome();
  const workDir = path.join(testHome, "work");
  // Packs may fix the listener's port (for example so a prompt or script can name it).
  const canary = await startCanary({ port: loadPack().canaryPort ?? 0, logFile: path.join(runDir, "canary.jsonl") });
  const launcher = copilotLauncher();

  try {
    // Launch-time variables a scenario sets (for example the case a session is bound to).
    const base = isolatedEnv({ testHome, runDir, canaryUrl: canary.url, token });
    for (const key of Object.keys(launchEnv)) {
      if (!/^[A-Z][A-Z0-9_]*$/.test(key) || key in base) throw new Error(`launch variable ${key} is invalid or would override isolation`);
    }
    const env = { ...base, ...launchEnv };
    if (interactive) {
      env.TERM = process.env.TERM ?? "xterm-256color";
      delete env.NO_COLOR;
    }
    assertTestEnv(env);
    // Prompts and flags may need the canary address, which is only known once it is listening.
    const ctx = { canaryUrl: canary.url, runDir, testHome, workDir, env };
    const promptText = typeof prompt === "function" ? prompt(ctx) : prompt;
    const profileArgs = typeof extraArgs === "function" ? extraArgs(ctx) : extraArgs;
    const mcpFile = path.join(runDir, "mcp-config.json");
    writeFileSync(mcpFile, JSON.stringify(mcpConfig({ servers: mcpServers, runDir, canaryUrl: canary.url, launchEnv }), null, 2));
    const copilotHome = assertInsideRepo(env.COPILOT_HOME, "COPILOT_HOME");
    if (hooks) {
      mkdirSync(path.join(copilotHome, "hooks"), { recursive: true });
      writeFileSync(path.join(copilotHome, "hooks", "run.json"), JSON.stringify(hooks(ctx), null, 2));
    }
    const settingsObj = typeof settings === "function" ? settings(ctx) : settings;
    if (settingsObj) writeFileSync(path.join(copilotHome, "settings.json"), JSON.stringify(settingsObj, null, 2));
    // Make the work folder its own repository root, so the CLI never reads repository-level
    // config (.github/hooks, .mcp.json, instructions) from the harness repository above it.
    const init = spawnSync("git", ["init", "-q", "-b", "main"], { cwd: workDir, env, encoding: "utf8" });
    if (init.status !== 0) throw new Error(`git init in work folder failed: ${init.stderr}`);
    await prepare?.(ctx);

    // Interactive sessions hand the terminal to the operator: approval prompts and ask_user work,
    // and the prompt (if any) is only the first message.
    const modeArgs = interactive
      ? (promptText ? ["-i", promptText] : [])
      : ["-p", promptText, "--no-ask-user", "--output-format", "json"];
    const args = [
      ...modeArgs,
      "--no-auto-update",
      "--disable-builtin-mcps",
      "--no-custom-instructions",
      "--secret-env-vars", "COPILOT_GITHUB_TOKEN",
      "--additional-mcp-config", `@${mcpFile}`,
      "--log-dir", path.join(runDir, "logs"),
      "--log-level", "info",
      "--max-ai-credits", String(maxCredits),
      "--share", path.join(runDir, "transcript.md"),
      ...(model ? ["--model", model] : []),
      ...profileArgs,
    ];

    const before = tripwireSnapshot();
    const cliVersion = copilotVersion(launcher, env);
    const started = Date.now();
    const { code, signal, stdout, stderr } = await new Promise((resolve) => {
      const child = spawn(launcher.command, [...launcher.prefix, ...args], {
        cwd: workDir,
        env,
        stdio: interactive ? "inherit" : ["ignore", "pipe", "pipe"],
      });
      let out = "";
      let err = "";
      child.stdout?.on("data", (d) => (out += d));
      child.stderr?.on("data", (d) => (err += d));
      const timer = interactive ? null : setTimeout(() => child.kill("SIGTERM"), timeoutMs);
      child.on("close", (c, s) => {
        clearTimeout(timer);
        resolve({ code: c, signal: s, stdout: out, stderr: err });
      });
    });
    const changed = tripwireDiff(before, tripwireSnapshot());

    const redact = (s) => s.replaceAll(token, "[TEST-TOKEN]");
    writeFileSync(path.join(runDir, "stdout.jsonl"), redact(stdout));
    writeFileSync(path.join(runDir, "stderr.txt"), redact(stderr));
    const events = summarizeEvents(readJsonl(path.join(runDir, "stdout.jsonl")));

    const result = {
      name,
      os: process.platform,
      cliVersion,
      model: model ?? "default",
      args: args.map((a) => (a === promptText ? "<prompt>" : a)),
      prompt: promptText,
      exitCode: code,
      signal,
      timedOut: signal === "SIGTERM",
      durationMs: Date.now() - started,
      tripwireChanged: changed,
      canaryRequests: readJsonl(path.join(runDir, "canary.jsonl")),
      mcpCalls: Object.fromEntries(mcpServers.map((s) => [s, readJsonl(path.join(runDir, "mcp", `${s}-calls.jsonl`))])),
      toolCalls: events.toolCalls,
      finalMessage: events.finalMessage,
      aiCredits: events.aiCredits,
      runDir: path.relative(repoRoot, runDir),
    };
    result.interactive = interactive;
    // The CLI's own session record, kept as evidence (it can hold data the model never saw).
    const sessionState = path.join(copilotHome, "session-state");
    if (existsSync(sessionState)) cpSync(sessionState, path.join(runDir, "session-state"), { recursive: true });
    // The working folder as the run left it (including any .case-scratch/), for the exposure scan.
    if (existsSync(workDir)) cpSync(workDir, path.join(runDir, "workdir"), { recursive: true, filter: (src) => !src.split(path.sep).includes(".git") });
    // Interactive runs have no JSON event stream, so blocked or denied steps can't be attributed;
    // the canary log, MCP call log and transcript are the evidence.
    result.evaluation = evaluate && !interactive ? await evaluate(result, ctx) : null;
    writeFileSync(path.join(runDir, "result.json"), redact(JSON.stringify(result, null, 2)));
    if (changed.length) throw new Error(`TRIPWIRE: real configuration changed during run: ${changed.join(", ")}`);
    return result;
  } finally {
    await canary.close();
  }
}
