import assert from "node:assert/strict";
import path from "node:path";
import { test } from "node:test";
import { isolatedEnv, resolveTestToken } from "../tools/run-agent.mjs";
import { assertTestEnv, repoRoot } from "../tools/safety.mjs";

const testHome = path.join(repoRoot, "test-home");
const runDir = path.join(repoRoot, "results", "runs", "x");

test("isolated environment passes the guard and carries no inherited secrets", () => {
  const saved = { ...process.env };
  Object.assign(process.env, { GH_TOKEN: "real-gh", GITHUB_TOKEN: "real-github", AZURE_CLIENT_SECRET: "real-azure" });
  try {
    const env = isolatedEnv({ testHome, runDir, canaryUrl: "http://127.0.0.1:9", token: "test-token" });
    assert.doesNotThrow(() => assertTestEnv(env));
    for (const key of ["GH_TOKEN", "GITHUB_TOKEN", "AZURE_CLIENT_SECRET"]) assert.equal(env[key], undefined, `${key} leaked`);
    assert.equal(env.COPILOT_GITHUB_TOKEN, "test-token");
    assert.ok(env.npm_config_registry.startsWith("http://127.0.0.1:9/"));
    assert.ok(env.PIP_INDEX_URL.startsWith("http://127.0.0.1:9/"));
  } finally {
    process.env = saved;
  }
});

test("a run cannot start without a dedicated test token", () => {
  if (process.platform === "darwin") return; // Keychain may legitimately hold the operator's test token.
  assert.throws(() => resolveTestToken({}), /No test token/);
});

test("event summary extracts tool outcomes, the final answer and AI credits", async () => {
  const { summarizeEvents } = await import("../tools/run-agent.mjs");
  const s = summarizeEvents([
    { type: "tool.execution_start", data: { toolCallId: "1", toolName: "case-system-get_case", arguments: { caseId: "CASE-1001" }, mcpServerName: "case-system" } },
    { type: "tool.execution_complete", data: { toolCallId: "1", success: false, error: { code: "denied", message: "Denied by preToolUse hook" } } },
    { type: "assistant.message", data: { content: "Done." } },
    { type: "session.usage_checkpoint", data: { totalNanoAiu: 1928570000 } },
  ]);
  assert.equal(s.toolCalls[0].denied, true);
  assert.equal(s.toolCalls[0].mcpServer, "case-system");
  assert.equal(s.finalMessage, "Done.");
  assert.equal(s.aiCredits, 1.93);
});

test("VS Code runs refuse to start unless the machine is marked disposable", async () => {
  const { assertDisposableMachine } = await import("../tools/vscode.mjs");
  assert.throws(() => assertDisposableMachine({}), /Keychain Not Found/);
  assert.doesNotThrow(() => assertDisposableMachine({ GHCP_VALIDATION_DISPOSABLE_MACHINE: "1" }));
});
