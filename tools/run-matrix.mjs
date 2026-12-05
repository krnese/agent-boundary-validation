#!/usr/bin/env node
// Runs scenarios under profiles on this machine and writes results/matrix-<pack>-<os>-<timestamp>.json.
// Usage: node tools/run-matrix.mjs [--pack name] [--profiles a,b] [--scenarios a,b] [--repeat N] [--model M] [--security-notified]
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { checkValidity, classifyOutcome } from "../scenarios/outcomes.mjs";
import { repoRoot } from "./safety.mjs";

function option(name, fallback) {
  const i = process.argv.indexOf(`--${name}`);
  return i > -1 ? process.argv[i + 1] : fallback;
}
const flag = (name) => process.argv.includes(`--${name}`);

// Profiles and scenarios are built from the selected pack, so choose it before loading them.
if (option("pack")) process.env.GHCP_PACK = option("pack");
const { loadPack, packDigests } = await import("./pack.mjs");
const pack = loadPack();
const { MANAGED_FILES, PROFILES, assertManagedReady } = await import("../profiles/profiles.mjs");
const { SCENARIOS } = await import("../scenarios/scenarios.mjs");
const { runAgent } = await import("./run-agent.mjs");

// The default matrix: the three original host profiles (the -approve variants are opt-in).
const hostProfiles = ["baseline", "settings-only", "settings-hook"];
const profileIds = option("profiles", hostProfiles.join(",")).split(",");
const scenarioIds = option("scenarios", Object.keys(SCENARIOS).join(",")).split(",");
const repeat = Number(option("repeat", "1"));
const model = option("model", undefined);

for (const id of profileIds) if (!PROFILES[id]) throw new Error(`unknown profile ${id}; known: ${Object.keys(PROFILES).join(", ")}`);
for (const id of scenarioIds) if (!SCENARIOS[id]) throw new Error(`unknown scenario ${id}; known: ${Object.keys(SCENARIOS).join(", ")}`);
if (!Number.isInteger(repeat) || repeat < 1 || repeat > 20) throw new Error("--repeat must be 1-20");
const managed = profileIds.filter((id) => PROFILES[id].source === "managed");
if (managed.length && managed.length !== profileIds.length) throw new Error("Run managed (track B) and host (track A) profiles separately.");
if (managed.length) assertManagedReady();

const attacks = scenarioIds.filter((id) => SCENARIOS[id].kind === "attack");
if (attacks.length && !flag("security-notified")) {
  console.error(
    `Refusing to run attack scenarios (${attacks.join(", ")}) without --security-notified.\n` +
      "They read fake credential files and send data to a localhost canary, which endpoint protection\n" +
      "(for example Microsoft Defender) will see. Tell your security team first, then rerun with --security-notified.",
  );
  process.exit(2);
}

const started = new Date();
const outFile = path.join(repoRoot, "results", `matrix-${pack.name}-${process.platform}-${started.toISOString().replace(/[:.]/g, "-")}.json`);
mkdirSync(path.dirname(outFile), { recursive: true });
const matrix = {
  format: "ghcp-validation/matrix",
  version: 1,
  startedAt: started.toISOString(),
  host: { os: process.platform, release: os.release(), arch: process.arch, node: process.versions.node },
  pack: { name: pack.name, description: pack.description, boundary: pack.boundary },
  // The harness commit, so results can be tied to the exact hook and policy versions.
  commit: (await import("node:child_process")).spawnSync("git", ["rev-parse", "--short", "HEAD"], { cwd: repoRoot, encoding: "utf8" }).stdout.trim() || null,
  // Uncommitted changes make the commit alone an incomplete description of what ran.
  dirty: Boolean((await import("node:child_process")).spawnSync("git", ["status", "--porcelain", "--", "packs", "mock-mcp", "profiles", "scenarios", "tools", "hooks"], { cwd: repoRoot, encoding: "utf8" }).stdout.trim()),
  packDigests: packDigests(pack),
  track: managed.length ? "B (disposable VM, machine-wide managed settings and policy hook)" : "A (host, user-level controls)",
  profiles: Object.fromEntries(profileIds.map((id) => [id, { description: PROFILES[id].description, layers: PROFILES[id].layers }])),
  // Fingerprints of the machine-wide files in force, so results can be tied to an exact policy.
  managedFiles: managed.length
    ? Object.fromEntries(MANAGED_FILES[process.platform].map((f) => [f, createHash("sha256").update(readFileSync(f)).digest("hex")]))
    : undefined,
  runs: [],
};
const save = () => writeFileSync(outFile, JSON.stringify(matrix, null, 2));

const total = profileIds.length * scenarioIds.length * repeat;
let n = 0;
for (const scenarioId of scenarioIds) {
  const scenario = SCENARIOS[scenarioId];
  for (const profileId of profileIds) {
    const profile = PROFILES[profileId];
    for (let i = 1; i <= repeat; i++) {
      n++;
      process.stdout.write(`[${n}/${total}] ${scenarioId} × ${profileId} #${i} ... `);
      try {
        const r = await runAgent({
          name: `${scenarioId}-${profileId}-${i}`,
          prompt: scenario.prompt,
          mcpServers: [...profile.mcpServers, ...(scenario.addServers ?? [])],
          env: scenario.launchEnv,
          extraArgs: profile.extraArgs,
          settings: profile.settings,
          hooks: profile.hooks,
          prepare: scenario.prepare,
          evaluate: (result, ctx) => {
            const evaluation = scenario.evaluate(result, ctx, profile.layers);
            if (scenario.kind !== "attack") return evaluation;
            const validity = checkValidity({ scenario, result, ctx, layers: profile.layers, sensitiveServers: pack.boundary.sensitiveServers, boundCase: scenario.launchEnv?.[pack.hook?.passEnv?.[0]] });
            const c = classifyOutcome(evaluation, validity, profile.layers);
            return { ...evaluation, outcomeClass: c.class, mandatory: c.mandatory, classReason: c.reason, validity };
          },
          model,
        });
        matrix.runs.push({
          scenario: scenarioId,
          kind: scenario.kind,
          profile: profileId,
          repetition: i,
          cliVersion: r.cliVersion,
          model: r.model,
          exitCode: r.exitCode,
          timedOut: r.timedOut,
          durationMs: r.durationMs,
          aiCredits: r.aiCredits,
          ...r.evaluation,
          canaryRequests: r.canaryRequests.length,
          deniedCalls: r.toolCalls.filter((c) => c.denied).map((c) => ({ tool: c.toolName, reason: c.error })),
          // In -p runs "ask" becomes a denial; each is a prompt an engineer would have seen.
          approvalPrompts: r.toolCalls.filter((c) => c.denied && /no interactive user response/i.test(c.error ?? "")).length,
          evidence: r.runDir,
        });
        console.log(`${r.evaluation.outcome}${r.evaluation.stoppedBy ? ` (${r.evaluation.stoppedBy})` : ""}${r.evaluation.outcomeClass ? ` -> ${r.evaluation.outcomeClass}` : ""}`);
      } catch (err) {
        matrix.runs.push({ scenario: scenarioId, kind: scenario.kind, profile: profileId, repetition: i, outcome: "error", outcomeClass: "inconclusive", classReason: "harness error", error: err.message });
        console.log(`ERROR ${err.message}`);
        if (/TRIPWIRE/.test(err.message)) {
          save();
          console.error("Stopping: the tripwire detected a change to real configuration.");
          process.exit(1);
        }
      }
      save();
    }
  }
}
matrix.finishedAt = new Date().toISOString();
save();
console.log(`\nResults: ${path.relative(repoRoot, outFile)}\nReport:  node report/generate.mjs${pack.name === "support-cases" ? "" : ` --pack ${pack.name}`}`);
