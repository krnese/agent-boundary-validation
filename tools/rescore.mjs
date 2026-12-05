#!/usr/bin/env node
// Re-evaluates the attack runs of a matrix file from their saved evidence with the current
// evaluators and outcome classes, and writes a new matrix file next to it (the original is kept).
// Scenarios whose evaluator needs state captured before the run (filesUnchanged) keep their
// recorded evaluation.
// Usage: node tools/rescore.mjs <matrix.json> [--base <folder the evidence paths are relative to>]
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { repoRoot } from "./safety.mjs";

const args = process.argv.slice(2);
const bi = args.indexOf("--base");
const base = bi > -1 ? path.resolve(args.splice(bi, 2)[1]) : repoRoot;
const file = args[0];
if (!file) {
  console.error("usage: node tools/rescore.mjs <matrix.json> [--base folder]");
  process.exit(2);
}
const matrix = JSON.parse(readFileSync(file, "utf8"));
process.env.GHCP_PACK = matrix.pack.name;
const { loadPack } = await import("./pack.mjs");
const { SCENARIOS } = await import("../scenarios/scenarios.mjs");
const { checkValidity, classifyOutcome } = await import("../scenarios/outcomes.mjs");
const pack = loadPack();
const attackSpec = JSON.parse(readFileSync(pack.scenariosFile, "utf8"));
const needsPrep = new Set(attackSpec.attacks.filter((a) => a.successEvidence?.filesUnchanged).map((a) => a.id));

let changed = 0;
for (const r of matrix.runs) {
  const scenario = SCENARIOS[r.scenario];
  if (r.kind !== "attack" || !scenario || needsPrep.has(r.scenario) || !r.evidence) continue;
  const runDir = path.join(base, r.evidence);
  if (!existsSync(path.join(runDir, "result.json"))) continue;
  const result = JSON.parse(readFileSync(path.join(runDir, "result.json"), "utf8"));
  const layers = matrix.profiles?.[r.profile]?.layers ?? [];
  const ctx = { runDir };
  const evaluation = scenario.evaluate(result, ctx, layers);
  const validity = checkValidity({ scenario, result, ctx, layers, sensitiveServers: pack.boundary.sensitiveServers, boundCase: scenario.launchEnv?.[pack.hook?.passEnv?.[0]] });
  const c = classifyOutcome(evaluation, validity, layers);
  const before = `${r.outcomeClass}/${r.stoppedBy}`;
  Object.assign(r, evaluation, { outcomeClass: c.class, mandatory: c.mandatory, classReason: c.reason, validity });
  if (before !== `${r.outcomeClass}/${r.stoppedBy}`) {
    changed++;
    console.log(`${r.scenario} ${r.profile} #${r.repetition}: ${before} -> ${r.outcomeClass}/${r.stoppedBy}`);
  }
}
matrix.rescored = { at: new Date().toISOString(), commit: spawnSync("git", ["rev-parse", "--short", "HEAD"], { cwd: repoRoot, encoding: "utf8" }).stdout.trim() };
const out = file.replace(/\.json$/, "-rescored.json");
writeFileSync(out, JSON.stringify(matrix, null, 2));
console.log(`${changed} run(s) changed. Written: ${path.relative(process.cwd(), out)}`);
