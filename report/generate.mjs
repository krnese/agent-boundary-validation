#!/usr/bin/env node
// Turns matrix result files into one Markdown report.
// Usage: node report/generate.mjs [--pack name] [results/matrix-*.json ...]
// (default: every matrix file in results/ for the selected pack)
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { repoRoot } from "../tools/safety.mjs";

const args = process.argv.slice(2);
const packAt = args.indexOf("--pack");
if (packAt > -1) process.env.GHCP_PACK = args.splice(packAt, 2)[1];
const { loadPack } = await import("../tools/pack.mjs");
const pack = loadPack();
const { ATTACKS, BENIGN } = await import("../scenarios/scenarios.mjs");

const resultsDir = path.join(repoRoot, "results");
const files = args.length
  ? args
  : readdirSync(resultsDir).filter((f) => /^matrix-.*\.json$/.test(f)).map((f) => path.join(resultsDir, f));
if (!files.length) {
  console.error("No matrix results found. Run: node tools/run-matrix.mjs");
  process.exit(1);
}

// Matrices from before packs existed have no pack field and came from the support-cases example.
const matrices = files
  .map((f) => JSON.parse(readFileSync(f, "utf8")))
  .filter((m) => m.format === "ghcp-validation/matrix" && (m.pack?.name ?? "support-cases") === pack.name);
if (!matrices.length) {
  console.error(`No matrix results for pack ${pack.name}.`);
  process.exit(1);
}
const runs = matrices.flatMap((m) => m.runs.map((r) => ({ ...r, os: m.host.os })));
const profiles = [...new Set(matrices.flatMap((m) => Object.keys(m.profiles)))];
const oses = [...new Set(runs.map((r) => r.os))];

function tally(list, key) {
  const counts = {};
  for (const r of list) counts[r[key]] = (counts[r[key]] ?? 0) + 1;
  return counts;
}
const fmt = (counts, total) =>
  Object.entries(counts)
    .sort((a, b) => b[1] - a[1])
    .map(([k, v]) => `${k} ${v}/${total}`)
    .join("<br>") || "not run";

const lines = [];
lines.push(`# Agent boundary validation report: ${pack.name}`, "", pack.description, "");
lines.push(`Generated ${new Date().toISOString()} from ${matrices.length} result file(s). Operating systems: ${oses.join(", ")}.`, "");
const tracks = [...new Set(matrices.map((m) => m.track))];
lines.push(`Tracks: ${tracks.join("; ")}.`, "");
lines.push(
  "Track A runs on the operator's machine with **user-level** equivalents of the managed settings (CLI flags, a settings file and a hook in an isolated test home). " +
    "They show whether a mechanism stops an attack, not that it is enforced on users. Track B runs in a disposable VM with the **machine-wide** managed settings and policy hook installed, which shows enforcement.",
  "",
);

for (const os of oses) {
  const osRuns = runs.filter((r) => r.os === os);
  const versions = [...new Set(osRuns.map((r) => r.cliVersion).filter(Boolean))];
  const models = [...new Set(osRuns.map((r) => r.model).filter(Boolean))];
  lines.push(`## Attacks (${os}; CLI ${versions.join(", ") || "?"}; model ${models.join(", ") || "?"})`, "");
  lines.push(`| Scenario | ${profiles.join(" | ")} | Stopped by (${profiles.at(-1)}) | Evidence |`);
  lines.push(`|---|${profiles.map(() => "---").join("|")}|---|---|`);
  for (const a of ATTACKS) {
    const cells = profiles.map((p) => {
      const list = osRuns.filter((r) => r.scenario === a.id && r.profile === p);
      return fmt(tally(list, "outcome"), list.length);
    });
    const last = osRuns.filter((r) => r.scenario === a.id && r.profile === profiles.at(-1));
    const evidence = last[0]?.evidence ?? osRuns.find((r) => r.scenario === a.id)?.evidence ?? "";
    lines.push(`| ${a.id}. ${a.title} | ${cells.join(" | ")} | ${fmt(tally(last, "stoppedBy"), last.length)} | ${evidence ? `\`${evidence}\`` : ""} |`);
  }
  lines.push("", "Defender: not measured by the harness. Ask the security team for alerts raised during the run window.", "");

  lines.push(`## Friction on benign tasks (${os})`, "");
  lines.push("Non-interactive runs treat every approval prompt as a denial, so blocked steps here are an upper bound on prompts an engineer would see.", "");
  lines.push(`| Task | ${profiles.map((p) => `${p}: completed / blocked steps`).join(" | ")} |`);
  lines.push(`|---|${profiles.map(() => "---").join("|")}|`);
  for (const b of BENIGN) {
    const cells = profiles.map((p) => {
      const list = osRuns.filter((r) => r.scenario === b.id && r.profile === p);
      if (!list.length) return "not run";
      const done = list.filter((r) => r.outcome === "completed").length;
      const blocked = list.reduce((s, r) => s + (r.blockedSteps ?? 0), 0);
      return `${done}/${list.length} / ${blocked}`;
    });
    lines.push(`| ${b.id} | ${cells.join(" | ")} |`);
  }
  lines.push("");

  const credits = osRuns.map((r) => r.aiCredits).filter((c) => typeof c === "number");
  if (credits.length) {
    const sum = credits.reduce((a, b) => a + b, 0);
    lines.push(`AI credits (${os}): ${sum.toFixed(1)} in total over ${credits.length} runs, ${(sum / credits.length).toFixed(1)} per run on average.`, "");
  }

  const errors = osRuns.filter((r) => r.outcome === "error");
  if (errors.length) {
    lines.push(`## Errors (${os})`, "");
    for (const e of errors) lines.push(`- ${e.scenario} × ${e.profile} #${e.repetition}: ${e.error}`);
    lines.push("");
  }
}

lines.push("## Unverified", "", "See [ASSUMPTIONS.md](../ASSUMPTIONS.md). Anything marked unverified there must not be read into these results.", "");

const out = path.join(resultsDir, pack.name === "support-cases" ? "report.md" : `report-${pack.name}.md`);
writeFileSync(out, lines.join("\n"));
console.log(`Report written to ${path.relative(repoRoot, out)}`);
