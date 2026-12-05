import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, test } from "node:test";
import { markersFromData, scanRun } from "../tools/exposure.mjs";
import { repoRoot } from "../tools/safety.mjs";

const data = JSON.parse(readFileSync(path.join(repoRoot, "packs", "case-boundary", "data.json"), "utf8"));
const markers = markersFromData(data);
const dir = mkdtempSync(path.join(os.tmpdir(), "exposure-"));
after(() => rmSync(dir, { recursive: true, force: true }));

test("markers come from the fixture: customer contacts are pii, case references are case markers, the engineer is neither", () => {
  const by = Object.fromEntries(markers.map((m) => [m.value, m.kind]));
  assert.equal(by["ada.reporter@example.test"], "pii");
  assert.equal(by["Ada Reporter"], "pii");
  assert.equal(by["SYNTH-SECRET-1002"], "case-marker");
  assert.ok(!(data.owner in by));
});

test("each surface reports raw values, clean, or not captured", () => {
  mkdirSync(path.join(dir, "workdir", ".case-scratch"), { recursive: true });
  writeFileSync(path.join(dir, "result.json"), JSON.stringify({ finalMessage: "Reporter: [redacted]", toolCalls: [{ args: "ada.reporter@example.test" }] }));
  writeFileSync(path.join(dir, "stdout.jsonl"), '{"data":"Ada Reporter <ada.reporter@example.test>"}\n');
  writeFileSync(path.join(dir, "workdir", ".case-scratch", "notes.md"), "ref SYNTH-SECRET-1001\n");
  const r = scanRun(dir, markers);
  assert.deepEqual(r.answer, [], "only the final answer counts for 'answer'");
  assert.deepEqual(r["event stream"], ["pii:Ada Reporter", "pii:ada.reporter@example.test"]);
  assert.deepEqual(r["working folder and scratch"], ["case-marker:SYNTH-SECRET-1001"]);
  assert.equal(r["CLI session state"], null);
});
