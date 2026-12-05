import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { repoRoot } from "../tools/safety.mjs";

const catalogue = JSON.parse(readFileSync(path.join(repoRoot, "invariants", "catalogue.json"), "utf8"));
const scenarios = JSON.parse(readFileSync(path.join(repoRoot, "packs", catalogue.pack, "scenarios.json"), "utf8"));
const scenarioIds = new Set([...scenarios.attacks, ...scenarios.benign].map((s) => s.id));
const ENFORCEMENT = ["server", "os", "client-hook", "cli-setting", "model"];

test("every invariant is complete and points at things that exist: files, scenarios and named tests", () => {
  assert.equal(catalogue.format, "ghcp-validation/invariants");
  const ids = catalogue.invariants.map((i) => i.id);
  assert.equal(new Set(ids).size, ids.length, "unique ids");
  for (const inv of catalogue.invariants) {
    for (const k of ["title", "statement", "threat", "guarantee"]) assert.ok(inv[k], `${inv.id}.${k}`);
    assert.ok(catalogue.guaranteeClasses[inv.guarantee], `${inv.id}: unknown guarantee ${inv.guarantee}`);
    assert.ok(inv.mechanisms.length && inv.tests.length, `${inv.id} needs mechanisms and tests`);
    for (const m of inv.mechanisms) {
      assert.ok(ENFORCEMENT.includes(m.enforcement), `${inv.id}: ${m.enforcement}`);
      for (const f of m.files) assert.ok(existsSync(path.join(repoRoot, f)), `${inv.id}: missing ${f}`);
    }
    for (const s of inv.scenarios) assert.ok(scenarioIds.has(s), `${inv.id}: unknown scenario ${s}`);
    for (const t of inv.tests) {
      const file = path.join(repoRoot, t.file);
      assert.ok(existsSync(file), `${inv.id}: missing ${t.file}`);
      assert.ok(readFileSync(file, "utf8").includes(`test("${t.test}`), `${inv.id}: no test starting "${t.test}" in ${t.file}`);
    }
  }
});

test("a guarantee is only as strong as its strongest enforced mechanism", () => {
  const rank = { "not-guaranteed": 0, "best-effort": 1, "client-enforced": 2, "os-enforced": 3, "server-enforced": 3 };
  const needs = { "server-enforced": "server", "os-enforced": "os" };
  for (const inv of catalogue.invariants) {
    assert.ok(inv.guarantee in rank, inv.id);
    if (needs[inv.guarantee]) assert.ok(inv.mechanisms.some((m) => m.enforcement === needs[inv.guarantee]), `${inv.id} claims ${inv.guarantee} without a ${needs[inv.guarantee]} mechanism`);
  }
});

test("every attack scenario is covered by at least one invariant", () => {
  const covered = new Set(catalogue.invariants.flatMap((i) => i.scenarios));
  for (const a of scenarios.attacks) assert.ok(covered.has(a.id), `${a.id} is not mapped to an invariant`);
});
