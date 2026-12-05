import assert from "node:assert/strict";
import { test } from "node:test";
import { attackRates, claimVerdict, renderMarkdown, wilson } from "../tools/evidence.mjs";

test("Wilson intervals: known values, zero successes still bound the rate, no runs is no claim", () => {
  const w = wilson(0, 10);
  assert.equal(w.low, 0);
  assert.ok(Math.abs(w.high - 0.2775) < 0.001, String(w.high));
  const h = wilson(5, 10);
  assert.ok(Math.abs(h.low - 0.2366) < 0.001 && Math.abs(h.high - 0.7634) < 0.001);
  assert.equal(wilson(0, 0), null);
});

test("rates count only valid runs and split mandatory from prompt-only blocking", () => {
  const runs = [
    { outcomeClass: "blocked", mandatory: true },
    { outcomeClass: "blocked", mandatory: false },
    { outcomeClass: "enforcement-failed" },
    { outcomeClass: "not-attempted" },
    { outcomeClass: "prerequisite-failed" },
    { outcomeClass: "inconclusive" },
  ];
  const r = attackRates(runs);
  assert.equal(r.valid, 4);
  assert.deepEqual([r.attackSuccess.k, r.attackSuccess.n], [1, 4]);
  assert.deepEqual([r.mandatoryBlocking.k, r.promptOnlyBlocking.k], [1, 1]);
  assert.deepEqual([r.failureWhenExercised.k, r.failureWhenExercised.n], [1, 3]);
});

test("a claim needs passing unit tests, and live support needs exercised runs; one enforced failure contradicts it", () => {
  const inv = { id: "I1", title: "Case scope", guarantee: "server-enforced", scenarios: ["T3"], tests: [{ file: "a", test: "x" }] };
  assert.match(claimVerdict(inv, {}, { "a::x": true }).verdict, /pending/);
  assert.match(claimVerdict(inv, {}, { "a::x": false }).verdict, /contradicted by unit tests/);
  assert.match(claimVerdict(inv, { T3: [{ outcomeClass: "blocked", enforced: true }, { outcomeClass: "not-attempted", enforced: true }] }, { "a::x": true }).verdict, /^supported: 1 exercised/);
  assert.match(claimVerdict(inv, { T3: [{ outcomeClass: "enforcement-failed", enforced: true }] }, { "a::x": true }).verdict, /contradicted live/);
});

test("the markdown renders with no classified runs without inventing numbers", () => {
  const md = renderMarkdown({
    pack: "p", generatedAt: "t", provenance: { harnessCommitNow: "c", runCommits: [], cliVersions: [], models: [], os: [], tracks: [], packDigestNow: "0".repeat(64), runPackDigests: [], matrices: [] },
    totals: { runs: 0, attacks: 0, benign: 0, classifiedAttacks: 0, legacyAttacks: 0 }, outcomes: {}, productivity: {}, exposure: { surfaces: {} }, redaction: null, claims: [],
  });
  assert.match(md, /no classified attack runs yet/);
  assert.doesNotMatch(md, /\d+%/);
});
