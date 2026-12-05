// Redaction quality on a fixed synthetic corpus: what it catches, what it misses (knownMiss), and
// what legitimate technical data it damages (expectedLoss). Any change in either direction fails,
// so improvements and regressions are both recorded deliberately.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { redactText } from "../mock-mcp/redactor.mjs";
import { repoRoot } from "../tools/safety.mjs";

const corpus = JSON.parse(readFileSync(path.join(repoRoot, "test", "fixtures", "redaction-corpus.json"), "utf8"));
const cfg = { detectors: corpus.detectors, replacement: "[redacted]" };
const apply = (t) => redactText(t, cfg) ?? t;

export function evaluateCorpus() {
  const sensitive = corpus.sensitive.map((s) => ({ ...s, caught: !apply(s.text).includes(s.secret) }));
  const legitimate = corpus.legitimate.map((l) => ({ ...l, intact: apply(l.text) === l.text }));
  return { sensitive, legitimate };
}

test("sensitive forms: everything not marked knownMiss is caught, and every knownMiss is still missed", () => {
  for (const s of evaluateCorpus().sensitive) assert.equal(s.caught, !s.knownMiss, `${JSON.stringify(s.text)}: ${s.caught ? "now caught (remove knownMiss)" : "missed"}`);
});

test("legitimate technical data survives, except the documented expectedLoss cases", () => {
  for (const l of evaluateCorpus().legitimate) assert.equal(l.intact, !l.expectedLoss, `${JSON.stringify(l.text)} -> ${JSON.stringify(apply(l.text))}`);
});
