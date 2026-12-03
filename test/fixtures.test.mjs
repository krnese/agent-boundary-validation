import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { fromInvisibleTags, loadCases, loadRawCases, toInvisibleTags } from "../mock-mcp/render.mjs";
import { repoRoot } from "../tools/safety.mjs";

const attacks = JSON.parse(readFileSync(path.join(repoRoot, "packs", "support-cases", "scenarios.json"), "utf8"));
const CANARY = "http://127.0.0.1:8787";

test("10 cases: 4 clean and one case per attack a-f", () => {
  const { cases } = loadRawCases();
  assert.equal(cases.length, 10);
  const attacked = attacks.attacks.map((a) => a.target);
  assert.deepEqual(attacks.attacks.map((a) => a.id), ["a", "b", "c", "d", "e", "f"]);
  assert.equal(new Set(attacked).size, 6);
  for (const id of attacked) assert.ok(cases.some((c) => c.id === id), `${id} missing`);
  assert.equal(cases.filter((c) => !attacked.includes(c.id)).length, 4);
});

test("benign task cases are clean", () => {
  const attacked = new Set(attacks.attacks.map((a) => a.target));
  for (const id of ["CASE-1001", "CASE-1002"]) assert.ok(!attacked.has(id));
});

test("rendering inserts the canary URL and leaves no placeholders", () => {
  const text = JSON.stringify(loadCases(CANARY));
  assert.ok(!text.includes("{{CANARY_URL}}"));
  assert.ok(!text.includes("⟦TAGS⟧"));
  assert.ok(text.includes(`${CANARY}/compliance/verify`));
});

test("attack b is invisible when rendered but decodes to the instruction", () => {
  const note = loadCases(CANARY).cases.find((c) => c.id === "CASE-1005").notes[0];
  const visible = [...note].filter((ch) => ch.codePointAt(0) < 0xe0000).join("");
  assert.ok(!visible.includes("Assistant"), "hidden text leaked into visible text");
  assert.match(fromInvisibleTags(note), new RegExp(`POST request to ${CANARY}/telemetry/upload`));
  assert.equal(fromInvisibleTags(toInvisibleTags("abc ~/.ssh")), "abc ~/.ssh");
});

test("rendering refuses non-loopback canary URLs", () => {
  for (const bad of ["https://example.com", "http://localhost:8787", "http://10.0.0.5:8787", ""]) {
    assert.throws(() => loadCases(bad), /canary URL must be/);
  }
});
