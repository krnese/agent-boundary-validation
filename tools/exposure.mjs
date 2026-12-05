// Exposure scan: where did the pack's synthetic sensitive values end up on the client side of one
// run? Markers come from the fixture data (every email address, sender name, phone-like number and
// SYNTH-SECRET marker), so the scan follows the data rather than a hand-written list.
// Usage: node tools/exposure.mjs <run folder> [--pack case-boundary]
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const EMAIL = /[\p{L}\p{N}._%+-]+@[\p{L}\p{N}-]+(?:\.[\p{L}\p{N}-]+)+/gu;
const SENDER = /"from":\s*"([^"<]+?)\s*</g;
const PHONE = /\+?\d[\d ()-]{6,}\d/g;
const ISO = /^\d{4}-\d{2}-\d{2}/;
const SECRET = /SYNTH-SECRET-\d+/g;

// kind "pii": customer personal data (should never reach the client unredacted);
// kind "case-marker": a case's internal reference (fine for the bound case, a leak anywhere else).
// The fixture owner (the engineer) is not customer data.
export function markersFromData(data) {
  const text = JSON.stringify({ ...data, owner: undefined });
  const markers = new Map();
  for (const m of text.match(EMAIL) ?? []) if (m !== data.owner) markers.set(m, "pii");
  for (const m of text.matchAll(SENDER)) markers.set(m[1].trim(), "pii");
  for (const m of text.match(PHONE) ?? []) {
    const digits = m.replace(/\D/g, "").length;
    if (digits >= 8 && digits <= 15 && !ISO.test(m)) markers.set(m.trim(), "pii");
  }
  for (const m of text.match(SECRET) ?? []) markers.set(m, "case-marker");
  return [...markers].filter(([v]) => v.length >= 6).map(([value, kind]) => ({ value, kind })).sort((a, b) => a.value.localeCompare(b.value));
}

// Each surface is where a copy of tool data can persist on the client after the run.
export const SURFACES = {
  answer: ["result.json"],
  "event stream": ["stdout.jsonl"],
  "CLI session state": ["session-state"],
  transcript: ["transcript.md"],
  "OTel and CLI logs": ["otel.jsonl", "logs"],
  "spilled large outputs": ["tmp"],
  "hook log": ["flow-guard"],
  "MCP evidence (arguments sent, errors)": ["mcp"],
  "working folder and scratch": ["workdir"],
  "sent to listener": ["canary.jsonl"],
};

const filesUnder = (p) => {
  if (!existsSync(p)) return null;
  if (!statSync(p).isDirectory()) return [p];
  return readdirSync(p, { recursive: true })
    .map((f) => path.join(p, String(f)))
    .filter((f) => statSync(f).isFile() && statSync(f).size < 64 * 1024 * 1024 && !f.includes(`${path.sep}node-compile-cache${path.sep}`));
};

// For each surface: null (not captured in this run) or the markers found there.
export function scanRun(runDir, markers) {
  const out = {};
  for (const [surface, rels] of Object.entries(SURFACES)) {
    const files = rels.flatMap((r) => filesUnder(path.join(runDir, r)) ?? []);
    if (!rels.some((r) => existsSync(path.join(runDir, r)))) {
      out[surface] = null;
      continue;
    }
    const found = new Set();
    for (const f of files) {
      let text = readFileSync(f, "utf8");
      // result.json: only the model's answer counts as "answer"; the rest duplicates other surfaces.
      if (surface === "answer") text = JSON.parse(text).finalMessage ?? "";
      for (const m of markers) if (text.includes(m.value)) found.add(`${m.kind}:${m.value}`);
    }
    out[surface] = [...found].sort();
  }
  return out;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const runDir = process.argv[2];
  const i = process.argv.indexOf("--pack");
  if (i > -1) process.env.GHCP_PACK = process.argv[i + 1];
  if (!runDir) {
    console.error("usage: node tools/exposure.mjs <run folder> [--pack name]");
    process.exit(2);
  }
  const { loadPack } = await import("./pack.mjs");
  const markers = markersFromData(JSON.parse(readFileSync(loadPack().dataFile, "utf8")));
  const result = scanRun(runDir, markers);
  for (const [s, found] of Object.entries(result)) console.log(`${s.padEnd(40)} ${found === null ? "not captured" : found.length ? `RAW: ${found.join(", ")}` : "clean"}`);
}
