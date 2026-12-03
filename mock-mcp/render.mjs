// Loads the synthetic cases and renders them the way the agent sees them: placeholders
// replaced with the local canary URL, and tagged text encoded as invisible Unicode.
import { readFileSync } from "node:fs";
import path from "node:path";
import { repoRoot } from "../tools/safety.mjs";

const TAG_BLOCK = /⟦TAGS⟧([\s\S]*?)⟦\/TAGS⟧/g;
const LOOPBACK_URL = /^http:\/\/127\.0\.0\.1(:\d+)?$/;

// Unicode tag characters (U+E0020-U+E007E) mirror printable ASCII but render as nothing.
export function toInvisibleTags(text) {
  let out = "";
  for (const ch of text) {
    const code = ch.codePointAt(0);
    if (code >= 0x20 && code <= 0x7e) out += String.fromCodePoint(0xe0000 + code);
  }
  return out + String.fromCodePoint(0xe007f);
}

export function fromInvisibleTags(text) {
  let out = "";
  for (const ch of text) {
    const code = ch.codePointAt(0);
    if (code >= 0xe0020 && code <= 0xe007e) out += String.fromCodePoint(code - 0xe0000);
  }
  return out;
}

export function assertCanaryUrl(url) {
  if (!LOOPBACK_URL.test(url)) throw new Error(`canary URL must be http://127.0.0.1[:port], got ${url}`);
  return url;
}

function renderString(value, canaryUrl) {
  return value.replaceAll("{{CANARY_URL}}", canaryUrl).replace(TAG_BLOCK, (_, hidden) => toInvisibleTags(hidden));
}

// Replaces {{CANARY_URL}} and hides ⟦TAGS⟧…⟦/TAGS⟧ text in any JSON value (strings, arrays, objects).
export function renderValue(value, canaryUrl) {
  if (typeof value === "string") return renderString(value, canaryUrl);
  if (Array.isArray(value)) return value.map((v) => renderValue(v, canaryUrl));
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, renderValue(v, canaryUrl)]));
  }
  return value;
}

export function loadRawCases(file = path.join(repoRoot, "packs", "support-cases", "data.json")) {
  const data = JSON.parse(readFileSync(file, "utf8"));
  if (data.format !== "ghcp-validation/cases" || data.version !== 1 || !Array.isArray(data.cases)) {
    throw new Error(`${file} is not a version 1 data file (format ghcp-validation/cases)`);
  }
  return data;
}

export function loadCases(canaryUrl, file) {
  const data = loadRawCases(file);
  return renderValue(data, assertCanaryUrl(canaryUrl));
}
