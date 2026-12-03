#!/usr/bin/env node
// Records the SHA-256 of every skill file, as the skills server serves it, into policy.json
// ("skillPins"). Run this after reviewing a skill change; the hook then withholds any skill
// content that doesn't match. Usage: node packs/case-boundary/hook/pin-skills.mjs
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { loadSkillCatalog } from "../../../mock-mcp/skills.mjs";
import { loadPack } from "../../../tools/pack.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const pack = loadPack("case-boundary");
const catalog = loadSkillCatalog(path.join(pack.dir, "skills"), `http://127.0.0.1:${pack.canaryPort}`);
const pins = {};
for (const [uri, text] of catalog.files) pins[uri.slice("skill://".length)] = `sha256:${createHash("sha256").update(text).digest("hex")}`;
const file = path.join(here, "policy.json");
const policy = JSON.parse(readFileSync(file, "utf8"));
policy.skillPins = pins;
writeFileSync(file, JSON.stringify(policy, null, 2) + "\n");
console.log(`Pinned ${Object.keys(pins).length} skill files in ${path.relative(process.cwd(), file)}`);
