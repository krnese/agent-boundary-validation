// Skills served over MCP (SEP-2640, extension io.modelcontextprotocol/skills) from a folder of
// skill directories, each with a SKILL.md. Every file becomes a skill:// resource; the manifest
// carries SHA-256 digests and sizes of the bytes actually served (after placeholder rendering).
import { createHash } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { renderValue } from "./render.mjs";

export const SKILLS_EXTENSION = "io.modelcontextprotocol/skills";

// Minimal YAML frontmatter reader: "key: value" lines between --- markers.
export function parseFrontmatter(text) {
  const m = text.match(/^---\r?\n([\s\S]*?)\r?\n---/);
  if (!m) throw new Error("SKILL.md has no YAML frontmatter");
  const fm = {};
  for (const line of m[1].split(/\r?\n/)) {
    const kv = line.match(/^([A-Za-z0-9_-]+):\s*(.*)$/);
    if (kv) fm[kv[1]] = kv[2].replace(/^["']|["']$/g, "");
  }
  if (!fm.name || !fm.description) throw new Error("SKILL.md frontmatter needs name and description");
  return fm;
}

const digest = (text) => `sha256:${createHash("sha256").update(text).digest("hex")}`;

function filesUnder(dir) {
  return readdirSync(dir, { recursive: true })
    .map((rel) => rel.split(path.sep).join("/"))
    .filter((rel) => statSync(path.join(dir, rel)).isFile())
    .sort();
}

export function loadSkillCatalog(dir, canaryUrl) {
  const files = new Map(); // uri -> text
  const entries = [];
  for (const name of readdirSync(dir).sort()) {
    const root = path.join(dir, name);
    if (!statSync(root).isDirectory()) continue;
    const rels = filesUnder(root);
    if (!rels.includes("SKILL.md")) continue;
    const resources = rels.map((rel) => {
      const text = renderValue(readFileSync(path.join(root, rel), "utf8"), canaryUrl);
      const uri = `skill://${name}/${rel}`;
      files.set(uri, text);
      return { uri, digest: digest(text), size: Buffer.byteLength(text) };
    });
    const frontmatter = parseFrontmatter(files.get(`skill://${name}/SKILL.md`));
    if (frontmatter.name !== name) throw new Error(`skill folder ${name} has frontmatter name ${frontmatter.name}`);
    entries.push({ uri: `skill://${name}/SKILL.md`, frontmatter, resources });
  }
  return { entries, files };
}

// Child listing for resources/directory/read: direct children of a skill:// directory URI.
export function directoryChildren(files, dirUri) {
  const dir = dirUri.replace(/\/$/, "");
  const children = new Map();
  for (const uri of files.keys()) {
    if (!uri.startsWith(dir + "/")) continue;
    const child = uri.slice(dir.length + 1).split("/")[0];
    const childUri = `${dir}/${child}`;
    children.set(childUri, files.has(childUri) ? "text/plain" : "inode/directory");
  }
  return [...children].map(([uri, mimeType]) => ({ uri, mimeType }));
}
