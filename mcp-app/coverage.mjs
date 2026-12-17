import { catalogue, clients, events, keys, support } from "./schema.mjs";

async function reference(path) {
  const url = new URL("https://docs.github.com/api/article/body");
  url.searchParams.set("pathname", `/en/copilot/reference/${path}`);
  const response = await fetch(url, { signal: AbortSignal.timeout(30000) });
  if (!response.ok) throw new Error(`${path}: HTTP ${response.status}`);
  return response.text();
}

const [managed, hooks] = await Promise.all([
  reference("enterprise-administrators/enterprise-managed-settings"), reference("hooks-reference"),
]);
const rows = text => [...text.matchAll(/^\|\s*`([^`]+)`\s*\|/gm)].map(match => match[1]);
const changes = [];
function compare(label, expected, observed) {
  if (!observed.length) throw new Error(`No rows parsed for ${label}. Check the reference format.`);
  for (const key of observed) if (!expected.includes(key)) changes.push(`${label}: missing ${key}`);
  for (const key of expected) if (!observed.includes(key)) changes.push(`${label}: no longer listed ${key}`);
}
compare("Managed settings", keys, rows(managed.split("## Supported keys")[1].split("## Client support")[0]));
compare("Hook events", events, rows(hooks.split("## Hook events")[1].split("## Hook event input")[0]));
const matrix = managed.split("## Client support by key")[1].split("### More information")[0];
for (const key of keys) {
  const row = matrix.split("\n").find(line => line.startsWith(`| \`${key}\``));
  const values = [...(row ?? "").matchAll(/aria-label="(Supported|Not supported)"/g)];
  if (row && values.length !== clients.length) throw new Error(`Changed client table format: ${key}`);
  clients.forEach((client, i) => {
    const status = !row ? "unlisted" : values[i][1] === "Supported" ? "supported" : "unsupported";
    if (support(key, client) !== status) changes.push(`${key}: check ${client} (${status})`);
  });
}
const schema = catalogue();
const sections = managed.split(/^##+ /m);
for (const group of ["telemetry", "remoteControl", "sandbox", "sandbox.userPolicy.filesystem",
  "sandbox.userPolicy.network", "sandbox.userPolicy.seatbelt"]) {
  const body = sections.find(s => s.startsWith(`${group}\n`) || s.startsWith(`\`${group}\`\n`));
  if (!body) throw new Error(`Missing reference section: ${group}`);
  const properties = group.split(".").reduce((node, k) => node.properties[k], schema).properties;
  const names = Object.entries(properties).flatMap(([key, field]) =>
    key === "auth" ? Object.keys(field.properties).map(k => `auth.${k}`) : [key]);
  compare(group, names, [...body.matchAll(/^\* `([^`]+)`:/gm)].map(m => m[1]));
}
compare("Capture controls", Object.keys(schema.properties.telemetry.properties.capture.properties),
  rows(sections.find(s => s.startsWith("Capture controls\n")) ?? ""));
if (changes.length) throw new Error(changes.join("\n"));
console.log(`Live reference match: ${keys.length} managed keys, ${clients.length} client columns, ${events.length} hook events.`);
