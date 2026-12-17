import { z } from "zod";
import { clients, get, hookMap, keys, policy, set, support, teamKey, tiers, validate } from "./schema.mjs";

const unionKeys = new Set(["permissions.ask", "permissions.deny", "deniedMcpServers",
  "sandbox.userPolicy.filesystem.deniedPaths", "sandbox.userPolicy.network.blockedHosts"]);
const intersectionKeys = new Set(["permissions.allow", "allowedMcpServers",
  "sandbox.userPolicy.filesystem.readonlyPaths", "sandbox.userPolicy.filesystem.readwritePaths"]);
const equal = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const contains = (items, value) => items.some(item => equal(item, value));
const union = (a, b) => [...a, ...b.filter(item => !contains(a, item))];
const intersection = (a, b) => a.filter(item => contains(b, item));
const object = v => v !== null && typeof v === "object" && !Array.isArray(v);

// Fragments build a single file. Conflicting scalars never silently replace an earlier choice.
function combine(a, b, path = "") {
  if (a === undefined || equal(a, b)) return b;
  if (unionKeys.has(path)) return union(a, b);
  if (intersectionKeys.has(path)) return intersection(a, b);
  if (object(a) && object(b)) {
    const result = { ...a };
    for (const [key, value] of Object.entries(b)) {
      result[key] = combine(Object.hasOwn(a, key) ? a[key] : undefined, value, path ? `${path}.${key}` : key);
    }
    return result;
  }
  throw new Error(`Conflicting fragments at ${path}. Resolve before review.`);
}

export function compose(...fragments) {
  return policy(fragments.reduce((value, fragment) => combine(value, policy(fragment)), {}));
}

export function teamProfile(candidate) {
  const team = {};
  for (const key of keys) {
    const value = get(candidate, key);
    if (value !== undefined && teamKey(key)) set(team, key, value);
  }
  return team;
}

const scenario = z.strictObject({
  fragments: z.array(z.unknown()).default([]), enterprise: z.unknown().optional(),
  teams: z.record(z.string().regex(/^[a-z0-9]+(?:-[a-z0-9]+)*$/), z.unknown()).default({}),
  device: z.unknown().optional(), hooks: z.unknown().optional(),
});

function mergeValues(key, values, teams, warnings) {
  if (values.every(v => equal(v, values[0]))) return values[0];
  if (unionKeys.has(key)) return values.reduce(teams ? intersection : union);
  if (intersectionKeys.has(key)) return values.reduce(teams ? union : intersection);
  if (tiers[key]) {
    const ranks = values.map(v => tiers[key].indexOf(v));
    return tiers[key][teams ? Math.max(...ranks) : Math.min(...ranks)];
  }
  if (teams && key === "model" && values.includes("unmanaged")) return "unmanaged";
  if ((key === "enabledPlugins" || (!teams && key.startsWith("sandbox"))) && values.every(object)) {
    const result = {};
    for (const field of new Set(values.flatMap(Object.keys))) {
      const parts = values.filter(v => Object.hasOwn(v, field)).map(v => v[field]);
      const value = mergeValues(`${key}.${field}`, parts, teams, warnings);
      if (value !== undefined) result[field] = value;
    }
    return result;
  }
  if (!teams && key.startsWith("sandbox.") && values.every(v => typeof v === "boolean")) {
    return ["sandbox.enabled", "sandbox.failIfUnavailable", "sandbox.sandboxMcpServers", "sandbox.sandboxLspServers"].includes(key);
  }
  if (!teams && key === "strictPluginOnlyCustomization") {
    return values.includes(true) || values.filter(Array.isArray).reduce(union, []);
  }
  warnings.push(`${key}: unresolved ${teams ? "team overlap" : "source conflict"}; omitted from simulation.`);
}

export function simulate(enterprise, teams, device, client, proposed = {}) {
  const effective = {};
  const trace = [];
  const warnings = [];
  for (const key of [...keys, "allowManagedHooksOnly", "allowManagedMcpServersOnly"]) {
    const base = get(enterprise, key);
    const override = object(base) && Object.hasOwn(base, "overridable");
    const members = teams.map(team => get(team, key)).filter(v => v !== undefined);
    const local = get(device, key);
    const addition = get(proposed, key);
    if (base === undefined && !members.length && local === undefined && addition === undefined) continue;
    const coverage = keys.includes(key) ? support(key, client) : client === "CLI" ? "device only" : "unlisted";
    const replace = override && members.length > 0;
    const source = [base === undefined ? null : replace ? "overridden" : "inherited",
      members.length ? `${members.length} team(s)` : null, local === undefined ? null : "device",
      addition === undefined ? null : "proposed"].filter(Boolean).join(", ");
    trace.push({ key, source, coverage });
    if (coverage === "unsupported") {
      warnings.push(`${key}: unsupported on ${client}.`);
      continue;
    }
    if (coverage === "unlisted") warnings.push(`${key}: verify client support.`);
    const values = [];
    if (base !== undefined && !replace) values.push(override ? base.overridable : base);
    if (members.length) {
      const combined = mergeValues(key, members, true, warnings);
      if (combined === undefined) continue;
      if (members.length > 1 && members.some(v => !equal(v, combined))) warnings.push(`${key}: team overlap changes the result.`);
      values.push(combined);
    }
    if (local !== undefined) values.push(local);
    if (addition !== undefined) values.push(addition);
    const result = mergeValues(key, values, false, warnings);
    if (result !== undefined && result !== "unmanaged") set(effective, key, result);
  }
  const p = effective.permissions ?? {};
  if (p.defaultMode === "allow-all" && p.disableBypassPermissionsMode ||
      p.defaultMode === "assisted" && p.disableAssistedPermissionsMode) {
    warnings.push("Default permission mode blocked; expect manual approval.");
  }
  if (p.allow?.some(v => p.deny?.includes(v) || p.ask?.includes(v)) || p.ask?.some(v => p.deny?.includes(v))) {
    warnings.push("Overlapping permission selectors: deny precedes ask, then allow.");
  }
  if (effective.allowedMcpServers?.some(v => contains(effective.deniedMcpServers ?? [], v))) {
    warnings.push("Overlapping MCP matchers: denial takes priority.");
  }
  const strict = effective.strictPluginOnlyCustomization;
  if (device.allowManagedHooksOnly || strict === true || strict?.includes?.("hooks")) warnings.push("Standalone repository hooks may be blocked.");
  if (device.sandbox?.learningMode === "allow") warnings.push("Learning mode allow is Windows native management only; not normal enforcement.");
  if (effective.sandbox?.failIfUnavailable && !effective.sandbox.enabled) warnings.push("Mandatory sandbox requires enabled: true.");
  if (effective.telemetry?.enabled && !effective.telemetry.endpoint) warnings.push("Verify the telemetry destination before rollout.");
  if (effective.telemetry?.captureContent || Object.values(effective.telemetry?.capture ?? {}).includes(true)) warnings.push("Review telemetry capture and retention before promotion.");
  return { effective, trace, warnings };
}

export function design(preset, input = {}, slug = "", client = "CLI") {
  const config = validate(scenario, input, "Composition");
  if (!clients.includes(client)) throw new Error("Choose a supported client.");
  const candidate = compose(preset, ...config.fragments);
  const enterprise = policy(config.enterprise === undefined ? {} : config.enterprise, "enterprise");
  const device = policy(config.device === undefined ? {} : config.device, "device");
  const hooks = hookMap(config.hooks === undefined ? {} : config.hooks);
  const teams = Object.fromEntries(Object.entries(config.teams).map(([team, value]) => [team, policy(value, "team")]));
  if (slug && Object.hasOwn(teams, slug)) throw new Error("Pilot slug already used in additional teams.");
  const members = Object.values(teams);
  if (slug) members.push(teamProfile(candidate));
  const preview = simulate(enterprise, members, device, client, slug ? {} : candidate);
  if (Object.keys(hooks).length && client !== "CLI") {
    preview.warnings.push("Hook support differs outside the CLI. Check each event, transport and execution environment.");
  }
  if (Object.keys(hooks).length && (hooks.notification || hooks.permissionRequest) && client.startsWith("Cloud")) {
    preview.warnings.push("Cloud notifications and interactive permission requests cannot be relied on.");
  }
  if (client === "VS Code" && (preview.effective.sandbox || preview.effective.permissions)) {
    preview.warnings.push("Verify Agent Host support for the sandbox and granular permission rules in this session.");
  }
  if (preview.effective.sandbox?.userPolicy?.network?.allowLocalNetwork === false &&
      ["proxy", "allowedHosts", "blockedHosts"].some(k => preview.effective.sandbox.userPolicy.network[k] !== undefined)) {
    preview.warnings.push("Windows proxy and host rules require local network access. Review before rollout.");
  }
  if (slug) {
    const excluded = keys.filter(k => !teamKey(k) && get(candidate, k) !== undefined);
    if (excluded.length) preview.warnings.push(`Outside pilot team scope: ${excluded.join(", ")}. Review separately.`);
  }
  return { candidate, teams, hooks, device, preview };
}
