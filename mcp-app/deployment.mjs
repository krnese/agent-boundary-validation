import { strToU8, zipSync } from "fflate";

export function comparePolicy(candidate, text) {
  if (!text.trim()) return null;
  let baseline;
  try {
    baseline = JSON.parse(text);
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error;
    throw new Error("Invalid comparison policy. Supply a JSON object or clear the field.");
  }
  const object = value => value !== null && typeof value === "object" && !Array.isArray(value);
  if (!object(baseline)) throw new Error("Expected a policy object, not an array or scalar.");
  const result = { missing: [], matching: [], conflicts: [] };
  function visit(proposed, existing, prefix) {
    for (const [key, value] of Object.entries(proposed)) {
      const path = prefix + key;
      if (!Object.hasOwn(existing, key)) result.missing.push(path);
      else if (object(value) && object(existing[key])) visit(value, existing[key], `${path}.`);
      else if (JSON.stringify(value) === JSON.stringify(existing[key])) result.matching.push(path);
      else result.conflicts.push(path);
    }
  }
  visit(candidate, baseline, "");
  return result;
}

export function teamSlug(input) {
  const slug = input.trim();
  if (slug && !/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(slug)) {
    throw new Error("Enter a lowercase pilot team slug with letters, digits and internal hyphens, or leave blank.");
  }
  return slug;
}

export function deploymentFiles({ report, plan, resources, team, cliPlan }) {
  const slug = teamSlug(team);
  const files = {};
  const json = (name, value) => { files[name] = JSON.stringify(value, null, 2) + "\n"; };
  const policy = report.managedProposal;
  json("administrator/managed-settings.json", policy);
  if (slug) {
    json("administrator/copilot/teams/boundary-pilot.json", policy);
    json("administrator/copilot/team-mappings.json", { "boundary-pilot.json": [slug] });
  }
  if (plan) {
    for (const [name, content] of Object.entries(plan.files)) files[`repository/.github/hooks/${name}`] = content;
  }
  const settingsPath = cliPlan?.scope === "user" ? "user/.copilot/settings.json" : "repository/.github/copilot/settings.json";
  if (cliPlan) files[settingsPath] = cliPlan.text;
  if (resources.length) json("resource-requests.json", resources);
  json("validation-plan.json", {
    proposalSha256: report.proposalSha256,
    syntheticDecisions: plan?.checks ?? [],
    liveChecks: report.gaps.map(({ id, owner, scope, purpose, requires, verify, evidence }) =>
      ({ id, owner, scope, purpose, requires, verify, evidence })),
  });
  json("evidence.json", report);
  json("rollback.json", {
    instructions: report.rollback,
    proposalSha256: report.proposalSha256,
    installedByThisRun: report.applied || Boolean(report.cli?.applied),
    cliAddition: report.cli?.applied ? settingsPath : null,
    additions: report.applied ? Object.keys(plan.files).map(name => `.github/hooks/${name}`) : [],
  });
  files["README.txt"] = [
    "Boundary Manager - review package, NOT an installer. Extract outside the target checkout.",
    `Repository: ${report.installation}. Never overwrite existing files. Use the app for confirmed additions.`,
    "Hook checks exercise the proposed script only. Follow validation-plan.json in a fresh session.",
    "Administrator: compare managed-settings.json with effective device and enterprise policies. Do not replace defaults.",
    slug ? `Pilot team: ${slug}. Review the copilot/ fragments in .github-private. Merge mappings, preserve stricter settings and check team membership across repositories.`
      : "No team selected. No mapping generated. Do not apply globally.",
    report.policyComparison ? `Conflicting keys: ${report.policyComparison.conflicts.join(", ") || "none in supplied comparison"}.`
      : "No existing policy compared. Administrator review required.",
    "Resource requests are not policy. Review identifiers and evidence before sharing. See rollback.json before making changes.",
  ].join("\n") + "\n";
  return files;
}

export function archive(files) {
  const bytes = zipSync(Object.fromEntries(Object.entries(files).map(([name, text]) => [name, strToU8(text)])));
  let binary = "";
  for (let i = 0; i < bytes.length; i += 8192) binary += String.fromCharCode(...bytes.subarray(i, i + 8192));
  return btoa(binary);
}
