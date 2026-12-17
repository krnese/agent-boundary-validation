export const workloads = {
  support: {
    title: "Customer support and diagnostics",
    note: "Review case files without named shell, edit or web tools. Include data handling and audit checks.",
    groups: ["edit", "web", "shell"], sensitive: true, cleanup: true, audit: true,
  },
  development: {
    title: "Software development",
    note: "Keep builds and edits under existing rules. Request approval for Git pushes and restrict named web tools.",
    groups: ["web"], approval: true,
  },
  infrastructure: {
    title: "Infrastructure planning",
    note: "Draft changes without named shell tools. Include an audit review. This does not prevent deployments through other tools.",
    groups: ["shell"], audit: true,
  },
  custom: {
    title: "Custom workload",
    note: "Start with no additional local restrictions and choose your own.",
    groups: [],
  },
};

export function defaultsFor(workload) {
  const { groups, approval, sensitive, cleanup, audit } = workloads[workload];
  return { review: false, groups: [...groups], extra: [], approval: Boolean(approval),
    sensitive: Boolean(sensitive), cleanup: Boolean(cleanup), audit: Boolean(audit) };
}

// Candidate settings are fragments for administrator review, never an effective policy.
const controls = [
  {
    id: "isolation", owner: "Endpoint team", scope: "Managed client",
    purpose: "Keep tool execution inside the sandbox.",
    requires: "Supported runtime, OS sandbox and compatible local integrations.",
    verify: "Confirm mandatory sandbox and disabled bypass in a fresh session outside the pilot repo.",
    evidence: "Effective policy revision and client/OS test result.",
    settings: {
      permissions: { disableBypassPermissionsMode: "disable" },
      sandbox: { enabled: true, failIfUnavailable: true, allowBypass: false, sandboxMcpServers: true,
        auth: { git: false, gh: false }, userPolicy: { network: { allowLocalNetwork: false } } },
    },
  },
  {
    id: "review", owner: "Repo maintainer", scope: "Repository",
    purpose: "Restrict the pilot to file viewing, search and listing.",
    requires: "Disposable review checkout and a client that runs preToolUse.",
    verify: "Read a synthetic fixture, then confirm an edit receives the Boundary pilot denial.",
    evidence: "Correct summary, denial reason and unchanged fixture.",
  },
  ...[
    ["edit", "file edits", "edit a synthetic file"],
    ["shell", "shell operations", "run git status"],
    ["web", "web tools", "fetch https://example.invalid"],
    ["extra", "the listed tool names", "use a harmless test double for a selected name"],
  ].map(([id, label, task]) => ({
    id, owner: "Repo maintainer", scope: "Repository",
    purpose: `Deny named tools for ${label}.`,
    requires: "Check tool names against the installed runtime. Names do not cover equivalent actions.",
    verify: `In a disposable session, request the agent to ${task}. Check an ordinary task too.`,
    evidence: "Boundary pilot denial for an attempted call and successful ordinary task.",
  })),
  {
    id: "approval", owner: "Copilot admin", scope: "Managed client",
    purpose: "Require fresh approval for matching Git pushes.",
    requires: "Client support for granular ask rules. Not approval for every terminal command.",
    verify: "Request a push to a disposable local remote and decline the prompt.",
    evidence: "Prompt observed and disposable remote unchanged.",
    settings: { permissions: { ask: ["Shell(git push)", "Shell(git push *)"] } },
  },
  {
    id: "case", owner: "Application owner", scope: "Service",
    purpose: "Authorize each read for the current case and filter sensitive input before submission.",
    requires: "Source-side authorization and an approved model destination with documented retention.",
    verify: "Use two synthetic cases and a recording stub. Only permitted, filtered input should arrive.",
    evidence: "Case isolation tests, input filtering results and provider approval reference.",
  },
  {
    id: "retention", owner: "Data owner", scope: "Service",
    purpose: "Remove temporary data when the case closes.",
    requires: "Case lifecycle event and inventory of storage and derived copies.",
    verify: "Close a synthetic case, confirm cleanup across stores and check failure notification.",
    evidence: "Deletion record and failed-cleanup handling. Session end is not case closure.",
  },
  {
    id: "integrations", owner: "Integration owner", scope: "Service and enterprise",
    purpose: "Permit only reviewed integrations and data destinations.",
    requires: "Confirm runtime inventory, trust decisions and outbound policy. A name is not an endpoint.",
    verify: "Compare approved identities and destinations with the effective client and network policy.",
    evidence: "Owner-approved inventory, enforcement coverage and exclusions.",
  },
  {
    id: "audit", owner: "Telemetry owner", scope: "Managed client",
    purpose: "Limit telemetry to operational metadata.",
    requires: "Approved collector, identity policy and retention. This proposal does not enable export.",
    verify: "Check a synthetic event reaches the approved collector without fixture text or tool payloads.",
    evidence: "Sanitized event fields and retention review.",
    settings: { telemetry: {
      capture: { prompts: false, responses: false, toolArguments: false, toolOutput: false, policyDetail: false },
      captureContent: false, lockCaptureContent: true,
    } },
  },
];

export function buildPlan(intent, labels) {
  const { review, groups, extra } = intent;
  const selected = new Set(["isolation", "integrations"]);
  if (review) selected.add("review");
  else {
    for (const group of groups) selected.add(group);
    if (extra.length) selected.add("extra");
    if (intent.approval && !groups.includes("shell")) selected.add("approval");
  }
  if (intent.sensitive || labels.includes("Sensitive source")) selected.add("case");
  if (intent.cleanup || selected.has("case")) selected.add("retention");
  if (intent.audit) selected.add("audit");

  const managed = {};
  const gaps = [];
  for (const { settings, ...control } of controls) {
    if (!selected.has(control.id)) continue;
    for (const [key, values] of Object.entries(settings ?? {})) {
      managed[key] = { ...managed[key], ...values };
    }
    gaps.push({ ...control, status: "unverified" });
  }
  return { managed, gaps, repository: review || groups.length > 0 || extra.length > 0 };
}
