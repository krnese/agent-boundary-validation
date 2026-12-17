import { App } from "@modelcontextprotocol/ext-apps";
import { buildPlan, defaultsFor, workloads } from "./catalogue.mjs";
import { cliSettings, kinds, managedRules, resourceRule, withResources } from "./resources.mjs";
import { catalogue, clients, events, hookMap, keys, policy, set, support, teamKey } from "./schema.mjs";
import { design, teamProfile } from "./policy.mjs";
import { archive, comparePolicy, deploymentFiles, teamSlug } from "./deployment.mjs";

const app = new App({ name: "Boundary Manager", version: "0.8.0" });
const el = id => document.getElementById(id);
let state, plan;
let cliPlan;
let composition;
let personal;
let report;
let workload;
const resources = [];

function populate(id, values) {
  el(id).replaceChildren(...values.map(value => new Option(value, value)));
}
populate("client", clients);
populate("key", keys);
populate("event", events);
const definitions = catalogue();
function keyInfo() {
  const key = el("key").value;
  el("keyInfo").textContent = `${support(key, el("client").value)} · ${teamKey(key) ? "team eligible" : "outside team profile"} · verify client version`;
  const type = key.split(".").reduce((node, k) => node.properties[k], definitions);
  el("valueSchema").textContent = JSON.stringify(type, null, 2);
  el("settingValue").placeholder = type.enum?.map(v => JSON.stringify(v)).join(" or ") ??
    ({ boolean: "true or false", array: "[...]", object: "{...}", string: '"value"' }[type.type] ?? "See accepted shape");
}
el("key").onchange = el("client").onchange = keyInfo;
keyInfo();

function readDesign() {
  const text = el("composition").value.trim();
  const input = text ? JSON.parse(text) : {};
  if (!input || typeof input !== "object" || Array.isArray(input) ||
      Object.hasOwn(input, "fragments") && !Array.isArray(input.fragments)) {
    throw new Error("Use a composition object with an optional fragments array.");
  }
  return input;
}

function appendDesign(hook) {
  try {
    const input = readDesign();
    if (hook) {
      const event = el("event").value;
      const hooks = hookMap(input.hooks ?? {});
      (hooks[event] ??= []).push(JSON.parse(el("hookValue").value));
      input.hooks = hookMap(hooks);
    } else {
      const fragment = {};
      set(fragment, el("key").value, JSON.parse(el("settingValue").value));
      (input.fragments ??= []).push(policy(fragment));
    }
    el("composition").value = JSON.stringify(input, null, 2);
    el(hook ? "hookValue" : "settingValue").value = "";
    clearPlan();
    recommend();
  } catch (error) {
    status(error instanceof SyntaxError ? "Enter valid JSON for the value and composition." : error.message, true);
  }
}
el("addSetting").onclick = () => appendDesign(false);
el("addHook").onclick = () => appendDesign(true);

function step(name) {
  const steps = ["discover", "recommend", "results"];
  const indicators = document.querySelectorAll("ol li");
  steps.forEach((id, index) => {
    el(id).hidden = id !== name;
    if (id === name) indicators[index].setAttribute("aria-current", "step");
    else indicators[index].removeAttribute("aria-current");
  });
  status("");
  window.scrollTo(0, 0);
}

function status(message, error = false) {
  el("status").textContent = message;
  el("status").classList.toggle("error", error);
}

function clearPlan() {
  plan = undefined;
  cliPlan = undefined;
  el("optionalPackage").open = false;
  el("cliConsent").checked = false;
  el("applySettings").disabled = true;
  report = undefined;
  composition = undefined;
  el("packageReview").open = false;
  el("packageFiles").replaceChildren();
  for (const id of ["changes", "handoff", "manual", "evidence", "decisions"]) el(id).open = false;
  el("consent").checked = false;
  el("apply").disabled = true;
}

function render(data, preserve = false) {
  if (!preserve) clearPlan();
  if (state && state.workspace !== data.workspace && workload) selectWorkload(workload);
  state = data;
  el("root").textContent = data.root;
  el("mode").textContent = data.writable ? "Confirm to apply" : "Preview only";
  if (!preserve) {
    el("workspace").replaceChildren(...data.roots.map((root, index) => new Option(root, index)));
    el("workspace").value = String(data.workspace);
    el("chooseRoot").hidden = data.roots.length < 2;
    personal = undefined;
    el("scope").value = "repository";
    el("team").value = "";
    el("baseline").value = "";
    el("composition").value = "";
    el("settingValue").value = "";
    el("hookValue").value = "";
    resources.length = 0;
    el("builder").open = false;
    el("addRule").reset();
    resetTarget();
    renderRules();
    el("personal").hidden = false;
    el("privacy").hidden = false;
    el("inventory").open = false;
    el("sources").replaceChildren();
    appendSources(data.sources, "project");
    step("discover");
  }
  el("hooks").textContent = `Hook files: ${data.hooks.join(", ") || "none detected"}`;
  el("managed").replaceChildren(...data.managed.map(item => {
    const line = document.createElement("div");
    line.textContent = `${item.present ? "Present" : "Not found"} · ${item.location}`;
    return line;
  }));
  el("collision").textContent = data.occupied ? "Existing pilot path. Compare the two files without overwriting them." : "";
  el("rollback").hidden = !data.undo;
  renderSettingsUndo();
  el("remove").checked = false;
  el("undo").disabled = true;
  updateCounts();
}

function updateCounts() {
  const total = document.querySelectorAll("#sources select").length;
  const policies = state.managed.filter(item => item.present).length;
  el("counts").textContent = `${total} ${personal ? "total" : "project"} MCP declarations · ${state.hooks.length} hook files · ${policies} managed files detected`;
}

function appendSources(sources, scope) {
  for (const { file, servers } of sources) {
    const title = document.createElement("strong");
    title.textContent = `${scope} · ${file} · ${servers.length} declarations`;
    el("sources").append(title);
    for (const server of servers) {
      const row = document.createElement("label");
      row.textContent = `${server.name} (${server.transport}) `;
      const select = document.createElement("select");
      for (const label of ["Unreviewed", "Sensitive source", "Reference", "External destination"]) {
        select.add(new Option(label));
      }
      row.append(select);
      el("sources").append(row);
    }
  }
  const note = document.createElement("p");
  note.textContent = sources.length ? "Labels guide the plan, not permissions. Refresh clears them." : `No ${scope} MCP files detected.`;
  el("sources").append(note);
}

async function call(name, args = {}, metadata = false) {
  const result = await app.callServerTool({ name, arguments: args });
  const value = metadata ? result._meta?.sources : result.structuredContent;
  if (result.isError || !value) throw new Error(result.content?.[0]?.text || "No result from server.");
  return value;
}

async function run(action) {
  document.body.inert = true;
  status("Working locally…");
  try {
    await action();
  } catch (error) {
    clearPlan();
    if (state && el("recommend").hidden) {
      el("workspace").value = String(state.workspace);
      step("discover");
    }
    status(error.message, true);
  } finally {
    document.body.inert = false;
  }
}

function updateReport() {
  const open = report.gaps.filter(gap => gap.status !== "verified").length;
  report.outstanding = open;
  el("report").textContent = JSON.stringify(report, null, 2);
  if (el("packageReview").open) showPackage();
  el("evidence").querySelector("summary").textContent = `Evidence and gaps · ${open} outstanding · select to copy`;
  el("live").textContent = `${open} of ${report.gaps.length} live checks outstanding. Offline tests do not prove enforcement.` +
    (resources.length ? ` Separately, ${resources.length} named requests remain unverified.` : "");
  const pending = report.gaps.filter(gap => gap.scope === "Managed client" && gap.status !== "verified");
  el("adminGaps").textContent = pending.length
    ? pending.map(gap => `${gap.owner}: ${gap.purpose}`).join(" ")
    : "No outstanding managed checks recorded. The proposal still contains the full selected baseline.";
}

function packageFiles() {
  return deploymentFiles({ report, plan, resources, team: el("team").value, cliPlan, composition });
}

function showPackage() {
  el("packageFiles").replaceChildren();
  for (const [path, text] of Object.entries(packageFiles())) {
    const entry = document.createElement("details");
    const summary = document.createElement("summary");
    summary.textContent = path;
    const content = document.createElement("pre");
    content.textContent = text;
    entry.append(summary, content);
    el("packageFiles").append(entry);
  }
}
el("packageReview").ontoggle = () => {
  if (report && el("packageReview").open) showPackage();
};

function offerDownload(button, source, filename) {
  if (!app.getHostCapabilities()?.downloadFile) return;
  el(button).hidden = false;
  el(button).onclick = async () => {
    try {
      const payload = source ? { mimeType: "application/json", text: el(source).textContent }
        : { mimeType: "application/zip", blob: archive(packageFiles()) };
      const resource = { uri: `file:///${filename}`, ...payload };
      const result = await app.downloadFile({ contents: [{ type: "resource", resource }] });
      if (result.isError) status("Download cancelled or denied. Expand the preview to copy files.", true);
      else status("Download request accepted by the host.");
    } catch (error) {
      status(`Download unavailable: ${error.message}. Expand the preview to copy files.`, true);
    }
  };
}

function handoff(intent, labels, proposal, policyComparison, team) {
  const chat = Boolean(app.getHostCapabilities()?.message?.text);
  el("continueChat").hidden = !chat;
  el("governance").hidden = !chat || !team || Boolean(el("composition").value.trim()) || resources.length > 0;
  const { trace, warnings, effective } = composition.preview;
  el("clientSummary").textContent = `${el("client").value} · ${trace.length} settings reviewed. ${warnings.join(" ")}`;
  el("trace").textContent = trace.map(row => `${row.key} · ${row.source} · ${row.coverage}`).join("\n");
  el("effective").textContent = JSON.stringify(effective, null, 2);
  el("simulation").open = warnings.length > 0;
  el("hookSummary").textContent = Object.entries(composition.hooks).map(([event, hooks]) =>
    `${event}: ${hooks.length} designed, not installed`).join(" · ");
  el("reviewTitle").textContent = `Review · ${workloads[workload].title}`;
  el("reviewScope").textContent = proposal.gaps.filter(g => g.scope === "Repository").map(g => g.purpose).join(" ");
  const policyStatus = !policyComparison ? "Existing policy not compared."
    : `Supplied fragment: ${policyComparison.matching.length} matching. Missing: ${policyComparison.missing.join(", ") || "none"}. Conflicts: ${policyComparison.conflicts.join(", ") || "none detected"}.`;
  el("preflight").textContent = [
    `${state.hooks.length} existing hook files. Combined behavior unverified.`,
    `Administrator review only. ${policyStatus}`,
    team ? `Pilot team: ${team} · membership not verified.` : "No primary team requested.",
    `Additional team profiles: ${Object.keys(composition.teams).length}. Simulation warnings: ${warnings.length}.`,
  ].join("\n");
  el("packageScope").textContent = [
    plan ? "Proposed hook pair" : "No hooks requested", cliPlan ? "CLI settings" : null,
    "managed candidate", team ? "team mapping and profile" : null, "validation plan", "evidence", "rollback",
    resources.length ? "named requests" : null,
  ].filter(Boolean).join(" · ");
  offerDownload("downloadPackage", null, "boundary-review.zip");
  el("resourceHandoff").hidden = !resources.length;
  el("resourceHandoff").open = false;
  el("resourceJson").textContent = JSON.stringify(resources, null, 2);
  offerDownload("downloadResources", "resourceJson", "boundary-resource-requests.json");
  const counts = {};
  for (const label of labels) counts[label] = (counts[label] ?? 0) + 1;
  const rollback = "Undo only unchanged additions in this session. After restart, review each added file before removing it. Admins should revert only their approved policy change and verify affected users.";
  report = {
    time: new Date().toISOString(), workload, profile: intent.review ? "review" : "guided",
    resourceRequests: resources.map(({ target, ...request }) => request),
    groups: intent.groups, additionalNames: intent.extra.length, userScan: Boolean(personal),
    declarations: counts, proposalSha256: plan?.digest ?? null, offlinePassed: plan?.checks.length ?? null,
    installation: plan ? { create: "preview", identical: "existing files match proposal", blocked: "blocked by existing files" }[plan.disposition] : "no repository changes",
    applied: false, policyComparison: policyComparison && Object.fromEntries(
      Object.entries(policyComparison).map(([key, paths]) => [key, paths.length])),
    hookComparison: plan?.changes ?? [], teamMappingRequested: Boolean(team || Object.keys(composition.teams).length),
    cli: cliPlan ? { scope: cliPlan.scope, disposition: cliPlan.disposition, digest: cliPlan.digest, applied: false } : null,
    offline: plan ? { ...plan.runtime, denied: plan.checks.filter(c => c.outcome === "deny").length,
      deferred: plan.checks.filter(c => c.outcome === "defer").length } : null,
    basis: "Automated offline checks; live verdicts are manual and not certification.", gaps: proposal.gaps, rollback,
    simulation: { client: el("client").value, warnings: warnings.length, checked: trace.length, verified: false },
    managedProposal: proposal.managed,
    managedProposalScope: "Preset only. Named rules and advanced inputs are excluded from this report.",
  };
  el("candidate").textContent = JSON.stringify(composition.candidate, null, 2);
  offerDownload("downloadCandidate", "candidate", "boundary-admin-proposal.json");
  offerDownload("downloadReport", "report", "boundary-evidence.json");
  el("integration").textContent = `${labels.length} declarations · ${counts.Unreviewed ?? 0} unreviewed · ${counts["External destination"] ?? 0} external. Confirm active servers and destinations separately. No allowlist inferred.`;
  el("rollbackText").textContent = rollback;
  el("gaps").replaceChildren();
  for (const gap of report.gaps) {
    const item = document.createElement("article");
    const owner = document.createElement("small");
    owner.textContent = `${gap.scope} · ${gap.owner}`;
    const title = document.createElement("div");
    title.textContent = gap.purpose;
    item.append(owner, title);
    for (const [label, text] of [["Requires", gap.requires], ["Check", gap.verify], ["Evidence", gap.evidence]]) {
      const line = document.createElement("p");
      line.className = "note";
      line.textContent = `${label}: ${text}`;
      item.append(line);
    }
    const verdict = document.createElement("select");
    verdict.setAttribute("aria-label", `${gap.id} manual verdict`);
    for (const value of ["unverified", "failed", "verified"]) verdict.add(new Option(value));
    verdict.options[2].disabled = true;
    const ref = document.createElement("input");
    ref.type = "text";
    ref.placeholder = "Evidence ID, e.g. TEST-123";
    ref.setAttribute("aria-label", `${gap.id} evidence ID`);
    ref.maxLength = 48;
    function record() {
      const valid = /^[A-Za-z0-9_-]{1,48}$/.test(ref.value);
      gap.reference = valid ? ref.value : undefined;
      verdict.options[2].disabled = !valid;
      if (!valid && verdict.value === "verified") verdict.value = "unverified";
      gap.status = verdict.value;
      ref.setCustomValidity(valid || !ref.value ? "" : "Provide a non-sensitive evidence ID using letters, digits, _ or -.");
      if (!ref.validity.valid) ref.reportValidity();
      updateReport();
    }
    verdict.onchange = ref.oninput = record;
    item.append(verdict, ref);
    el("gaps").append(item);
  }
  updateReport();
}

function selectWorkload(key) {
  const defaults = defaultsFor(key);
  workload = key;
  el("workloads").querySelector(`input[value="${key}"]`).checked = true;
  el("next").disabled = false;
  el("rules").reset();
  keyInfo();
  el("advanced").open = key === "custom";
  for (const id of ["sensitive", "cleanup", "audit"]) el(id).checked = defaults[id];
  for (const box of document.querySelectorAll("#groups input")) box.checked = defaults.groups.includes(box.value);
  el("terminal").value = defaults.groups.includes("shell") ? "deny" : defaults.approval ? "approval" : "inherit";
  el("title").textContent = workloads[key].title;
  clearPlan();
}

for (const [key, { title, note }] of Object.entries(workloads)) {
  const label = document.createElement("label");
  const choice = document.createElement("input");
  choice.type = "radio";
  choice.name = "workload";
  choice.value = key;
  choice.onchange = () => selectWorkload(key);
  const detail = document.createElement("span");
  detail.className = "note";
  detail.textContent = note;
  label.append(choice, ` ${title}`, detail);
  el("workloads").append(label);
}

for (const [key, [label]] of Object.entries(kinds)) el("kind").add(new Option(label, key));

function resetTarget() {
  const kind = el("kind").value;
  const [, example, actions] = kinds[kind];
  el("target").value = "";
  el("target").placeholder = example;
  el("action").replaceChildren(...actions.map(action => new Option(action, action)));
  el("paths").hidden = !["file", "directory"].includes(kind);
  el("folder").replaceChildren();
  const choices = [new Option("Enter manually", "")];
  if (kind === "command") choices.push(new Option("git push"));
  if (kind === "tool") {
    for (const name of ["edit", "bash", "powershell", "web_fetch", "web_search"]) choices.push(new Option(name));
  }
  for (const source of [...state.sources, ...(personal ?? [])]) {
    for (const server of source.servers) {
      if (kind === "server") choices.push(new Option(`${server.name} · ${source.file}`, server.name));
      if (kind === "tool") {
        for (const tool of server.tools ?? []) choices.push(new Option(`${tool} · ${server.name}`, tool));
      }
    }
  }
  el("pickerLabel").hidden = choices.length === 1;
  el("picker").replaceChildren(...choices);
}
el("kind").onchange = resetTarget;
el("picker").onchange = () => { el("target").value = el("picker").value; };
el("target").oninput = () => { el("picker").value = ""; };

function browse(folder) {
  run(async () => {
    const result = await app.callServerTool({ name: "browse_checkout", arguments: { workspace: state.workspace, folder, consent: true } });
    if (result.isError || !result._meta?.entries) throw new Error(result.content?.[0]?.text || "Cannot list folder.");
    const folders = el("kind").value === "directory";
    const list = document.createElement("select");
    list.setAttribute("aria-label", "Checkout entries");
    list.add(new Option(folder || "Checkout root", ""));
    if (folder) list.add(new Option("↑ Parent", ".."));
    for (const item of result._meta.entries) {
      if (folders && !item.directory) continue;
      const path = folder ? `${folder}/${item.name}` : item.name;
      if (item.directory) list.add(new Option(`Open ${item.name}/`, `/${path}`));
      if (folders || !item.directory) list.add(new Option(`Select ${item.name}`, path));
    }
    list.onchange = () => {
      if (list.value === "..") browse(folder.split("/").slice(0, -1).join("/"));
      else if (list.value.startsWith("/")) browse(list.value.slice(1));
      else el("target").value = list.value;
    };
    el("folder").replaceChildren(list);
    status(result._meta.truncated ? "First 500 entries shown. Enter other paths manually." : "");
  });
}
el("browse").onclick = () => browse("");

function renderRules() {
  el("ruleCount").textContent = resources.length;
  el("ruleList").replaceChildren();
  resources.forEach((rule, i) => {
    const row = document.createElement("article");
    row.textContent = `${rule.decision} · ${rule.action} · ${rule.kind}: ${rule.target}`;
    const remove = document.createElement("button");
    remove.textContent = "Remove";
    remove.onclick = () => {
      resources.splice(i, 1);
      renderRules();
      clearPlan();
      recommend();
    };
    const route = document.createElement("p");
    route.textContent = `${rule.route} · unverified`;
    row.append(remove, route);
    el("ruleList").append(row);
  });
}
el("addRule").onsubmit = event => {
  event.preventDefault();
  try {
    const rule = resourceRule(...["kind", "target", "action", "decision"].map(id => el(id).value));
    if (resources.some(r => r.kind === rule.kind && r.target === rule.target && r.action === rule.action)) {
      throw new Error("Remove the existing rule for this resource and action before replacing it.");
    }
    resources.push(rule);
    resetTarget();
    clearPlan();
    renderRules();
    recommend();
  } catch (error) {
    status(error.message, true);
  }
};

function selection() {
  const review = el("profile").value === "review";
  const groups = review ? [] : [...document.querySelectorAll("#groups input:checked")].map(input => input.value);
  if (!review && el("terminal").value === "deny") groups.push("shell");
  const extra = review ? [] : el("extra").value.split(",").map(s => s.trim()).filter(Boolean);
  const intent = withResources({ review, groups, extra, approval: el("terminal").value === "approval",
    sensitive: el("sensitive").checked, cleanup: el("cleanup").checked, audit: el("audit").checked }, resources);
  const labels = [...document.querySelectorAll("#sources select")].map(s => s.value);
  return { intent, labels, proposal: buildPlan(intent, labels) };
}

function recommend() {
  el("custom").hidden = el("profile").value === "review";
  el("warning").hidden = !el("custom").hidden;
  el("recommendations").replaceChildren();
  let proposal;
  try {
    ({ proposal } = selection());
  } catch (error) {
    el("preview").disabled = true;
    status(error.message, true);
    return;
  }
  status("");
  el("preview").disabled = false;
  const sections = [
    ["Local hook", gap => gap.scope === "Repository"],
    ["Administrator", gap => gap.scope === "Managed client"],
    ["Application and integration owners", gap => !["Repository", "Managed client"].includes(gap.scope)],
  ];
  for (const [title, matches] of sections) {
    const items = proposal.gaps.filter(matches);
    const section = document.createElement("div");
    const label = document.createElement("small");
    label.textContent = `${title} · ${items.length}`;
    section.append(label);
    for (const item of items) {
      const line = document.createElement("p");
      line.textContent = item.purpose;
      section.append(line);
    }
    el("recommendations").append(section);
  }
  const settings = Object.keys(cliSettings(resources)).length > 0;
  el("scopeLabel").hidden = !settings || !state.userSettings;
  el("preview").textContent = proposal.repository || settings ? "Review and validate →" : "Review handoff →";
}

el("next").onclick = el("revise").onclick = () => {
  step("recommend");
  recommend();
};
el("back").onclick = el("discovery").onclick = () => step("discover");
for (const [button, id] of [["admin", "handoff"], ["export", "evidence"]]) {
  el(button).onclick = () => {
    el(id).open = true;
    el(id).scrollIntoView({ block: "start" });
  };
}
el("personal").onclick = () => run(async () => {
  personal = await call("inspect_user_declarations", { consent: true }, true);
  clearPlan();
  appendSources(personal, "user");
  resetTarget();
  el("personal").hidden = true;
  el("privacy").hidden = true;
  el("inventory").open = true;
  updateCounts();
  status("User declaration scan complete. No connections made.");
});
el("sources").onchange = el("rules").oninput = () => {
  clearPlan();
  recommend();
};
el("rules").onsubmit = event => {
  event.preventDefault();
  run(reviewChanges);
};

async function reviewChanges() {
    clearPlan();
    const { intent, labels, proposal } = selection();
    const { review, groups, extra } = intent;
    const team = teamSlug(el("team").value);
    if (el("settingValue").value.trim() || el("hookValue").value.trim()) {
      throw new Error("Append or clear the unfinished policy or hook value before review.");
    }
    const input = readDesign();
    composition = design(proposal.managed, { ...input, fragments: [managedRules(resources), ...(input.fragments ?? [])] }, team, el("client").value);
    if (Object.keys(input).length || resources.length) {
      proposal.gaps.push({
        id: "composition", scope: "Managed client", owner: "Policy reviewer", status: "unverified",
        purpose: "Verify the composed controls on the intended clients.",
        requires: "Approved settings, reviewed hook sources and verified membership.",
        verify: "Compare a pilot, overlapping membership and a nonmember. Recheck the normal workflow.",
        evidence: "Policy revision, client versions, synthetic results and outstanding exceptions.",
      });
    }
    const comparison = comparePolicy(composition.candidate, el("baseline").value);
    const settings = cliSettings(resources);
    if (Object.keys(settings).length) {
      cliPlan = await call("preview_settings", { workspace: state.workspace, scope: el("scope").value, settings });
      el("cliPath").textContent = cliPlan.path;
      el("cliContents").textContent = cliPlan.text;
      el("cliStatus").textContent = {
        create: "New file. URL matching and server startup restrictions depend on CLI support.",
        blocked: "Existing file differs. No overwrite or automatic merge. Review separately.",
        identical: "Existing settings match. No write needed.",
      }[cliPlan.disposition];
      el("cliConfirm").hidden = !cliPlan.id;
      el("cliConsentText").textContent = cliPlan.scope === "user"
        ? " I approve creating user settings affecting ALL repositories."
        : " I approve creating the displayed repository settings.";
    }
    el("cliReview").hidden = !cliPlan;
    if (proposal.repository) plan = await call("preview_pilot", { review, groups, extra, workspace: state.workspace, compareExisting: true });
    handoff(intent, labels, proposal, comparison, team);
    el("diff").replaceChildren();
    step("results");
    el("changes").hidden = !plan;
    el("previewHelp").hidden = state.writable || ![plan, cliPlan].some(p => p?.disposition === "create");
    el("decisions").hidden = !plan;
    el("confirm").hidden = plan?.disposition !== "create" || !state.writable;
    if (!plan) {
      el("summary").textContent = "No repository denials selected. No hook files proposed.";
      status(cliPlan ? "Review the CLI settings. No hook tests run." : "Handoff ready. No hook tests run.");
      return;
    }
    for (const { name, status } of plan.changes) {
      const label = document.createElement("strong");
      label.textContent = `${status} · .github/hooks/${name}`;
      const code = document.createElement("pre");
      code.textContent = plan.files[name];
      el("diff").append(label, code);
    }
    const summary = `${plan.checks.length} synthetic checks passed. ${report.installation}. No files changed.`;
    el("summary").textContent = summary;
    el("checks").textContent = plan.checks.map(c => `${c.outcome} · ${c.tool}`).join("\n");
    if (plan.disposition === "blocked") status("Existing files differ or the pair is incomplete. Apply blocked. Review the candidate separately.", true);
    else if (plan.disposition === "identical") status("Both files already match. No installation needed.");
    else status(state.writable ? "Review the additions before applying." : "");
}

function renderSettingsUndo() {
  const section = el("settingsRollback");
  section.replaceChildren();
  for (const [scope, id] of Object.entries(state.settingsUndo ?? {})) {
    if (!id) continue;
    const consent = document.createElement("input");
    consent.type = "checkbox";
    const label = document.createElement("label");
    label.append(consent, ` Remove only the unchanged ${scope} CLI settings created this session.`);
    const button = document.createElement("button");
    button.textContent = `Undo ${scope} settings`;
    button.disabled = true;
    consent.onchange = () => { button.disabled = !consent.checked; };
    button.onclick = () => run(async () => {
      await call("undo_settings", { workspace: state.workspace, scope, id, confirmed: consent.checked, userConsent: scope === "user" && consent.checked });
      render(await call("refresh_inventory", { workspace: state.workspace }));
      status(`Removed the unchanged ${scope} CLI settings.`);
    });
    section.append(label, button);
  }
  section.hidden = !section.childElementCount;
}

el("cliConsent").onchange = () => { el("applySettings").disabled = !el("cliConsent").checked; };
el("applySettings").onclick = () => run(async () => {
  const { scope, id } = cliPlan;
  const confirmed = el("cliConsent").checked;
  const result = await call("apply_settings", { workspace: state.workspace, scope, id, confirmed, userConsent: scope === "user" && confirmed });
  state.settingsUndo[scope] = result.undo;
  renderSettingsUndo();
  report.cli.applied = result.matched;
  el("cliConfirm").hidden = true;
  el("cliStatus").textContent = "Created and read back successfully. Verify in a fresh CLI session.";
  el("summary").textContent = "CLI settings installed. Hook approval is separate.";
  updateReport();
  status("Settings match the approved preview. Effective enforcement is unverified.");
});

async function sendToChat(text) {
  try {
    const response = await app.sendMessage({ role: "user", content: [{ type: "text", text }] });
    if (response.isError) throw new Error("Host rejected the message.");
    status("Sent to Copilot. No additional changes applied.");
  } catch (error) {
    status(`Chat handoff failed: ${error.message}. Review the details here.`, true);
  }
}
el("continueChat").onclick = () => sendToChat(
  `Boundary Manager: hooks: ${report.installation}; CLI settings: ${report.cli?.applied ? "installed and read back" : cliPlan ? `not applied (${cliPlan.disposition})` : "not requested"}; ` +
  `${report.offlinePassed ?? 0} synthetic checks passed; ${report.outstanding} live checks outstanding, ${resources.length} unverified resource requests. ` +
  `Use check_boundary_status with workspace ${state.workspace} and summarize next verification steps without making changes. Do not infer live enforcement.`
);
el("preparePr").onclick = () => sendToChat(
  `Prepare a draft governance PR proposal for pilot team ${teamSlug(el("team").value)} in the enterprise .github-private repository. ` +
  "Confirm the enterprise and show the diff before editing or publishing. Merge reviewed keys into copilot/teams/boundary-pilot.json and copilot/team-mappings.json, preserve stricter policies and unrelated mappings. Do not change global policy. Candidate: " +
  JSON.stringify(teamProfile(composition.candidate))
);
el("consent").onchange = () => { el("apply").disabled = !el("consent").checked; };
el("remove").onchange = () => { el("undo").disabled = !el("remove").checked; };
el("apply").onclick = () => run(async () => {
  render(await call("apply_pilot", { id: plan.id, confirmed: el("consent").checked, workspace: state.workspace }), true);
  el("confirm").hidden = true;
  el("summary").textContent = `Hook files match. ${state.verifiedChecks} synthetic checks passed again. Verify live behavior separately.`;
  report.postApplyChecks = state.verifiedChecks;
  report.installation = "files matched preview at installation";
  report.applied = true;
  updateReport();
  status("Added two hook files. Review the Git diff and verify in a fresh session.");
});
el("undo").onclick = () => run(async () => {
  render(await call("undo_pilot", { id: state.undo, confirmed: el("remove").checked, workspace: state.workspace }));
  status("Removed the two pilot files.");
});
el("workspace").onchange = el("refresh").onclick = () => run(async () => {
  render(await call("refresh_inventory", { workspace: Number(el("workspace").value) }));
  status("Inventory refreshed.");
});
app.ontoolresult = result => run(async () => {
  render(result._meta?.inventory ?? await call("refresh_inventory"));
  if (result._meta?.workload) selectWorkload(result._meta.workload);
  resources.push(...(result._meta?.resources ?? []));
  renderRules();
  if (result._meta?.reviewNow) {
    step("recommend");
    recommend();
    await reviewChanges();
    return;
  }
  status("");
});
app.connect().catch(error => status(error.message, true));
