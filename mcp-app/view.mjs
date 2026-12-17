import { App } from "@modelcontextprotocol/ext-apps";
import { buildPlan, defaultsFor, workloads } from "./catalogue.mjs";
import { kinds, resourceRule, withResources } from "./resources.mjs";

const app = new App({ name: "Boundary Manager", version: "0.4.0" });
const el = id => document.getElementById(id);
let state, plan;
let personal;
let report;
let workload;
const resources = [];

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
  report = undefined;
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
  el("collision").textContent = data.occupied ? "Pilot path already occupied. No overwrites. Only the handoff can be generated." : "";
  el("rollback").hidden = !data.undo;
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
    if (state) {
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
  el("report").textContent = JSON.stringify({ ...report, outstanding: open }, null, 2);
  el("evidence").querySelector("summary").textContent = `Evidence and gaps · ${open} outstanding · select to copy`;
  el("live").textContent = `${open} of ${report.gaps.length} live checks outstanding. Offline tests do not prove enforcement.` +
    (resources.length ? ` Separately, ${resources.length} named requests remain unverified.` : "");
  const pending = report.gaps.filter(gap => gap.scope === "Managed client" && gap.status !== "verified");
  el("adminGaps").textContent = pending.length
    ? pending.map(gap => `${gap.owner}: ${gap.purpose}`).join(" ")
    : "No outstanding managed checks recorded. The proposal still contains the full selected baseline.";
}

function offerDownload(button, source, filename) {
  if (!app.getHostCapabilities()?.downloadFile) return;
  el(button).hidden = false;
  el(button).onclick = async () => {
    try {
      const resource = { uri: `file:///${filename}`, mimeType: "application/json", text: el(source).textContent };
      const result = await app.downloadFile({ contents: [{ type: "resource", resource }] });
      if (result.isError) status("Download cancelled or denied. Select the JSON to copy it.", true);
      else status("Download request accepted by the host.");
    } catch (error) {
      status(`Download unavailable: ${error.message}. Select the JSON to copy it.`, true);
    }
  };
}

function handoff(intent, labels, proposal) {
  el("resourceHandoff").hidden = !resources.length;
  el("resourceHandoff").open = false;
  el("resourceJson").textContent = JSON.stringify(resources, null, 2);
  offerDownload("downloadResources", "resourceJson", "boundary-resource-requests.json");
  const counts = {};
  for (const label of labels) counts[label] = (counts[label] ?? 0) + 1;
  const rollback = "Undo only unchanged additions in this session. After restart, review both pilot files before removing them. Admins should revert only their approved policy change and verify affected users.";
  report = {
    time: new Date().toISOString(), workload, profile: intent.review ? "review" : "guided",
    resourceRequests: resources.map(({ target, ...request }) => request),
    groups: intent.groups, additionalNames: intent.extra.length, userScan: Boolean(personal),
    declarations: counts, proposalSha256: plan?.digest ?? null, offlinePassed: plan?.checks.length ?? null,
    installation: plan ? "preview" : state.occupied ? "existing files not tested" : "no repository changes",
    offline: plan ? { ...plan.runtime, denied: plan.checks.filter(c => c.outcome === "deny").length,
      deferred: plan.checks.filter(c => c.outcome === "defer").length } : null,
    basis: "Automated offline checks; live verdicts are manual and not certification.", gaps: proposal.gaps, rollback,
    managedProposal: proposal.managed,
  };
  el("candidate").textContent = JSON.stringify(proposal.managed, null, 2);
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
  el("preview").textContent = proposal.repository && !state.occupied ? "Validate proposal →" : "Prepare handoff →";
}

el("next").onclick = el("revise").onclick = () => {
  step("recommend");
  recommend();
};
el("back").onclick = () => step("discover");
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
  run(async () => {
    clearPlan();
    const { intent, labels, proposal } = selection();
    const { review, groups, extra } = intent;
    if (proposal.repository && !state.occupied) plan = await call("preview_pilot", { review, groups, extra, workspace: state.workspace });
    handoff(intent, labels, proposal);
    el("diff").replaceChildren();
    step("results");
    el("changes").hidden = !plan;
    el("previewHelp").hidden = !plan || state.writable;
    el("decisions").hidden = !plan;
    el("confirm").hidden = !plan || !state.writable;
    if (!plan) {
      el("summary").textContent = state.occupied ? "Existing pilot files not evaluated. No hook preview." : "No repository denials selected. No files proposed.";
      status("Handoff ready. No hook tests run.");
      return;
    }
    for (const [name, text] of Object.entries(plan.files)) {
      const label = document.createElement("strong");
      label.textContent = `+ .github/hooks/${name}`;
      const code = document.createElement("pre");
      code.textContent = text;
      el("diff").append(label, code);
    }
    const summary = `${plan.checks.length} synthetic checks passed. No files changed.`;
    el("summary").textContent = summary;
    el("checks").textContent = plan.checks.map(c => `${c.outcome} · ${c.tool}`).join("\n");
    status(state.writable ? "Review the additions before applying." : "");
  });
};
el("consent").onchange = () => { el("apply").disabled = !el("consent").checked; };
el("remove").onchange = () => { el("undo").disabled = !el("remove").checked; };
el("apply").onclick = () => run(async () => {
  render(await call("apply_pilot", { id: plan.id, confirmed: el("consent").checked, workspace: state.workspace }), true);
  el("confirm").hidden = true;
  el("summary").textContent = "Installed and compared with the preview. Verify live behavior separately.";
  report.installation = "files matched preview at installation";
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
  status("");
});
app.connect().catch(error => status(error.message, true));
