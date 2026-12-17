import { App } from "@modelcontextprotocol/ext-apps";
import { buildPlan } from "./catalogue.mjs";

const app = new App({ name: "Boundary Manager", version: "0.2.0" });
const el = id => document.getElementById(id);
let state, plan;
let personal;
let report;

function status(message, error = false) {
  el("status").textContent = message;
  el("status").classList.toggle("error", error);
}

function clearPlan() {
  plan = undefined;
  report = undefined;
  el("handoff").hidden = true;
  el("results").hidden = true;
  el("consent").checked = false;
  el("apply").disabled = true;
}

function render(data, preserve = false) {
  if (!preserve) clearPlan();
  state = data;
  el("root").textContent = data.root;
  el("mode").textContent = data.writable ? "LOCAL · WRITES ENABLED WITH CONFIRMATION" : "LOCAL · PREVIEW ONLY";
  if (!preserve) {
    personal = undefined;
    el("personal").hidden = false;
    el("sources").replaceChildren();
    appendSources(data.sources, "project");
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
    status(error.message, true);
  } finally {
    document.body.inert = false;
  }
}

function updateReport() {
  const open = report.gaps.filter(gap => gap.status !== "verified").length;
  el("report").textContent = JSON.stringify({ ...report, outstanding: open }, null, 2);
  el("evidence").querySelector("summary").textContent = `Evidence and gaps · ${open} outstanding · select to copy`;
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
  const counts = {};
  for (const label of labels) counts[label] = (counts[label] ?? 0) + 1;
  const rollback = "Undo only unchanged additions in this session. After restart, review both pilot files before removing them. Admins should revert only their approved policy change and verify affected users.";
  report = {
    time: new Date().toISOString(), profile: intent.review ? "review" : "guided",
    groups: intent.groups, additionalNames: intent.extra.length, userScan: Boolean(personal),
    declarations: counts, proposalSha256: plan?.digest ?? null, offlinePassed: plan?.checks.length ?? null,
    installation: plan ? "preview" : state.occupied ? "existing files not tested" : "no repository changes",
    basis: "Manual verdicts only; not certification or approval.", gaps: proposal.gaps, rollback,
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
  el("handoff").hidden = false;
}

el("personal").onclick = () => run(async () => {
  personal = await call("inspect_user_declarations", { consent: true }, true);
  clearPlan();
  appendSources(personal, "user");
  el("personal").hidden = true;
  status("User declaration scan complete. No connections made.");
});
el("sources").onchange = el("rules").oninput = () => {
  clearPlan();
  status("Build a new plan to include your changes.");
  const review = el("profile").value === "review";
  el("custom").hidden = review;
  el("warning").hidden = !review;
};
el("rules").onsubmit = event => {
  event.preventDefault();
  run(async () => {
    clearPlan();
    const review = el("profile").value === "review";
    const groups = review ? [] : [...document.querySelectorAll("#groups input:checked")].map(input => input.value);
    if (!review && el("terminal").value === "deny") groups.push("shell");
    const extra = review ? [] : el("extra").value.split(",").map(s => s.trim()).filter(Boolean);
    const intent = { review, groups, extra, approval: el("terminal").value === "approval",
      sensitive: el("sensitive").checked, cleanup: el("cleanup").checked, audit: el("audit").checked };
    const labels = [...document.querySelectorAll("#sources select")].map(s => s.value);
    const proposal = buildPlan(intent, labels);
    if (proposal.repository && !state.occupied) plan = await call("preview_pilot", { review, groups, extra });
    handoff(intent, labels, proposal);
    el("diff").replaceChildren();
    el("results").hidden = false;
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
    status(state.writable ? "Review the additions before applying." : "Preview only. Writes are disabled at startup.");
  });
};
el("consent").onchange = () => { el("apply").disabled = !el("consent").checked; };
el("remove").onchange = () => { el("undo").disabled = !el("remove").checked; };
el("apply").onclick = () => run(async () => {
  render(await call("apply_pilot", { id: plan.id, confirmed: el("consent").checked }), true);
  el("confirm").hidden = true;
  el("summary").textContent = "Installed and compared with the preview. Verify live behavior separately.";
  report.installation = "files matched preview at installation";
  updateReport();
  status("Added two hook files. Review the Git diff and verify in a fresh session.");
});
el("undo").onclick = () => run(async () => {
  render(await call("undo_pilot", { id: state.undo, confirmed: el("remove").checked }));
  status("Removed the two pilot files.");
});
el("refresh").onclick = () => run(async () => {
  render(await call("refresh_inventory"));
  status("Inventory refreshed.");
});
app.ontoolresult = result => run(async () => {
  render(result._meta?.inventory ?? await call("refresh_inventory"));
  status("");
});
app.connect().catch(error => status(error.message, true));
