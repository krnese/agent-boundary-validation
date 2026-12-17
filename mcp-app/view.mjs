import { App } from "@modelcontextprotocol/ext-apps";

const app = new App({ name: "Boundary Manager", version: "0.1.0" });
const el = id => document.getElementById(id);
let state, plan;

function status(message, error = false) {
  el("status").textContent = message;
  el("status").classList.toggle("error", error);
}

function clearPlan() {
  plan = undefined;
  el("results").hidden = true;
  el("consent").checked = false;
  el("apply").disabled = true;
}

function render(data) {
  clearPlan();
  state = data;
  el("root").textContent = data.root;
  el("mode").textContent = data.writable ? "LOCAL · WRITES ENABLED WITH CONFIRMATION" : "LOCAL · PREVIEW ONLY";
  el("sources").replaceChildren();
  for (const { file, servers } of data.sources) {
    const title = document.createElement("strong");
    title.textContent = `${file} · ${servers.length} declarations`;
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
  note.textContent = data.sources.length ? "Labels are review notes only. Refresh clears them." : "No project MCP files detected.";
  el("sources").append(note);
  el("hooks").textContent = `Hook files: ${data.hooks.join(", ") || "none detected"}`;
  el("managed").replaceChildren(...data.managed.map(item => {
    const line = document.createElement("div");
    line.textContent = `${item.present ? "Present" : "Not found"} · ${item.location}`;
    return line;
  }));
  el("preview").disabled = data.occupied;
  el("collision").textContent = data.occupied ? "Pilot path already occupied. No overwrites. Review files locally." : "";
  el("rollback").hidden = !data.undo;
  el("remove").checked = false;
  el("undo").disabled = true;
}

async function call(name, args = {}) {
  const result = await app.callServerTool({ name, arguments: args });
  if (result.isError || !result.structuredContent) throw new Error(result.content?.[0]?.text || "No result from server.");
  return result.structuredContent;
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

el("rules").oninput = () => {
  clearPlan();
  const review = el("profile").value === "review";
  el("custom").hidden = review;
  el("warning").hidden = !review;
};
el("rules").onsubmit = event => {
  event.preventDefault();
  run(async () => {
    clearPlan();
    const review = el("profile").value === "review";
    const groups = review ? [] : [...document.querySelectorAll("#custom input:checked")].map(input => input.value);
    const extra = review ? [] : el("extra").value.split(",").map(s => s.trim()).filter(Boolean);
    plan = await call("preview_pilot", { review, groups, extra });
    el("diff").replaceChildren();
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
    const labels = [...document.querySelectorAll("#sources select")].map(s => s.value);
    el("report").textContent = JSON.stringify({
      time: new Date().toISOString(), profile: review ? "review" : "custom", groups,
      proposalSha256: plan.digest, projectDeclarations: labels.length,
      unreviewed: labels.filter(label => label === "Unreviewed").length,
      additionalNames: extra.length, offlinePassed: plan.checks.length,
      liveEnforcement: "unverified", managedEnforcement: "unverified",
    }, null, 2);
    el("evidence").hidden = false;
    el("confirm").hidden = !state.writable;
    el("results").hidden = false;
    status(state.writable ? "Review the additions before applying." : "Preview only. Writes are disabled at startup.");
  });
};
el("consent").onchange = () => { el("apply").disabled = !el("consent").checked; };
el("remove").onchange = () => { el("undo").disabled = !el("remove").checked; };
el("apply").onclick = () => run(async () => {
  render(await call("apply_pilot", { id: plan.id, confirmed: el("consent").checked }));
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
