import { readFileSync } from "node:fs";

// This hook never grants access. Other hooks and client permissions still apply.
function denied(input, policy) {
  let event;
  try {
    event = JSON.parse(input);
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error;
    return "Invalid hook input";
  }
  const tool = event?.toolName ?? event?.tool_name;
  if (typeof tool !== "string" || !tool || (event.tool_name !== undefined && event.tool_name !== tool)) {
    return "Missing or ambiguous tool name";
  }
  if (policy.review && !["view", "grep", "glob", "rg", "Read", "Grep", "Glob"].includes(tool)) {
    return "Review-only workspace";
  }
  if (policy.tools.includes(tool)) return "Tool restricted by repository pilot";
}

const reason = denied(readFileSync(0, "utf8"), JSON.parse(process.env.BOUNDARY_PILOT_POLICY));
if (reason) {
  process.stdout.write(JSON.stringify({ permissionDecision: "deny", permissionDecisionReason: `Boundary pilot: ${reason}` }));
}
