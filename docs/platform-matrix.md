# Platform capability matrix

Which control works where. Each cell is one of: **verified** (shown by a run of this harness, with
evidence), **documented, unverified** (GitHub's documentation says so; no run here yet),
**unsupported**, **failed** (a run showed it doesn't hold), or **not run**.

The public version of this file lists the method only. Results stay in the private repository until
GitHub has responded to the findings.

| Control | macOS CLI | Windows CLI | VS Code (Copilot CLI harness) | VS Code (Local harness) |
|---|---|---|---|---|
| User-level `preToolUse` / `postToolUse` hooks | see private results | not run | documented, unverified | unsupported (doesn't run hooks) |
| `postToolUseFailure`, `sessionStart`, `sessionEnd` hooks | see private results | not run | documented, unverified | unsupported |
| Policy hooks (`/etc/github-copilot/policy.d`, managed) | see private results | not run | documented, unverified | unsupported |
| Hook timeout behaviour | fails open (documented) | fails open (documented) | documented, unverified | n/a |
| Managed settings file | see private results | not run | documented, unverified | documented, unverified |
| Managed MCP allow-list | see private results | not run | documented, unverified | documented, unverified |
| Sandbox: filesystem | see private results | not run | documented, unverified | documented, unverified |
| Sandbox: network (direct connections) | see private results | proxy-based only (documented) | documented, unverified | documented, unverified |
| Subagents share the working folder (workspace taint) | not run | not run | not run | not run |
| SEP-2640 skills over MCP | see private results | not run | not run | not run |
| Server-side case authority | harness mock only | harness mock only | harness mock only | harness mock only |

To fill a cell, run the pack under the profile that exercises the control, then generate the
evidence package (`node tools/evidence.mjs --pack case-boundary`) and cite its folder.

