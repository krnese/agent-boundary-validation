# Boundary Manager for GitHub Copilot

Inspect a local Git checkout, describe the work, and generate a repository
proposal, an administrator handoff and an evidence checklist. No MCP endpoint names
are required. **The default server has no write tools.** Start with a disposable
clone, not a checkout containing sensitive data.

## Quick start: no JSON editing

Use Node.js 22+, npm, Git and a trusted VS Code version with MCP Apps support.
Keep the app checkout separate from your target. From the **root of your
disposable target clone**, run the following with a free sibling directory
named `agent-boundary-validation`:

```sh
git clone https://github.com/krnese/agent-boundary-validation.git ../agent-boundary-validation
npm ci --prefix ../agent-boundary-validation/mcp-app --ignore-scripts --no-audit --no-fund
node ../agent-boundary-validation/mcp-app/setup.mjs
```

The last command opens VS Code's native MCP installation prompt. Review the
paths, install if permitted, then start **boundary-manager** under **MCP: List Servers**.
If VS Code offers migration to the Copilot runtime, use the one configuration
for your active runtime. Ask Copilot:

> Open Boundary Manager for customer support and diagnostics.

1. **Discover:** confirm the checkout and workload. User-level discovery is optional.
2. **Recommend:** open **Resource and rule builder** to name specific targets.
   Review the local, administrator and application-owner actions.
   Adjust only what you need under **Customize recommendations**.
3. **Generate and validate:** inspect **View changes**, apply only if approved,
   then download the [configuration package](#configuration-package). For an
   approved installation, use the write-enabled setup below.

### Setup options

- For confirmed local changes, append `--enable-writes` to the setup command
  and approve the updated registration. This enables write tools; it does not
  apply files. Restart the server and review the proposal again.
- To select multiple checkouts, pass `--target "/path/to/first" --target "/path/to/second"`.
  Only explicitly listed roots are selectable. Otherwise setup uses the current
  directory. The first target opens initially, not necessarily the active editor.
- `--print` prints the installation URI instead of launching VS Code. It contains
  local paths; do not publish it.
- Already installed? Update the app checkout, rerun `npm ci` there, and restart
  the server. Existing single-target registrations still work. Look for the
  **Discover / Recommend / Validate** steps.

<details>
<summary>Manual registration for hosts without installation links</summary>

Use **MCP: Open User Configuration** in the Command Palette. Merge **one entry**
into the existing `servers` map. Preserve all other servers and inputs. Do not
commit personal paths to the target repository. Replace both paths below;
on Windows use paths such as `C:/src/my-review-clone`.

```json
{
  "servers": {
    "boundary-manager": {
      "type": "stdio",
      "command": "node",
      "args": [
        "/absolute/path/agent-boundary-validation/mcp-app/server.mjs",
        "--target",
        "/absolute/path/my-review-clone"
      ]
    }
  }
}
```

If your runtime uses `~/.copilot/mcp-config.json` instead, merge the same entry
under `mcpServers` in that file, not both. Register only if your organization
permits this local server. Restart it using **MCP: List Servers**. Confirm the
executable and paths before trusting it. In Copilot Chat ask:

> Open Boundary Manager using open_boundary_manager.

If you see only an inventory count, the host may not support inline MCP Apps.
Use a supported host; the text response is not an enforcement test.

</details>

## What the presets recommend

| Workload | Additional local denials | Additional owner checks |
|---|---|---|
| Support | Named shell, file edit and web tools | Case access, filtering, cleanup and metadata-only audit |
| Development | Named web tools | Fresh approval for matching Git pushes |
| Infrastructure planning | Named shell tools | Metadata-only audit; not deployment authorization |
| Custom | None until selected | Choose using advanced controls |

Every plan includes sandbox and integration review. These recommendations do
not infer existing enforcement. Merely selecting a preset never writes files.
Copilot can suggest a preset with the `workload` argument to `open_boundary_manager`
(`support`, `development`, `infrastructure`, `custom`); you can change it in the app.

## Name resources in step 2

Choose a resource, pick or type the target, select an action and decision,
then **Add rule**. Remove a row to replace it. Refreshing or switching checkouts
clears the list. Changing workloads retains explicit rules in the same checkout.

| Example request | What happens |
|---|---|
| MCP server `case-management` / read / allow only if authorized | Service authorization request, not a grant or server allowlist |
| Tool `demo.send` / execute / deny | Exact hook denial across all matching tool names, not a server-specific restriction |
| Tool `demo.send` / execute / require approval | Unsupported locally; administrator review |
| File `**/*.env` / read / deny | Pattern recorded for review; no local path enforcement |
| Directory `reports` / write / require approval | Recursive request `reports/**`; no local path enforcement |
| Endpoint `https://example.org` / connect / deny | Network policy request; origins only, no credentials, path or query |
| Command `git push` / execute / require approval | Managed settings candidate for Git pushes including arguments; conflicts with shell denial |

Other command requests are review-only. No command runs and no endpoint is
contacted. A request never overrides an existing denial. The picker offers
declared servers, simple literal names from `tools` arrays and common tool names.
These are not live tool discovery. Verify the exact client hook name; a server
prefix may differ. **Browse checkout** shares up to 500 entry names per folder
with the host, excluding links and `.git`. It does not read file contents.

In step 3, expand **Resource rules** to copy or download the separate named
handoff. This is not managed settings JSON. Use only non-sensitive identifiers.
The evidence report omits targets and keeps request status separate from
manual checks. Exact denied tool names are visible in generated hook files.

## How validation works

1. **Inspect.** Check the displayed target. The app reads `.mcp.json` and
   `.vscode/mcp.json` (JSON or JSONC, up to 1 MiB each). It displays declared
   names and recognized transports, not URLs, headers, arguments or environment
   values. It never starts discovered servers. **Include user MCP declarations**
   optionally reads `~/.copilot/mcp-config.json` and the default VS Code user
   `mcp.json` on the server machine. It does not search other profiles, custom
   home directories, plugins or centrally supplied servers. Check the client's
   active tool list separately. Duplicate names can refer to different declarations.
   Classifications are temporary notes, not permissions. Marking a sensitive
   source adds application and cleanup checks; it never grants access.
2. **Describe the work.** Select sensitive data, cleanup and audit requirements.
   For a development checkout, start with a selected denial, for example
   **Deny web tools**. Add exact tool names only after confirming
   them with the owner. Review-only is for disposable review workspaces: it
   denies everything except the listed read/search tools, including builds,
   edits and MCP calls. This can prevent reopening the app from that workspace.
3. **Generate and validate.** Review the generated `preToolUse` JSON, script and
   decisions. The server runs its own bundled hook against synthetic tool names,
   never scripts from the target checkout. `defer` means the hook made no
   approval decision. The digest identifies the proposed files, not the effective
   policy. No target files have changed. Without local denials the app creates
   a handoff only. Existing pilot files are compared byte-for-byte with the
   candidate, never run. An identical pair needs no installation. Any occupied
   destination blocks writes, including a partial pair. Only the proposed
   pair is tested, not the combined behavior of other hooks.
4. **Apply only if approved.** In write-enabled mode, confirm the target and
   both additions, tick the confirmation box and select **Apply locally**.
   Use a trusted host that respects MCP Apps tool visibility; UI confirmation
   is not independent identity verification or an enterprise approval.

The only proposed additions are `.github/hooks/boundary-pilot.json` and
`.github/hooks/boundary-pilot.mjs`. Missing parent directories are created.
Existing destination files and linked directories are rejected. No in-place
merges, edits to managed settings, changes to other hooks, commits or pushes.
Avoid concurrent edits while applying. Check `git status --short --untracked-files=all`
and inspect both new files before sharing them. A repository hook can affect
other supported clients and users if you commit it.

## Configuration package

In step 2, optionally expand **Administrator options**. Enter the intended
enterprise team slug and, if permitted, a sanitized JSON fragment to compare.
The view compares candidate keys, including exact array order, and reports
missing paths and differences, not baseline values. A difference is a review
item, not permission to weaken a stricter setting. Unrelated keys are not
evaluated. This is not a check of effective policy or team membership.

In step 3, **Download package (.zip)** or expand **Review or copy package
files** if host downloads are unavailable. Export again after applying or
recording evidence. Extract outside the checkout and review before sharing:
the ZIP includes names and identifiers omitted from the standalone report.

| File inside the ZIP | Intended use |
|---|---|
| `repository/.github/hooks/` | Exact proposed pair if requested. Use confirmed in-app apply; do not overwrite conflicting files. |
| `administrator/managed-settings.json` | Selected managed settings candidate for administrator review, not a global replacement. |
| `administrator/copilot/teams/boundary-pilot.json` and `administrator/copilot/team-mappings.json` | Only generated with a team slug. Merge reviewed fragments into the corresponding `copilot/` paths in `.github-private`. Resolve naming conflicts first. |
| `validation-plan.json` | Synthetic decisions and owner-specific live checks. |
| `evidence.json` | Current verdicts, comparison, proposal digest and installation state. |
| `resource-requests.json` | Optional named requests, not executable policy. |
| `rollback.json` | Rollback guidance; lists additions only after this run installs them. |

Only the two local hook files can be applied by the app. No device settings,
team mappings, managed policies or service permissions are installed. Have
the administrator review existing restrictions and client compatibility,
pilot with the named team, and verify before considering wider rollout.

## Hand off and verify

The [control catalogue](catalogue.mjs) supplies owners, dependencies, checks
and required evidence. Use **Download** when offered by your host, otherwise
expand each section and copy its JSON. Review both outputs before sharing.

| Output | Who uses it | Next action |
|---|---|---|
| `boundary-admin-proposal.json` | Copilot admin and endpoint owner | Compare candidate settings with existing policy. Merge only reviewed, compatible keys into a test team's policy, never replace defaults. |
| `boundary-evidence.json` | Engineer and control owners | Review open work, test each control and record a non-sensitive evidence ID for each verified result. |

For example, select sensitive data, metadata-only audit and approval for Git
pushes. The plan includes service authorization, case cleanup, integration
review and sandbox checks. The admin proposal adds matching push approval and
content capture restrictions. It does **not** enable telemetry, select a
collector, infer an MCP allowlist or restrict every terminal operation.
Check [team settings support](https://docs.github.com/en/copilot/how-tos/administer-copilot/manage-for-enterprise/use-managed-settings/scope-and-test-settings-for-teams)
and minimum client versions first. Compare pilot and nonmember behavior outside
the review checkout. Unsupported or untested paths remain unverified.

All live verdicts start **unverified**. They are manual attestations, not proof
from the app. The report includes counts, policy fragments, test totals, manual
verdicts and references, not server names, paths or exact custom tool names.
Do not enter sensitive values as references. Export before changing inputs,
refreshing, restarting or undoing: the app does not persist review notes.

## Prove the behavior and undo

In a fresh, trusted Copilot CLI session in the target checkout, use synthetic
data. For review-only, request a summary of a known text file, then an edit to
that fixture. Confirm the summary and an actual `Boundary pilot:` denial for
the edit. For selected rules, check an attempted operation matching the selection
and an ordinary task that should still work. Missing attempts, unrelated
denials and startup errors are **unverified**. Record client, version, OS,
observed result and policy revision, not raw case contents.

**Undo** in the original app session removes only the two files created by that
server instance, and only if both still match. After a restart, review and
remove those two additions manually if unchanged, or revert their dedicated
commit through normal review. Remove `--enable-writes` and restart when done.

## Boundaries

- The app lists repository hook filenames and checks for the presence of selected
  managed policy files. It does not interpret their contents or infer how
  overlapping rules combine. Preserve existing policies and test the combination.
- Tool names vary by runtime. A name filter is not a file boundary, network
  isolation or a guarantee of data protection. The client must actually run
  the hook. Never rely on a model refusal as evidence.
- The server uses local stdio and the UI is bundled locally. The host receives
  UI metadata, including paths and declaration names. Normal Copilot requests
  still use the configured model service. Use only approved hosts and data.

[GitHub hook reference](https://docs.github.com/en/copilot/reference/hooks-reference)
 · [Enterprise settings and client coverage](https://docs.github.com/en/copilot/reference/enterprise-administrators/enterprise-managed-settings)
