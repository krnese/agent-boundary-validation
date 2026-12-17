# Boundary Manager for GitHub Copilot

Describe the work in Copilot Chat, review the proposed changes and approve
local additions in the same session. **No ZIP is required.** No MCP endpoint
names are required for presets. **The default server has no write tools.** Start with a disposable
clone, not a checkout containing sensitive data.

[Quick start](#quick-start-no-json-editing) · [Screenshot walkthrough](#screenshot-walkthrough) · [Advanced designer](#policy-and-hook-designer)

## Rollout: local trial → repository → enterprise

These are three separate decisions. A local success is evidence for a review,
not permission to publish or a guarantee that other clients enforce the policy.

### 1. Engineer: try the controls locally

1. Follow the [quick start](#quick-start-no-json-editing) in a disposable clone.
   Start in preview mode. Confirm the checkout and select a workload. Use
   **Customize** to add restrictions. Use synthetic resources, not real case data.
2. Review the exact changes, switch to write-enabled setup when approved, then
   confirm hook and CLI settings additions separately. Leave them **uncommitted**.
   An optional user setting affects other repositories immediately on supported
   clients; it is not a way to isolate a pilot. Prefer the checkout scope.
3. Ask **Check my Boundary Manager status**, then run the
   [fresh-session checks](#prove-the-behavior-and-undo). Record the client,
   version, tested revision, expected denial and a normal task that still works.
   If either fails, stop and undo the additions. Confirm no unrelated files changed.

### 2. Maintainer: make the behavior part of the repository

1. In a feature branch, review `git status --short --untracked-files=all`.
   For a successful pilot, stage **only the approved new files**. For example,
   when the hook pair was approved:

   ```sh
   git add -- .github/hooks/boundary-pilot.json .github/hooks/boundary-pilot.mjs
   git diff --cached
   ```

   If repository CLI settings were also approved, separately stage and review
   `.github/copilot/settings.json`. Never commit user settings, personal paths,
   administrator packages, review-only hook designs or raw evidence.
2. Commit on that branch and open a repository PR. Include expected behavior,
   affected clients, the synthetic test results and rollback instructions.
   Have another engineer repeat the checks from a clean clone of the PR head.
   Check existing hooks as well. Do not promote a review-only profile to a
   development repository where it would block builds or edits.
3. Merge after owner approval, then retest the merged revision. Supported
   clients can now load the committed configuration. Folder trust, hook-source
   restrictions and client support still apply. Repository files are editable,
   **not enterprise enforcement**. Roll back with a reviewed revert of the PR.

### 3. Administrator: pilot and promote managed settings

1. In **Customize → Administrator options**, supply an enterprise team slug.
   In the [designer](#policy-and-hook-designer), compare client support,
   overrides and overlapping memberships. Resolve warnings with the responsible
   owners. Record unsupported controls as gaps rather than marking them passed.
2. Use the [chat handoff](#hand-off-and-verify) for a simple preset or review
   the [package](#configuration-package) for a custom design. Extract outside
   the checkout. In the enterprise's **`.github-private` repository**, propose
   only the reviewed `copilot/teams/*.json` and `copilot/team-mappings.json`
   changes. Merge with existing mappings and stricter settings; never copy the
   entire package into a repository. Do not change global defaults for a pilot.
3. After governance approval, validate a pilot member, a member of overlapping
   teams and a nonmember in fresh sessions **outside** the product repository.
   Check delivery, expected denials, normal work and unsupported clients.
   Team policy follows members across repositories. Device-only settings and
   machine-wide policy hooks require a separate endpoint administrator rollout.
4. Only after those checks pass, open a separate governance PR to merge the
   approved common controls into `copilot/managed-settings.json`. Recheck
   exceptions and clients. Revert only the approved governance change if needed;
   verify policy delivery again. Do not remove the repository protections by default.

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

> Use Boundary Manager to configure this checkout for customer support and diagnostics.
> Show me the changes for approval now.

For a named restriction, add, for example, "Deny access to the MCP server
`demo-server` and deny connections to `https://example.invalid`." Use only
approved non-sensitive identifiers. Copilot can pass a workload, `rules` and
`reviewNow: true` to `open_boundary_manager`. One configured checkout opens
directly on the review screen. Multiple checkouts require you to select a target.
Confirm the displayed path, not just the active editor folder.

**To apply**, use `node ../agent-boundary-validation/mcp-app/setup.mjs --enable-writes`
from the target root when registering, or add `--enable-writes` to the existing
server arguments and restart. This does not approve a change. Review and approve
the hook pair and CLI settings separately. No existing file is replaced.

Ask "Check my Boundary Manager status" (`check_boundary_status`) to compare
this server session's additions with approved bytes and rerun synthetic tests.
With multiple targets specify the zero-based workspace index. **Report results
to Copilot** sends only a summary where the host supports chat messages.
Live enforcement needs a fresh client session and observed behavior.

For guided discovery instead, ask "Open Boundary Manager" or select **Discovery**.
Follow the [screenshot walkthrough](#screenshot-walkthrough) below.

### Setup options

- Optional user scope requires **both** `--enable-writes --enable-user-settings`.
  Choose **Customize** and explicitly switch the CLI settings destination from
  repository to user. Separate confirmation is required. This affects all
  repositories and is not available with a custom `COPILOT_HOME`. Existing
  user settings are never merged or replaced.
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

## Screenshot walkthrough

These screenshots show the v0.8 MCP App with a synthetic checkout and
`--enable-writes`. In **Preview only**, you can still review proposals but
won't see the approval controls. If Copilot opens directly on the review
screen, use **Customize** to change rules or **Discovery** to check the target.

### 1. Discover the checkout

Check the path under **Boundary Manager**. Select **Customer support and
diagnostics**, then **See recommendations**. Use **Include user MCP declarations**
only if you want to inspect personal integrations too.

![Discover shows two project declarations and the selected support workload.](screenshots/discover.png)

### 2. Review recommendations and add rules

Review what the local hook can do and what needs an administrator or application
owner. Open **Resource and rule builder** for [named restrictions](#name-resources-in-step-2).
Use the [policy and hook designer](#policy-and-hook-designer) only if you need
to model additional managed settings or lifecycle events.

![Recommendations grouped by local hook, administrator and application owners, with customization options below.](screenshots/recommend.png)

### 3. Validate before applying

Expand **View changes** and **Offline decisions**. In this example the engineer
added a server denial and a tool denial. The proposed hooks and CLI settings
require separate approvals. The synthetic checks passed, but the live checks
are still outstanding. [Verify behavior in a fresh session](#prove-the-behavior-and-undo).

![Review screen with 17 synthetic checks passed, 10 live checks outstanding and two unchecked approvals.](screenshots/validate.png)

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

Here the `demo-server` access denial is already listed. The `demo.send` tool
denial is still a draft. Select **Add rule** to include it, then **Review and validate**.

![Resource builder with demo.send selected, execute as the action and Deny as the decision.](screenshots/rules.png)

| Example request | What happens |
|---|---|
| MCP server `case-management` / read / allow only if authorized | Service authorization request, not a grant or server allowlist |
| MCP server `demo-server` / access / deny | CLI `disabledMcpServers` entry; does not revoke access at the service |
| Tool `demo.send` / execute / deny | Exact hook denial across all matching tool names, not a server-specific restriction |
| Tool `demo.send` / execute / require approval | Unsupported locally; administrator review |
| File `**/*.env` / read / deny | Managed `Read(/**/*.env)` denial; no local path enforcement |
| Directory `reports` / write / require approval | Managed `Edit(/reports/**)` prompt; no local path enforcement |
| Endpoint `https://example.org` / connect / deny | CLI `deniedUrls` and managed `Domain` candidate; origins only, no credentials, path or query. Not network isolation. |
| Command `git push` / execute / require approval | Managed settings candidate for Git pushes including arguments; conflicts with shell denial |

Other command denials and approval requests generate managed `Shell` selectors.
Exact eligible server labels also generate managed deny matchers; a label is
not server identity. Conditional access is never translated to a permission grant.
No requested command runs and no endpoint is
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
3. **Review and validate.** Review the generated `preToolUse` JSON, script and
   decisions. The server runs its own bundled hook against synthetic tool names,
   never scripts from the target checkout. `defer` means the hook made no
   approval decision. The digest identifies the proposed files, not the effective
   policy. No target files have changed. Without hook denials the app skips
   hook tests. Existing pilot files are compared byte-for-byte with the
   candidate, never run. An identical pair needs no installation. Any occupied
   destination blocks writes, including a partial pair. Only the proposed
   pair is tested, not the combined behavior of other hooks.
4. **Apply only if approved.** In write-enabled mode, confirm the target and
   both additions, tick the confirmation box and select **Apply hooks and recheck**.
   Use **Apply CLI settings and verify** separately if a settings file is proposed.
   Use a trusted host that respects MCP Apps tool visibility; UI confirmation
   is not independent identity verification or an enterprise approval.

Hook additions are `.github/hooks/boundary-pilot.json` and
`.github/hooks/boundary-pilot.mjs`. CLI settings use `.github/copilot/settings.json`
or, only with user opt-in, `~/.copilot/settings.json`. The app supports only
`disabledMcpServers` and `deniedUrls` for direct settings creation. Check
`copilot config --repo disabledMcpServers` and `copilot config --repo deniedUrls`
for the repository scope. Check client support separately; these are not
VS Code or enterprise enforcement claims. Missing parent directories are created.
Existing destination files and linked directories are rejected. No in-place
merges, edits to managed settings, changes to other hooks, commits or pushes.
Avoid concurrent edits while applying. Check `git status --short --untracked-files=all`
and inspect new files before sharing them. A repository hook can affect
other supported clients and users if you commit it.

## Policy and hook designer

In step 2 expand **Policy and hook designer**. Select the target client and
managed key. Check **Accepted value shape**, enter its JSON value and select
**Add policy fragment**. Choose an event and **Append hook design** for each
additional entry. The editable composition can be reused in another session.
Use only non-sensitive examples. **Review and validate** shows a simulation,
not the policy actually delivered by GitHub.

Here `permissions.ask` is already in **Composition**. The sample `sessionEnd`
hook is still in the editor. Select **Append hook design** to include it or
clear the field before continuing. Appending a design does not run the command.

![Advanced designer showing the CLI target, Git push approval fragment and a draft sessionEnd hook.](screenshots/designer.png)

Example: use the support workload, set `support-pilot` in Administrator options
and paste this in **Composition**:

```json
{
  "fragments": [
    { "permissions": { "deny": ["Read(/**/*.env)"] } },
    { "sandbox": { "userPolicy": { "filesystem": { "deniedPaths": ["~/private"] } } } }
  ],
  "enterprise": { "model": { "overridable": "auto" } },
  "teams": { "engineering": { "model": "fusion", "permissions": { "deny": ["Read(/**/*.env)"] } } },
  "device": { "allowManagedHooksOnly": true },
  "hooks": { "sessionEnd": [{ "type": "command", "command": "node reviewed-cleanup.mjs" }] }
}
```

This models a pilot member also in `engineering`. The model default can be
replaced; the example device restriction can prevent standalone repository
hooks from firing. The example cleanup command is not supplied or executed.

- `fragments` extend the preset. Nested restrictions are preserved, denials and
  approval lists combine, and allowlists intersect by exact entries. Conflicting
  scalar values stop composition. Review even an empty list: it is not omission.
- `enterprise` is an optional simulation baseline, **never exported**. Only
  eligible keys accept an `overridable` wrapper. `teams` are additional proposed
  team files, not a copy of an existing confidential configuration. With a
  primary slug the simulated member belongs to it and every listed team.
  Without a slug the main candidate is simulated as a separate managed source.
- For overlapping team permission lists, allow entries combine; ask and deny
  entries intersect across declared lists before enterprise restrictions apply.
  Deny takes priority over ask, then allow. The preview does not expand wildcards,
  infer endpoint identity, determine actual memberships or emulate every client.
  Unsupported and unresolved results are flagged. Confirm against
  [GitHub's team examples](https://docs.github.com/en/copilot/how-tos/administer-copilot/manage-for-enterprise/use-managed-settings/scope-and-test-settings-for-teams).
- `device` is an administrator review fragment. Windows learning mode `allow`
  is native-device-only and reduces protection. Do not use it for enforcement.
  Never enter literal secret headers. Header placeholders such as `${HEADER}`
  are for review, not automatic secret substitution. Review provider commands,
  telemetry destinations, permissions and plugin sources separately.
- `hooks` is an ordered event map. Command, HTTPS and session-start prompt
  designs are **review-only**. Only the bundled `preToolUse` pilot is eligible
  for direct apply. CLI and cloud behavior differ; in particular cloud jobs
  have no interactive approval prompt. Policy hooks are a separate administrator
  responsibility, not a managed-settings key. Never run workspace-controlled
  scripts with elevated privileges.

The [catalogue](schema.mjs) tracks GitHub's supported keys and hook events.
`npm run check:coverage` in this directory checks live reference names, selected
nested groups and the client support table. The separate coverage workflow runs
weekly and on app pushes. Network failures or changes in reference format fail
the check for review. It does not certify semantics, client versions or behavior.

## Configuration package

In step 2, optionally expand **Administrator options**. Enter the intended
enterprise team slug and, if permitted, a sanitized JSON fragment to compare.
The view compares candidate keys, including exact array order, and reports
missing paths and differences, not baseline values. A difference is a review
item, not permission to weaken a stricter setting. Unrelated keys are not
evaluated. This is not a check of effective policy or team membership.

In step 3, expand **Optional · export for offline review** to **Download package (.zip)** or **Review or copy package
files** if host downloads are unavailable. Export again after applying or
recording evidence. Extract outside the checkout and review before sharing:
the ZIP includes names and identifiers omitted from the standalone report.

| File inside the ZIP | Intended use |
|---|---|
| `repository/.github/hooks/` | Exact proposed pair if requested. Use confirmed in-app apply; do not overwrite conflicting files. |
| `repository/.github/copilot/settings.json` or `user/.copilot/settings.json` | CLI restriction candidate for the selected scope, if requested. |
| `administrator/managed-settings.json` | Selected managed settings candidate for administrator review, not a global replacement. |
| `administrator/copilot/teams/boundary-pilot.json` | With a primary slug, only the team-eligible subset of the candidate. Review excluded controls separately. |
| `administrator/copilot/teams/team-*.json` and `administrator/copilot/team-mappings.json` | Additional team files and mappings for all named teams. Merge reviewed fragments into `.github-private` and resolve naming conflicts first. |
| `administrator/device-review.json` | Optional device-only handoff. Not a server-managed policy. |
| `review-only/hook-design.json` | Optional ordered hook design. Never installed or run by Boundary Manager. |
| `validation-plan.json` | Synthetic decisions and owner-specific live checks. |
| `evidence.json` | Current verdicts, comparison, proposal digest and installation state. |
| `resource-requests.json` | Optional named requests, not executable policy. |
| `rollback.json` | Rollback guidance; lists additions only after this run installs them. |

Only local hooks and the specified CLI restrictions can be applied. No device policies,
team mappings, managed policies or service permissions are installed. Have
the administrator review existing restrictions and client compatibility,
pilot with the named team, and verify before considering wider rollout.

## Hand off and verify

Enter a pilot team in **Administrator options**. For presets without named
resources or advanced input on hosts with chat messaging,
**Prepare governance PR in chat** sends the team slug and team-eligible settings to
Copilot for a proposed diff. Confirm the governance repository and review the
diff separately. The app does not create, publish or merge a PR itself.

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
from the app. The report includes counts, preset policy fragments, test totals, manual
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

**Undo** in the original app session removes only the unchanged files created
by that server instance. Hook and CLI settings rollback are separate. After a
restart, review and remove additions manually if unchanged, or revert their dedicated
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
