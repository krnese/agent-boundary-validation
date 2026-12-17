# Boundary Manager for GitHub Copilot

Inspect a local Git checkout, choose extra tool restrictions, review both proposed
files and run synthetic checks before applying anything. No MCP endpoint names
are required. **The default server has no write tools.** Start with a disposable
clone, not a checkout containing sensitive data.

## 1. Install the app once

Use Node.js 22+, npm, Git and a trusted VS Code version with MCP Apps support.
Keep the app checkout separate from the repository you want to configure.

```sh
git clone https://github.com/krnese/agent-boundary-validation.git
cd agent-boundary-validation/mcp-app
npm ci --ignore-scripts --no-audit --no-fund
npm test
node -p "process.cwd()"
```

The last command prints the absolute app directory. Run it again at the root of
your target clone to obtain the second path. Choose the actual checkout root,
not a symlink, a parent folder or a URL. No global package installation or
separate web service is needed. The validation harness does not need these dependencies.

## 2. Register in VS Code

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

## 3. Inspect, configure and validate

1. **Inspect.** Check the displayed target. The app reads `.mcp.json` and
   `.vscode/mcp.json` (JSON or JSONC, up to 1 MiB each). It displays declared
   names and recognized transports, not URLs, headers, arguments or environment
   values. It never starts discovered servers. Classifications are temporary
   notes, not permissions. Refresh discards them. Check the client's own list
   separately for user, plugin or centrally supplied servers.
2. **Choose a profile.** For a development checkout, start with a selected
   denial, for example Web tools. Add exact tool names only after confirming
   them with the owner. Review-only is for disposable review workspaces: it
   denies everything except the listed read/search tools, including builds,
   edits and MCP calls. This can prevent reopening the app from that workspace.
3. **Preview and test.** Review the generated `preToolUse` JSON, script and
   decisions. The server runs its own bundled hook against synthetic tool names,
   never scripts from the target checkout. `defer` means the hook made no
   approval decision. Copy the offline report if needed. The digest identifies
   the proposed files, not the effective policy. No target files have changed.
4. **Apply only if approved.** Append `"--enable-writes"` as the last item of
   `args` in your personal server configuration and restart the server. Reopen,
   preview again, confirm the target and both additions, tick the confirmation
   box and select **Apply two files**. This flag enables app-only write tools.
   Use a trusted host that respects MCP Apps tool visibility; UI confirmation
   is not independent identity verification or an enterprise approval.

The only proposed additions are `.github/hooks/boundary-pilot.json` and
`.github/hooks/boundary-pilot.mjs`. Missing parent directories are created.
Existing destination files and linked directories are rejected. No in-place
merges, edits to managed settings, changes to other hooks, commits or pushes.
Avoid concurrent edits while applying. Check `git status --short --untracked-files=all`
and inspect both new files before sharing them. A repository hook can affect
other supported clients and users if you commit it.

## 4. Prove the behavior and undo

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
