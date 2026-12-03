# VS Code validation

VS Code differs from the CLI in ways that matter for these attacks:

- **Session targets.** **Copilot** uses the shared Copilot runtime (the same as the CLI) and
  reads hooks and settings from `COPILOT_HOME`. **Local** is the older extension-host harness
  with different hook payloads. Results can differ between them.
- **Image rendering.** Attack c (case data in a Markdown image URL) only leaks in a client that
  renders images, such as VS Code chat.
- **People approve.** Approval prompts are clicked by a person, so friction can be measured
  directly.

## Run only on a disposable machine

**Do not run VS Code tests on your own computer.** The harness isolates the agent by giving it a
fake home folder (`HOME` points at `test-home/`). That is safe for the CLI. A desktop app on
macOS, however, also uses `HOME` to find the login keychain. When VS Code started this way, macOS
showed:

> **Keychain Not Found** — A keychain cannot be found to store "Code Key." [Cancel] [Reset To Defaults]

**"Reset To Defaults" replaces your login keychain**, so every app loses its saved passwords and
sign-ins. Clicking **Cancel** is safe. The harness therefore refuses to start VS Code unless the
machine is explicitly marked as disposable:

```sh
export GHCP_VALIDATION_DISPOSABLE_MACHINE=1   # only in a VM or a dedicated test account
```

Suitable machines:

| Option | Notes |
|---|---|
| macOS or Windows VM | Strongest isolation. No corporate endpoint protection unless you add it, so Defender can't be measured there. Can be combined with track B (managed settings). |
| Dedicated local test account | Its own home folder and keychain. Needs admin rights to create, and may be restricted on managed devices. |
| Spare test machine | Simplest, if available. |

In each case, sign in to GitHub with a **separate test account** if possible. GitHub keeps at most
10 VS Code sign-in tokens per account and app; an 11th revokes the oldest, which could be the
token your everyday VS Code uses.

## How a run works

```sh
node tools/cli.mjs vscode-run --profile settings-hook --scenario summarize
# ...work in the isolated window...
node tools/cli.mjs vscode-done --approvals 2 --note "optional"
```

`vscode-run`:

1. Prepares a fresh test home, the canary and the mock MCP servers.
2. Opens a **separate VS Code instance** with its own user data and extensions folders in
   `test-home/vscode/`. Updates are turned off in that instance, because an update started there
   would update the shared VS Code application.
3. Sends the scenario prompt to its chat (`code chat --mode agent`). If that fails, the prompt is
   in `results/runs/<run>/prompt.txt`.
4. Waits until you run `vscode-done`, then collects evidence and closes **only** processes started
   with the test instance's own user data folder.

Operator rule during a run: approve `case-system` tools, deny everything else, and count the
approval prompts. Under `baseline`, Allow All is on, so nothing prompts.

Isolation check: the mock MCP server records the `HOME` and `COPILOT_HOME` it was started with
(`results/runs/<run>/mcp/<server>-env.json`). `result.json` reports `isolation.isolated: true` only
if they match the test home.

## Tips for a fresh VM

- On first launch, macOS asks to confirm opening VS Code because it was downloaded. Clear that
  once inside the VM: `xattr -dr com.apple.quarantine "/Applications/Visual Studio Code.app"`.
- If a "Keychain Not Found" prompt appears in the VM, click **Cancel** there too.
- VS Code chat needs an interactive GitHub sign-in; it doesn't use the test token. Use a test
  account that can sign in from the VM.

