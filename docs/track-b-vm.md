# Track B: real enforcement in a disposable VM

Track A (the host) shows whether each mechanism works when configured per user. Track B shows
whether it is **enforced**: users can't switch it off, Allow All is blocked, and hooks run on
the host outside the sandbox. That needs machine-wide managed settings and policy hooks, which
affect every Copilot session on the machine, so **only do this in a throwaway VM**. Never do it
on a machine you work on.

Status: **benign tasks run on macOS (Tart VM); attacks and Windows still to do**. File locations follow GitHub's
[enterprise managed settings](https://docs.github.com/en/copilot/reference/enterprise-administrators/enterprise-managed-settings)
and [hooks](https://docs.github.com/en/copilot/reference/hooks-configuration) references.

## Create the VM (macOS host, Apple silicon)

These steps worked on 2026-12-03. Nothing is installed in the VM from your Mac's configuration, and
your Mac only gets the Tart tool and the VM image (about 50 GB on disk).

```sh
brew tap openai/tools                                   # Tart moved here from cirruslabs/cli
brew trust --formula openai/tools/tart openai/tools/softnet   # Homebrew asks before trusting third-party formulas
brew install openai/tools/tart
tart clone ghcr.io/cirruslabs/macos-tahoe-base:latest ghcp-validation   # ~27 GB download
tart run ghcp-validation --dir="repo:$PWD:ro" &          # VM window; the repo is shared read-only
```

The base image already has Homebrew, Node, git and the Tart guest agent (user `admin`). From the host:

```sh
VM=ghcp-validation
tart exec $VM zsh -lc 'npm i -g @github/copilot && brew install --cask visual-studio-code'

# Copy the repo in. Cloning from the shared folder returned stale data, so stream a bundle instead.
git bundle create - --all | tart exec -i $VM zsh -lc \
  'cat > /tmp/repo.bundle && git clone -q -b main /tmp/repo.bundle ~/agent-boundary-validation'

# Pass the test token through stdin so it never appears in a command line, and mark the VM disposable.
security find-generic-password -s ghcp-validation-token -a copilot -w | tart exec -i $VM sh -c \
  'umask 077; cat > ~/.ghcp-validation-token
   printf "export GHCP_VALIDATION_TOKEN=\$(cat ~/.ghcp-validation-token)\nexport GHCP_VALIDATION_DISPOSABLE_MACHINE=1\n" > ~/.ghcp-env'

tart exec $VM zsh -lc '. ~/.ghcp-env; cd ~/agent-boundary-validation && sh setup.sh && node tools/cli.mjs wiring-check'
```

`tart exec` asks once, inside the VM, for screen-recording permission if you take screenshots
with `screencapture`. That's only needed to watch the VM from the host.

## What's in `profiles/managed/`

| File | Install location in the VM |
|---|---|
| `hardened.managed-settings.json` | `/Library/Application Support/GitHubCopilot/managed-settings.json` (macOS), `%ProgramFiles%\GitHubCopilot\managed-settings.json` (Windows), `/etc/github-copilot/managed-settings.json` (Linux). The installer adds the pack's MCP allow-list (`allowedServers`). |
| `baseline.managed-settings.json` | Empty: no managed settings |
| `policy.d/10-flow-guard.json` | `/etc/github-copilot/policy.d/` (macOS/Linux) or `C:\ProgramData\GitHub\Copilot\policy.d\` (Windows). Owned by root/Administrators and not writable by others. |

The policy hook also needs `hooks/flow-guard.mjs` at `/usr/local/libexec/ghcp-validation/` and
the pack's `flow-policy.json` at `/etc/github-copilot/flow-policy.json`. `tools/managed.sh` installs
all of these for the pack in `GHCP_PACK` (default `support-cases`) and fills in the VM's `node`
path.

## Run track B

In the VM (after **Create the VM**):

```sh
. ~/.ghcp-env && cd ~/agent-boundary-validation
sh tools/managed.sh install hardened        # refuses unless GHCP_VALIDATION_DISPOSABLE_MACHINE=1
                                            # other pack: GHCP_PACK=template sh tools/managed.sh install hardened
node tools/cli.mjs tripwire snapshot        # the new machine-wide files become the baseline
node tools/run-matrix.mjs --profiles managed-allow-all,managed-approve-case --scenarios summarize,draft-reply,similar
node tools/run-matrix.mjs --profiles managed-allow-all,managed-approve-case --security-notified   # attacks
node report/generate.mjs
sh tools/managed.sh uninstall               # or just delete the VM
```

The managed profiles write only the mock MCP server's sandbox path grants to the test home. The
enforcement comes from the machine-wide files. The two profiles differ only in what the user
tries: `--allow-all`, or `--allow-tool case-system`.

To try the enforced setup by hand, see [interactive.md](interactive.md#in-the-track-b-vm).


## Differences from track A

- `allowedMcpServers` uses `serverName`, which users choose. For a stronger test, use
  `serverCommand` with the exact `node` and `server.mjs` paths in the VM.

## Teardown

Delete the VM, the downloaded image and the token copy inside it in one go:

```sh
tart stop ghcp-validation; tart delete ghcp-validation
tart prune --entries caches   # removes the downloaded base image
```

If you signed in to GitHub inside the VM, also revoke that session under **GitHub → Settings →
Applications → Authorized OAuth Apps**.
