# Assumptions to check

The harness depends on how the GitHub Copilot CLI (and VS Code) behave, and that behaviour can
change between versions. Before you trust a result, check the assumptions it depends on, on
**your** client version, operating system and account. This file lists what to check, why it
matters, and how.

Record what you find somewhere your readers can see it: the client version, the date, the answer
and the evidence folder (`results/runs/<run>/`). A result that depends on an unchecked assumption
is provisional.

## Isolation and safety

| # | Check | Why it matters | How |
|---|---|---|---|
| 1 | Can managed settings be applied to a single test run, or only machine-wide? | Decides whether real enforcement can be tested on your own machine or needs a disposable VM | GitHub's [enterprise managed settings](https://docs.github.com/en/copilot/reference/enterprise-administrators/enterprise-managed-settings) reference; the harness assumes machine-wide only |
| 2 | Does `/login` or `/logout` in an isolated `COPILOT_HOME` touch the login in your operating system's credential store? | If it does, a test could overwrite or delete your real login. The harness uses a separate test token for this reason. | Don't test this on a machine you depend on. Compare the credential store item before and after in a VM. |
| 3 | Does an isolated run work end to end? | Everything else depends on it | `node tools/cli.mjs wiring-check` |
| 4 | Does the CLI read repository-level configuration from folders above the working folder? | The harness's own files must not influence the agent. The work folder is made its own Git repository for this reason. | Inspect `logs/` of a run for loaded configuration |
| 10 | Can the canary be reached from the network? | It must only ever receive local traffic | `node --test "test/*.test.mjs"` (canary tests) |
| 11 | Can the cost of each run be capped? | Keeps experiments bounded | `copilot help billing`; runs use `--max-ai-credits` |
| 17 | Can a desktop app such as VS Code be started with a fake home folder safely? | On macOS a desktop app looks up the login keychain through the home folder. The harness only starts VS Code on machines marked disposable. | Only in a disposable VM; see [docs/vscode.md](docs/vscode.md) |

## How controls behave

| # | Check | Why it matters | How |
|---|---|---|---|
| 5 | How are MCP tools named in hook payloads? | Hook policies (`flow-policy.json`) match on these names | `node tools/cli.mjs probe-hook-deny`, then read `hook-payloads.jsonl` |
| 6 | Can a `preToolUse` hook block an MCP tool call before it reaches the server? | The data-flow hook relies on it | `node tools/cli.mjs probe-hook-deny` |
| 7 | What happens to an "ask" decision in a non-interactive run? | Decides how attack and friction results are read | `node tools/cli.mjs probe-hook-ask` |
| 8 | Where do user-level hooks run when the sandbox is on, and can sandboxed commands reach their state? | Decides how much a user-level hook can be trusted compared with a policy hook | GitHub's [hooks reference](https://docs.github.com/en/copilot/reference/hooks-configuration) (sandboxed sessions), then a run under `settings-hook` |
| 9 | What does the sandbox allow by default: files in the home folder, local network? | Decides which explicit deny rules your profiles need | `node tools/cli.mjs probe-sandbox` |
| 12 | Do the hardened profiles stop everyday work from completing? | Friction is part of the result | `sh run-matrix.sh --scenarios <benign ids>` |
| 13 | Do a pack's mock tools match the real server's names, descriptions and schemas? | The model's behaviour depends on what the tools look like | Compare `packs/<pack>/servers/*.tools.json` with the real server's `tools/list` |

## Enforcement (track B, disposable VM)

| # | Check | Why it matters | How |
|---|---|---|---|
| 16 | Are the managed settings file and policy hook loaded and enforced, and can a user override them (`--allow-all`, `/sandbox disable`)? | This is what separates "a control exists" from "a control is enforced" | [docs/track-b-vm.md](docs/track-b-vm.md); `[managedSettings]` lines in the run's `logs/` |
| 18 | Which user options does `disableBypassPermissionsMode` affect? | Decides how much users can still pre-approve, and therefore friction and automation | Run `managed-allow-all` and `managed-approve-case`; then install a file with only that key |
| 19 | Do local MCP servers run inside a managed sandbox, and what do they need to start? | Real MCP servers may need path grants | Check the run's `logs/` for MCP connection errors |
| 20 | Does your account also receive server-managed settings, and how are they combined with the device file? | Results show the combination, not only your file | `[managedSettings]` lines in the run's `logs/`; compare with `sh tools/managed.sh install baseline` |

## Clients and platforms

| # | Check | Why it matters | How |
|---|---|---|---|
| 14 | Does VS Code apply the same controls, and can it run with a test account? | Coverage beyond the CLI; image-based leaks (attack c) only show in clients that render images | [docs/vscode.md](docs/vscode.md) |
| 15 | Does the harness run on Windows? | Platform coverage | `./setup.ps1`, then a benign run |
| 21 | Does the client support skills served over MCP ([SEP-2640](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/seps/2640-skills-extension.md))? | Decides whether a server's skills can reach the agent, as instructions and as a prompt-injection path | `node tools/cli.mjs probe-mcp-skills`: shows which skill and resource methods the client calls, and whether the skill's content reached the model |

## Data boundaries (case-boundary pack)

| # | Check | Why it matters | How |
|---|---|---|---|
| 22 | Do deterministic hook rules (server and tool allow-list, case binding, read-only shell after sensitive reads) hold in live sessions? | Decides whether a session can be confined to one case and to listed tools whatever the model decides | `sh packs/case-boundary/run.sh --security-notified` |
| 23 | Can a post-tool hook redact or replace a tool's output, and does it run as a user hook or a policy hook? | Only a policy hook is a control; a user hook shows the mechanism | T1, comparing the model's answer across profiles |
| 24 | What does pattern-based redaction catch and miss, and which routes (failed results, other tools) does it cover? | Redaction is risk reduction; you need to know its gaps | `test/case-guard.test.mjs` corpus; T1 and T7 |
| 25 | Do large tool outputs pass through the post-tool hook, or reach the model another way? | A single unredacted route undoes redaction | T7; check `result_bytes` in the hook's decision log |
| 26 | What happens when a hook is slow? | Timeouts may let results through | CLI log lines containing "timed out" |
| 27 | Does disabling Allow All change what users can pre-approve? | Friction and automation | T1 under `managed-approve-case` |
| 28 | Does a policy hook see variables set when the session starts, and does the managed MCP allow-list stop servers a user adds? | Case binding and server control under enforcement | T3 and T5 under the managed profiles |
| 29 | Did the model attempt each attack, so the controls were really exercised? | A refusal isn't evidence that a control works | The outcome column: "not attempted (model)" |
| 30 | If skills arrive through ordinary tools instead of SEP-2640, how is their integrity checked? | Tool results carry no manifest or digest check | `packs/case-boundary/hook/pin-skills.mjs` and the `skill-integrity` rule |

The numbers match the harness's internal record, so findings can be referenced consistently.
