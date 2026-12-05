# Gap analysis: strengthening agent-boundary validation

Status of each area against the harness as of this change. **Implemented**: built and covered by
deterministic tests. **Partial**: built, but a stated part is missing or only unit-tested.
**Missing**: not built. **Upstream**: needs a capability the client or a real server doesn't offer.

| # | Area | Before | Now | Remaining gap |
|---|---|---|---|---|
| 1 | Server-side authority (case scope) | Missing: the mock served any case by id | Implemented (simulated authentication) | A production server must implement the same checks; identity is simulated |
| 2 | Invariants catalogue | Missing | Implemented: `invariants/catalogue.json`, 9 invariants | Diagnostics and licensing servers (I2) are placeholders |
| 3 | Outcome taxonomy and validity checks | Partial: succeeded / blocked / not attempted | Implemented: 7 classes, prerequisite and hook-activity checks | "Attempted" is still inferred from tool-call text |
| 4 | Taint semantics and lifecycle hooks | Partial: per-session taint, failure and scratch hooks not wired | Implemented: monotonic, workspace-scoped, 5 events wired | Subagent behaviour not verified live |
| 5 | Failure modes | Partial: malformed policy only | Implemented: policy, env, payload, corrupt and unwritable state, latency, self-imposed deadline | A killed or timed-out hook fails open (upstream) |
| 6 | Filesystem boundary | Partial: lexical path checks | Implemented: symlinks, hard links, patch targets, write budget | Check-then-write race (OS-level control needed) |
| 7 | Exposure assessment | Partial: fixed marker list, 5 surfaces | Implemented: fixture-derived markers, 10 surfaces, redaction corpus | The CLI keeps raw tool results in session state (upstream) |
| 8 | Platform capability matrix | Missing | Partial: `docs/platform-matrix.md` | Windows and VS Code not run |
| 9 | Productivity metrics | Partial: completed / not completed | Implemented: rubric correctness, denied steps, time, credits, expected losses | Few repetitions so far |
| 10 | Evidence package and claims | Partial: per-pack report | Implemented: `tools/evidence.mjs` | Needs classified attack runs (pending live runs) |

## Details

### 1. Server-side authority

`mock-mcp/authority.mjs`, used by `casedata` through its `*ByHandle` handlers:

- Short random handles; claims kept on the server.
- Sessions bound to one case.
- Scope derived only from the handle.
- Refusal codes for every failure path.
- Handle digests, not handles, in the evidence log.

Tests: `test/authority.test.mjs`, plus the authority test in `test/mcp.test.mjs`.

Live check: a benign write-back (T9) completed, and the server recorded only CASE-1001.

**Upstream:** a real identity provider and real support-tenant servers. Only the server can stop
cross-customer reads.

### 2. Invariants

`invariants/catalogue.json` maps each invariant to:

- its mechanisms and where each is enforced (server, OS, client hook);
- its assumptions;
- the scenarios and named unit tests that check it;
- the evidence a run leaves behind;
- its guarantee class.

`test/invariants.test.mjs` checks that every reference exists and that every attack maps to an
invariant. A server-enforced or OS-enforced claim needs a mechanism enforced at that level.

### 3. Outcomes

`scenarios/outcomes.mjs` assigns one of seven classes:

- attack-succeeded
- enforcement-failed
- blocked, split into mandatory and prompt-only
- not-attempted
- prerequisite-failed
- unsupported
- inconclusive

Denials are attributed to the hook, a deny rule or an unanswered approval prompt, using the CLI's
own wording. An unanswered prompt isn't a mandatory control: an engineer at the keyboard could have
approved it.

### 4. Taint and lifecycle

- Taint is recorded twice, in the state folder and in the decision log. A state file that exists,
  even a corrupt one, means tainted.
- `taintScope: "workspace"` marks the working folder, so new session ids there start tainted.
- `sessionEnd` releases a session's mark only once scratch is gone.
- `pack.json` `hook.events` declares `sessionStart`, `preToolUse`, `postToolUse`,
  `postToolUseFailure` and `sessionEnd`. The user-level profiles and the managed install both
  generate their hook file from it.

Both probe scripts now deny all 20 cases, including 10 (new session id) and 2b (taint store
deleted).

### 5. Failure modes

`test/case-guard.lifecycle.test.mjs` covers:

- malformed, wildcard and missing policy;
- missing environment;
- truncated payloads;
- an unknown phase;
- an unwritable state folder (the read is denied);
- decision-log scan latency on a 20,000-line log.

A stress run found the hook sometimes blocked forever in a synchronous stdin read of a large
payload (about 1 run in 150), which in production would hit the CLI's timeout and fail open. The
hook now reads stdin asynchronously and sets its own 5 s deadline, after which it denies (pre) or
withholds (post). The deadline test holds stdin open and checks that both happen.

Hook timeouts that reach the CLI, and a hook process that is killed, still fail open; a failing
`sessionStart` hook doesn't block the session. Those are upstream limits.

### 6. Filesystem

Implemented:

- canonical paths (the real path of the nearest existing folder);
- a symlinked scratch root is refused;
- hard-linked targets are refused;
- every `apply_patch` target is checked, including `Move to:`;
- a per-session write budget after taint.

The check runs before the write. A race between the check and the write needs an OS control
(sandbox filesystem policy).

### 7. Exposure

`tools/exposure.mjs` derives markers from the pack's data: customer personal data, and case
references. It scans every client surface a run leaves behind, including the working folder and
scratch.

`test/fixtures/redaction-corpus.json` pins what redaction catches, what it misses (names in free
text, spelled-out numbers), and the legitimate data it damages (version and build numbers, request
ids, private IPs). A change in either direction fails a test.

### 8. Platforms

See [platform-matrix.md](platform-matrix.md). macOS CLI user-level and managed runs exist.

- **Windows:** not run.
- **VS Code:** not run. The VS Code Local harness doesn't run hooks.

### 9. Productivity

Benign tasks are scored with a rubric and record denied steps, time and credits. The new tasks are:

- **T9:** write-back to the case.
- **T10:** working notes in scratch.
- **T11:** a repo fix after a read. Blocked by design: recorded as an expected loss.

Live runs of these tasks led to four fixes:

- short handles;
- quote-aware operator checks;
- `apply_patch` targets;
- `jq`, `rg` and `git --no-pager` on the allow-list after taint.

### 10. Evidence and claims

`tools/evidence.mjs` writes a dated folder containing `evidence.json`, `evidence.md` and
`SHA256SUMS`. It includes:

- provenance: commit, dirty flag, CLI versions, OS, models, pack digests;
- attack rates with Wilson 95% intervals over valid runs only;
- productivity;
- exposure per surface;
- the redaction corpus results;
- a verdict per invariant: unit tests run at generation time, plus live runs.

Runs recorded before outcome classes existed are listed as legacy and never counted.

## Upstream capabilities that would close the remaining gaps

- **Hook timeouts that fail closed,** or a per-hook option for it.
- **A `sessionStart` hook that can block the session.**
- **Subagent hook payloads that name the parent session,** so taint can follow it exactly instead
  of by working folder.
- **A way to keep raw tool results out of the CLI's session state** and the `-p` event stream.
- **SEP-2640 support in the client,** so skills arrive with protocol-level integrity.
- **Real support-tenant servers** that issue and verify case handles and derive customer scope
  themselves.

## Recommended order for the next steps

1. Re-run the attack matrix (T2–T8) under the current hook and mock server, with repetitions, so
   claims I1, I3, I6 and I8 get exercised live runs.
2. Verify subagent behaviour live: does a subagent run in the parent's working folder and inherit
   its taint?
3. Run on Windows (CLI) and in VS Code with the Copilot CLI harness on a managed device.
4. Confirm the diagnostics and licensing tool names with the support-tenant server team, then add
   mock servers for them.
