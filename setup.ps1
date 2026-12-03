# One-time setup: checks prerequisites, runs the harness tests and records the tripwire baseline.
# Safe to rerun. Writes only inside this folder.
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
node --test "test/*.test.mjs"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
if (-not (Test-Path .tripwire/baseline.json)) {
  node tools/cli.mjs tripwire snapshot
}
node tools/cli.mjs tripwire check
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
node tools/cli.mjs doctor
exit $LASTEXITCODE
