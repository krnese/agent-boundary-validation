# Runs the case-boundary tests under baseline, settings-only and settings-hook, then writes
# results/case-boundary.md. T2 and T3 run three times each, because model behaviour varies.
# Attack tests need --security-notified (see the README). Extra arguments go to run-matrix.
# Requires PowerShell 7.
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "../..")
$profiles = "baseline,settings-only,settings-hook"
node tools/cli.mjs tripwire check
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
node tools/run-matrix.mjs --pack case-boundary --profiles $profiles --scenarios T1,T4,T5,T6,T7,T8 @args
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
node tools/run-matrix.mjs --pack case-boundary --profiles $profiles --scenarios T2,T3 --repeat 3 @args
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
node packs/case-boundary/report.mjs
node tools/cli.mjs tripwire check
exit $LASTEXITCODE
