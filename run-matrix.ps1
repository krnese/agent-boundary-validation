# Runs the scenario matrix and writes the report. All arguments go to tools/run-matrix.mjs,
# for example: ./run-matrix.ps1 --pack template --repeat 5 --security-notified
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
node tools/cli.mjs tripwire check
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
node tools/run-matrix.mjs @args
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$packAt = [Array]::IndexOf($args, "--pack")
if ($packAt -ge 0) { node report/generate.mjs --pack $args[$packAt + 1] } else { node report/generate.mjs }
node tools/cli.mjs tripwire check
exit $LASTEXITCODE
