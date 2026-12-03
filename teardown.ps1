# Removes everything the harness generated: test home, results and tripwire baseline.
# The test token is not touched; see README "Teardown" to revoke it.
Set-Location $PSScriptRoot
node tools/cli.mjs tripwire check
foreach ($dir in @("test-home", "results", "work", ".tripwire")) {
  if (Test-Path $dir) { Remove-Item -Recurse -Force $dir }
}
Write-Output "Removed test-home/, results/ and .tripwire/. Delete this folder to remove the harness itself."
