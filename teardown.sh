#!/usr/bin/env sh
# Removes everything the harness generated: test home, results and tripwire baseline.
# The test token is not touched; see README "Teardown" to revoke it.
set -e
cd "$(dirname "$0")"
node tools/cli.mjs tripwire check || true
rm -rf test-home results work .tripwire
echo "Removed test-home/, results/ and .tripwire/. Delete this folder to remove the harness itself."
