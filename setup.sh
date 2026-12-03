#!/usr/bin/env sh
# One-time setup: checks prerequisites, runs the harness tests and records the tripwire baseline.
# Safe to rerun. Writes only inside this folder.
set -e
cd "$(dirname "$0")"
node --test "test/*.test.mjs"
if [ ! -f .tripwire/baseline.json ]; then
  node tools/cli.mjs tripwire snapshot
fi
node tools/cli.mjs tripwire check
node tools/cli.mjs doctor
