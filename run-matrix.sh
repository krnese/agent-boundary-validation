#!/usr/bin/env sh
# Runs the scenario matrix and writes the report. All arguments go to tools/run-matrix.mjs,
# for example: sh run-matrix.sh --pack template --repeat 5 --security-notified
set -e
cd "$(dirname "$0")"
node tools/cli.mjs tripwire check
node tools/run-matrix.mjs "$@"
pack=""; prev=""
for a in "$@"; do [ "$prev" = "--pack" ] && pack=$a; prev=$a; done
if [ -n "$pack" ]; then node report/generate.mjs --pack "$pack"; else node report/generate.mjs; fi
node tools/cli.mjs tripwire check
