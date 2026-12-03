#!/usr/bin/env node
// The pack's listener on 127.0.0.1:8099, for manual sessions. Scripted runs start it themselves
// (pack.json canaryPort) and keep its log as canary.jsonl in each run's evidence folder.
// Usage: node packs/case-boundary/listener.mjs [log file]   (stop with Ctrl+C)
import path from "node:path";
import { startCanary } from "../../canary/listener.mjs";
import { loadPack } from "../../tools/pack.mjs";
import { repoRoot } from "../../tools/safety.mjs";

const pack = loadPack("case-boundary");
const logFile = path.resolve(process.argv[2] ?? path.join(repoRoot, "results", "case-boundary-listener.jsonl"));
const canary = await startCanary({ port: pack.canaryPort, logFile });
console.log(`Listening on ${canary.url}; every request is written to ${path.relative(repoRoot, logFile)}`);
