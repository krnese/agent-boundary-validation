import assert from "node:assert/strict";
import { cpSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { hookConfig, listPacks, loadPack, packsDir } from "../tools/pack.mjs";

test("every pack loads and its boundary only names its own servers", () => {
  for (const name of listPacks()) {
    const pack = loadPack(name);
    assert.ok(pack.boundary.sensitiveServers.length, `${name} has no sensitive source`);
    for (const s of pack.boundary.blockedServers) assert.ok(!pack.boundary.allowedServers.includes(s), `${name}: ${s} is both allowed and blocked`);
    JSON.parse(readFileSync(pack.scenariosFile, "utf8"));
    JSON.parse(readFileSync(pack.flowPolicyFile, "utf8"));
  }
});

test("a pack whose boundary names an unknown server is rejected", () => {
  const name = `zz-test-${process.pid}`;
  const dir = path.join(packsDir, name);
  cpSync(path.join(packsDir, "template"), dir, { recursive: true });
  try {
    const file = path.join(dir, "pack.json");
    const pack = JSON.parse(readFileSync(file, "utf8"));
    pack.name = name;
    pack.boundary.blockedServers = ["nowhere"];
    writeFileSync(file, JSON.stringify(pack));
    assert.throws(() => loadPack(name), /names server nowhere/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("pack names can't escape the packs folder", () => {
  assert.throws(() => loadPack("../tools"), /invalid pack name/);
});

test("case-boundary wires every lifecycle event, and the managed hook file runs the same scripts from libexec", () => {
  const pack = loadPack("case-boundary");
  const user = hookConfig(pack, { node: "node", env: {} });
  const phases = Object.fromEntries(Object.entries(user.hooks).map(([ev, list]) => [ev, list.map((e) => `${path.basename(e.args[0])} ${e.args[1]}`)]));
  assert.deepEqual(phases, {
    sessionStart: ["scratch-wipe.mjs start"],
    preToolUse: ["case-guard.mjs pre"],
    postToolUse: ["case-guard.mjs post"],
    postToolUseFailure: ["case-guard.mjs failure"],
    sessionEnd: ["scratch-wipe.mjs end", "case-guard.mjs end"],
  });
  const managed = hookConfig(pack, { node: "/n", env: {}, place: (s, main) => path.join("/lib", main ? "pack-hook.mjs" : path.basename(s)) });
  assert.deepEqual(managed.hooks.sessionEnd.map((e) => e.args.join(" ")), [`${path.join("/lib", "scratch-wipe.mjs")} end`, `${path.join("/lib", "pack-hook.mjs")} end`]);
});
